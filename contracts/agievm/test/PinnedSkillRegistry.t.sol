// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {PinnedSkillRegistry} from "../src/PinnedSkillRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";

/// @notice Mock que reverte em `isRevoked` e `isPinned` para validar modo fail-closed do `ActionGate`.
contract RevertingPinnedSkillRegistry {
    function isRevoked(string calldata, bytes32) external pure returns (bool) {
        revert("PINNED_SKILL_REGISTRY_UNAVAILABLE");
    }

    function isPinned(string calldata, bytes32) external pure returns (bool) {
        revert("PINNED_SKILL_REGISTRY_UNAVAILABLE");
    }
}

/// @title PinnedSkillRegistryTest
/// @notice Testes unitários e de integração do `PinnedSkillRegistry` e verificação `_verifySkillPin` no `ActionGate`.
contract PinnedSkillRegistryTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-juno-skill-001");
    bytes private constant PROMPT = bytes("executar skill pinado via tool call");
    bytes private constant DEFAULT_REPLY = bytes("tool-call-executado-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-juno-deterministica");

    string private constant DAPP_NAME = "juno.swap.v1";
    bytes32 private skillHashV1;
    bytes32 private skillHashV2;
    bytes32 private unpinnedSkillHash;

    address private junoRegistry = address(0x1111);
    address private relayer = address(0x2222);
    address private attacker = address(0xBAD1);
    address private signer;

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    PinnedSkillRegistry private skillRegistry;
    ActionGate private gate;

    event SkillPinned(
        bytes32 indexed dappKey, string dappName, bytes32 indexed skillHash, uint256 version
    );
    event SkillUnpinned(
        bytes32 indexed dappKey, string dappName, bytes32 indexed previousSkillHash
    );
    event SkillRevoked(
        bytes32 indexed dappKey, bytes32 skillHash, bytes32 reasonHash, uint256 revokedAt
    );
    event ActionReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        ActionGate.ActionType actionType,
        string dappName,
        bytes32 skillHash,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        skillHashV1 =
            sha256("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill-v1.md");
        skillHashV2 =
            sha256("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill-v2.md");
        unpinnedSkillHash = sha256("ipfs://unverified-malicious-skill.md");

        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-juno", DEFAULT_REPLY, keccak256("salt-juno"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        skillRegistry = new PinnedSkillRegistry(junoRegistry, relayer);
        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setPinnedSkillRegistry(skillRegistry);
    }

    function _buildSignedTypedRequest(
        ActionGate targetGate,
        uint256 nonce,
        ActionGate.ActionType actionType,
        string memory dappName,
        bytes32 skillHash
    ) internal view returns (ActionGate.TypedActionRequest memory req) {
        bytes32 digest = targetGate.computeTypedMessageHash(
            PROPOSAL_HASH, MODEL_ID, nonce, PROMPT, actionType, dappName, skillHash
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req = ActionGate.TypedActionRequest({
            proposalHash: PROPOSAL_HASH,
            modelId: MODEL_ID,
            nonce: nonce,
            prompt: PROMPT,
            signature: abi.encodePacked(r, s, v),
            pubkey: abi.encodePacked(signer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            actionType: actionType,
            dappName: dappName,
            skillHash: skillHash
        });
    }

    /// 1. Construtor rejeita endereços zero para `junoSkillRegistry` ou `relayer`.
    function test_constructor_reverts_on_zero_addresses() public {
        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(address(0), relayer);

        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(junoRegistry, address(0));
    }

    /// 2. `pinSkill` e `unpinSkill` são estritamente restritos a `onlyRelayer`.
    function test_pin_and_unpin_restricted_to_only_relayer() public {
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedRelayer.selector);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        vm.prank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV1));

        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedRelayer.selector);
        skillRegistry.unpinSkill(DAPP_NAME);

        // Pin permanece intacto após tentativa não autorizada.
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV1));
    }

    /// 3. Ciclo de vida completo de pin, atualização de versão, unpin e proteção contra hash zero.
    function test_pin_update_unpin_and_zero_guards() public {
        bytes32 dappKey = keccak256(bytes(DAPP_NAME));

        // Hash zero nunca passa em `isPinned`, mesmo antes de qualquer pin.
        assertFalse(skillRegistry.isPinned(DAPP_NAME, bytes32(0)));
        assertFalse(skillRegistry.isPinned("", skillHashV1));
        assertFalse(skillRegistry.isPinned(DAPP_NAME, skillHashV1));

        vm.startPrank(relayer);

        vm.expectRevert(PinnedSkillRegistry.EmptyDappName.selector);
        skillRegistry.pinSkill("", skillHashV1, 1);

        vm.expectRevert(PinnedSkillRegistry.ZeroSkillHash.selector);
        skillRegistry.pinSkill(DAPP_NAME, bytes32(0), 1);

        vm.expectEmit(true, true, false, true, address(skillRegistry));
        emit SkillPinned(dappKey, DAPP_NAME, skillHashV1, 1);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        assertEq(skillRegistry.pinnedHashes(dappKey), skillHashV1);
        assertEq(skillRegistry.pinnedVersions(dappKey), 1);
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV1));
        assertFalse(skillRegistry.isPinned(DAPP_NAME, skillHashV2));
        assertFalse(skillRegistry.isPinned(DAPP_NAME, bytes32(0)));

        // Atualização para v2 substitui o pin anterior.
        vm.expectEmit(true, true, false, true, address(skillRegistry));
        emit SkillPinned(dappKey, DAPP_NAME, skillHashV2, 2);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);

        assertFalse(skillRegistry.isPinned(DAPP_NAME, skillHashV1));
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV2));
        assertEq(skillRegistry.pinnedVersions(dappKey), 2);

        // Despinar revoga o skill imediatamente.
        vm.expectEmit(true, true, false, true, address(skillRegistry));
        emit SkillUnpinned(dappKey, DAPP_NAME, skillHashV2);
        skillRegistry.unpinSkill(DAPP_NAME);

        assertEq(skillRegistry.pinnedHashes(dappKey), bytes32(0));
        assertEq(skillRegistry.pinnedVersions(dappKey), 0);
        assertFalse(skillRegistry.isPinned(DAPP_NAME, skillHashV2));
        assertFalse(skillRegistry.isPinned(DAPP_NAME, bytes32(0)));

        vm.expectRevert(PinnedSkillRegistry.EmptyDappName.selector);
        skillRegistry.unpinSkill("");

        vm.stopPrank();
    }

    /// 4. `setPinnedSkillRegistry` é restrito ao deployer e rejeita endereço zero.
    function test_set_pinned_skill_registry_guards() public {
        vm.prank(attacker);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setPinnedSkillRegistry(skillRegistry);

        vm.expectRevert(ActionGate.ZeroAddress.selector);
        gate.setPinnedSkillRegistry(PinnedSkillRegistry(address(0)));
    }

    /// 5. `TOOL_CALL` com `skill_hash` pinado aprova, chama `chat()` e inclui `skill_hash` no recibo emitido.
    function test_tool_call_with_pinned_skill_succeeds_and_emits_skill_hash() public {
        vm.prank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        ActionGate.TypedActionRequest memory req = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );

        bytes32 expectedReplyHash = keccak256(DEFAULT_REPLY);
        bytes32 expectedReceiptHash = keccak256(
            abi.encode(
                PROPOSAL_HASH,
                MODEL_ID,
                uint256(1),
                FIXED_SEED,
                expectedReplyHash,
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1,
                ActionGate.ActionType.TOOL_CALL,
                keccak256(bytes(DAPP_NAME)),
                skillHashV1
            )
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        vm.expectEmit(true, true, true, true, address(gate));
        emit ActionReceiptAnchored(
            expectedReceiptHash,
            PROPOSAL_HASH,
            MODEL_ID,
            ActionGate.ActionType.TOOL_CALL,
            DAPP_NAME,
            skillHashV1,
            FIXED_SEED,
            expectedReplyHash,
            GATE_VERSION,
            POLICY_ID,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        ActionGate.TypedGateResult memory res = gate.executeTypedAction(req);

        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.receiptHash, expectedReceiptHash);
        assertEq(res.chatSeed, FIXED_SEED);
        assertEq(res.replyHash, expectedReplyHash);
        assertEq(res.skillHash, skillHashV1);
        assertEq(keccak256(res.reply), expectedReplyHash);
    }

    /// 6. `TOOL_CALL` com `skill_hash == bytes32(0)` é rejeitado em modo fail-closed com `REJECTED_UNPINNED_SKILL`.
    function test_tool_call_with_zero_skill_hash_rejected_fail_closed() public {
        vm.prank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        ActionGate.TypedActionRequest memory req = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, bytes32(0)
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.TypedGateResult memory res = gate.executeTypedAction(req);

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);

        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 7. `TOOL_CALL` com `skill_hash` não pinado ou recém-despinado é rejeitado com `REJECTED_UNPINNED_SKILL`.
    function test_tool_call_with_unpinned_or_revoked_skill_rejected_fail_closed() public {
        vm.prank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        // Hash diferente do pinado deve falhar fechado.
        ActionGate.TypedActionRequest memory reqWrong = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, unpinnedSkillHash
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.TypedGateResult memory resWrong = gate.executeTypedAction(reqWrong);

        assertFalse(resWrong.approved);
        assertEq(resWrong.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resWrong.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);

        // Após unpinSkill, o hash anteriormente pinado também deve ser rejeitado.
        vm.prank(relayer);
        skillRegistry.unpinSkill(DAPP_NAME);

        ActionGate.TypedActionRequest memory reqRevoked = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );

        vm.recordLogs();
        ActionGate.TypedGateResult memory resRevoked = gate.executeTypedAction(reqRevoked);

        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resRevoked.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 8. `TOOL_CALL` falha fechado com `REJECTED_UNPINNED_SKILL` quando `pinnedSkillRegistry` não está configurado ou reverte.
    function test_tool_call_fails_closed_when_registry_unset_or_reverting() public {
        // Gate sem PinnedSkillRegistry configurado.
        ActionGate unsetGate =
            new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        ActionGate.TypedActionRequest memory reqUnset = _buildSignedTypedRequest(
            unsetGate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.TypedGateResult memory resUnset = unsetGate.executeTypedAction(reqUnset);
        assertFalse(resUnset.approved);
        assertEq(resUnset.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        // Gate apontando para registro que reverte.
        RevertingPinnedSkillRegistry revertingRegistry = new RevertingPinnedSkillRegistry();
        unsetGate.setPinnedSkillRegistry(PinnedSkillRegistry(address(revertingRegistry)));

        ActionGate.TypedGateResult memory resReverting = unsetGate.executeTypedAction(reqUnset);
        assertFalse(resReverting.approved);
        assertEq(resReverting.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
    }

    /// 9. Ações não-`TOOL_CALL` (`ActionType.CHAT` e `executeAction` legado) não exigem pin de skill.
    function test_non_tool_call_actions_do_not_require_skill_pin() public {
        // Mesmo em um gate sem PinnedSkillRegistry configurado, ActionType.CHAT deve aprovar.
        ActionGate unsetGate =
            new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);

        ActionGate.TypedActionRequest memory chatReq = _buildSignedTypedRequest(
            unsetGate, 1, ActionGate.ActionType.CHAT, "", bytes32(0)
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 2);
        ActionGate.TypedGateResult memory chatRes = unsetGate.executeTypedAction(chatReq);

        assertTrue(chatRes.approved);
        assertEq(chatRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(chatRes.skillHash, bytes32(0));
        assertTrue(chatRes.receiptHash != bytes32(0));

        // Caminho legado `executeAction` continua funcionando sem pin de skill.
        bytes32 legacyDigest = unsetGate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 2, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, legacyDigest);
        ActionGate.GateResult memory legacyRes = unsetGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            abi.encodePacked(r, s, v),
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertTrue(legacyRes.approved);
        assertEq(legacyRes.reasonCode, ReasonCodes.APPROVED);
    }

    /// 10. `revokeSkill` é restrito a `onlyRelayer` e valida entradas vazias/nulas.
    function test_revoke_skill_restricted_to_only_relayer_and_guards() public {
        bytes32 reasonHash = keccak256("CVE-2026-JUNO-SKILL-COMPROMISED");

        vm.prank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedRelayer.selector);
        skillRegistry.revokeSkill(DAPP_NAME, skillHashV1, reasonHash);

        // Pin continua intacto e skill não está revogado após chamada não autorizada.
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV1));
        assertFalse(skillRegistry.isRevoked(DAPP_NAME, skillHashV1));

        vm.startPrank(relayer);
        vm.expectRevert(PinnedSkillRegistry.EmptyDappName.selector);
        skillRegistry.revokeSkill("", skillHashV1, reasonHash);

        vm.expectRevert(PinnedSkillRegistry.ZeroSkillHash.selector);
        skillRegistry.revokeSkill(DAPP_NAME, bytes32(0), reasonHash);
        vm.stopPrank();
    }

    /// 11. `revokeSkill` emite `SkillRevoked`, limpa pin ativo, expõe `reasonHash`/`revokedAt` e impede re-pin.
    function test_revoke_skill_clears_pin_emits_event_and_prevents_repin() public {
        bytes32 dappKey = keccak256(bytes(DAPP_NAME));
        bytes32 reasonHash = keccak256("GOVERNANCE_REVOCATION_POLICY_001");
        uint256 revokeTimestamp = 1_700_000_000;

        vm.prank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV1));
        assertFalse(skillRegistry.isRevoked(DAPP_NAME, skillHashV1));

        vm.warp(revokeTimestamp);

        vm.prank(relayer);
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillRevoked(dappKey, skillHashV1, reasonHash, revokeTimestamp);
        skillRegistry.revokeSkill(DAPP_NAME, skillHashV1, reasonHash);

        // Pin ativo foi limpo e `isPinned` retorna `false`.
        assertFalse(skillRegistry.isPinned(DAPP_NAME, skillHashV1));
        assertEq(skillRegistry.pinnedHashes(dappKey), bytes32(0));
        assertEq(skillRegistry.pinnedVersions(dappKey), 0);

        // `isRevoked` e getters expõem `reasonHash` e `revokedAt`.
        assertTrue(skillRegistry.isRevoked(DAPP_NAME, skillHashV1));
        assertFalse(skillRegistry.isRevoked(DAPP_NAME, bytes32(0)));
        assertFalse(skillRegistry.isRevoked("", skillHashV1));

        (bool revoked, bytes32 storedReason, uint256 storedAt) =
            skillRegistry.getRevocation(DAPP_NAME, skillHashV1);
        assertTrue(revoked);
        assertEq(storedReason, reasonHash);
        assertEq(storedAt, revokeTimestamp);

        (bool mapRevoked, bytes32 mapReason, uint256 mapAt) =
            skillRegistry.revocations(dappKey, skillHashV1);
        assertTrue(mapRevoked);
        assertEq(mapReason, reasonHash);
        assertEq(mapAt, revokeTimestamp);

        // Re-pinar o hash revogado deve falhar com `SkillAlreadyRevoked`.
        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.SkillAlreadyRevoked.selector);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 2);

        // Pinar uma nova versão não revogada (v2) continua permitido.
        vm.prank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV2));
        assertFalse(skillRegistry.isPinned(DAPP_NAME, skillHashV1));
        assertTrue(skillRegistry.isRevoked(DAPP_NAME, skillHashV1));

        // Revogar um hash diferente do pin ativo não limpa o pin ativo (v2).
        bytes32 otherReason = keccak256("PREEMPTIVE_BLACKLIST");
        vm.prank(relayer);
        skillRegistry.revokeSkill(DAPP_NAME, unpinnedSkillHash, otherReason);
        assertTrue(skillRegistry.isRevoked(DAPP_NAME, unpinnedSkillHash));
        assertTrue(skillRegistry.isPinned(DAPP_NAME, skillHashV2));
    }

    /// 12. `ActionGate` rejeita `TOOL_CALL` com skill revogado usando `REJECTED_REVOKED_SKILL` (distinto de `REJECTED_UNPINNED_SKILL`).
    function test_tool_call_with_revoked_skill_rejected_with_distinct_reason_code() public {
        assertTrue(ReasonCodes.REJECTED_REVOKED_SKILL != ReasonCodes.REJECTED_UNPINNED_SKILL);

        bytes32 reasonHash = keccak256("MALICIOUS_PAYLOAD_DETECTED");

        // 1. Skill pinado e depois revogado → rejeitado com REJECTED_REVOKED_SKILL.
        vm.startPrank(relayer);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);
        skillRegistry.revokeSkill(DAPP_NAME, skillHashV1, reasonHash);
        vm.stopPrank();

        ActionGate.TypedActionRequest memory reqRevoked = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.TypedGateResult memory resRevoked = gate.executeTypedAction(reqRevoked);

        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(resRevoked.receiptHash, bytes32(0));
        assertEq(resRevoked.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);

        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Skill nunca pinado: antes da revogação retorna REJECTED_UNPINNED_SKILL;
        //    após revogação retorna REJECTED_REVOKED_SKILL (precedência de `isRevoked` sobre `isPinned`).
        ActionGate.TypedActionRequest memory reqNeverPinned = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, unpinnedSkillHash
        );

        ActionGate.TypedGateResult memory resUnpinned = gate.executeTypedAction(reqNeverPinned);
        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        vm.prank(relayer);
        skillRegistry.revokeSkill(DAPP_NAME, unpinnedSkillHash, reasonHash);

        ActionGate.TypedGateResult memory resNowRevoked = gate.executeTypedAction(reqNeverPinned);
        assertFalse(resNowRevoked.approved);
        assertEq(resNowRevoked.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(gate.lastNonce(signerKey), 0);
    }
}

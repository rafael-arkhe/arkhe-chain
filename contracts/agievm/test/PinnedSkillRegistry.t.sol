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

/// @notice Mock que reverte em `verifySkill` para validar modo fail-closed do `ActionGate`.
contract RevertingPinnedSkillRegistry {
    function verifySkill(string calldata, bytes32) external pure returns (bytes32) {
        revert("PINNED_SKILL_REGISTRY_UNAVAILABLE");
    }
}

/// @notice Mock permissivo que retorna `APPROVED` mesmo para `bytes32(0)` para validar defesa em profundidade do `ActionGate`.
contract PermissiveMockSkillRegistry {
    function verifySkill(string calldata, bytes32) external pure returns (bytes32) {
        return bytes32("APPROVED");
    }
}

/// @title PinnedSkillRegistryTest
/// @notice Testes unitários e de integração do `PinnedSkillRegistry` (v1.3) e verificação `_verifySkillPin` no `ActionGate`.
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
    bytes32 private wrongSkillHash;

    address private relayer = address(0x2222);
    address private governance = address(0x3333);
    address private attacker = address(0xBAD1);
    address private signer;

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    PinnedSkillRegistry private skillRegistry;
    ActionGate private gate;

    event SkillPinned(bytes32 indexed dappKey, bytes32 skillHash, uint256 version);
    event SkillRevoked(
        bytes32 indexed dappKey, bytes32 reasonHash, uint256 revokedAt, bool emergency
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
        wrongSkillHash = sha256("ipfs://unverified-malicious-skill.md");

        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-juno", DEFAULT_REPLY, keccak256("salt-juno"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        skillRegistry = new PinnedSkillRegistry(relayer, governance);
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

    /// 1. Construtor rejeita endereços zero para `_relayer` ou `_governance` e expõe ambos como imutáveis.
    function test_constructor_guards_and_immutables() public {
        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(address(0), governance);

        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(relayer, address(0));

        assertEq(skillRegistry.relayer(), relayer);
        assertEq(skillRegistry.governance(), governance);
    }

    /// 2. `pinSkill` e `revokeSkill` são estritamente restritos a `onlyGovernance` (rejeitando inclusive `relayer` e `attacker`).
    function test_pin_and_revoke_restricted_to_only_governance() public {
        bytes32 reasonHash = keccak256("CVE-2026-JUNO-SKILL-COMPROMISED");

        // `relayer` NÃO pode pinar.
        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        // `attacker` NÃO pode pinar.
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        // `governance` pode pinar.
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));

        // `relayer` NÃO pode revogar.
        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        // `attacker` NÃO pode revogar.
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        // Estado permanece PINNED após tentativas não autorizadas.
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));
    }

    /// 3. `pinSkill` reverte com `ALREADY_PINNED` em pin duplicado e valida `dappName` vazio e `skillHash == bytes32(0)`.
    function test_pin_skill_guards_and_already_pinned_revert() public {
        bytes32 dappKey = keccak256(bytes(DAPP_NAME));

        vm.startPrank(governance);

        vm.expectRevert(PinnedSkillRegistry.EmptyDappName.selector);
        skillRegistry.pinSkill("", skillHashV1, 1);

        vm.expectRevert(PinnedSkillRegistry.ZeroSkillHash.selector);
        skillRegistry.pinSkill(DAPP_NAME, bytes32(0), 1);

        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillPinned(dappKey, skillHashV1, 1);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        (
            bytes32 storedHash,
            uint256 storedVersion,
            PinnedSkillRegistry.SkillState storedState,
            bytes32 storedReason,
            uint256 storedRevokedAt,
            bool storedEmergency
        ) = skillRegistry.records(dappKey);
        assertEq(storedHash, skillHashV1);
        assertEq(storedVersion, 1);
        assertEq(uint8(storedState), uint8(PinnedSkillRegistry.SkillState.PINNED));
        assertEq(storedReason, bytes32(0));
        assertEq(storedRevokedAt, 0);
        assertFalse(storedEmergency);
        assertEq(skillRegistry.emergencyRevokeDeadline(dappKey), 0);

        // Pin duplicado enquanto já está PINNED deve reverter com "ALREADY_PINNED".
        vm.expectRevert("ALREADY_PINNED");
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);

        vm.stopPrank();
    }

    /// 4. `revokeSkill` reverte com `NOT_PINNED` quando não pinado (UNPINNED ou REVOKED), emite `SkillRevoked` e permite re-pin limpo por governança.
    function test_revoke_skill_state_machine_and_not_pinned_revert() public {
        bytes32 dappKey = keccak256(bytes(DAPP_NAME));
        bytes32 reasonHash = keccak256("GOVERNANCE_REVOCATION_POLICY_001");
        uint256 revokeTimestamp = 1_700_000_000;

        vm.startPrank(governance);

        // Reverte em `dappName` vazio.
        vm.expectRevert(PinnedSkillRegistry.EmptyDappName.selector);
        skillRegistry.revokeSkill("", reasonHash);

        // Reverte com "NOT_PINNED" quando está UNPINNED.
        vm.expectRevert("NOT_PINNED");
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        // Pina v1 e depois revoga.
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        vm.warp(revokeTimestamp);
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillRevoked(dappKey, reasonHash, revokeTimestamp, false);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        (
            bytes32 storedHash,
            uint256 storedVersion,
            PinnedSkillRegistry.SkillState storedState,
            bytes32 storedReason,
            uint256 storedRevokedAt,
            bool storedEmergency
        ) = skillRegistry.records(dappKey);
        assertEq(storedHash, skillHashV1);
        assertEq(storedVersion, 1);
        assertEq(uint8(storedState), uint8(PinnedSkillRegistry.SkillState.REVOKED));
        assertEq(storedReason, reasonHash);
        assertEq(storedRevokedAt, revokeTimestamp);
        assertFalse(storedEmergency);
        assertEq(skillRegistry.emergencyRevokeDeadline(dappKey), 0);

        // Revogar novamente enquanto já está REVOKED deve reverter com "NOT_PINNED".
        vm.expectRevert("NOT_PINNED");
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        // Governança pode pinar nova versão auditada (v2) a partir de REVOKED, limpando metadados de revogação.
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillPinned(dappKey, skillHashV2, 2);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);

        (storedHash, storedVersion, storedState, storedReason, storedRevokedAt, storedEmergency) =
            skillRegistry.records(dappKey);
        assertEq(storedHash, skillHashV2);
        assertEq(storedVersion, 2);
        assertEq(uint8(storedState), uint8(PinnedSkillRegistry.SkillState.PINNED));
        assertEq(storedReason, bytes32(0));
        assertEq(storedRevokedAt, 0);
        assertFalse(storedEmergency);
        assertEq(skillRegistry.emergencyRevokeDeadline(dappKey), 0);

        vm.stopPrank();
    }

    /// 5. `verifySkill` cobre todos os quatro retornos exatos da especificação v1.2.
    function test_verify_skill_all_four_outcomes() public {
        bytes32 reasonHash = keccak256("MALICIOUS_PAYLOAD_DETECTED");

        // 1. UNPINNED (incluindo dappName vazio e skillHash == bytes32(0)).
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("REJECTED_UNPINNED_SKILL")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, bytes32(0)), bytes32("REJECTED_UNPINNED_SKILL")
        );
        assertEq(skillRegistry.verifySkill("", skillHashV1), bytes32("REJECTED_UNPINNED_SKILL"));

        // 2. PINNED: mismatch para hash diferente ou bytes32(0); APPROVED para hash exato.
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, wrongSkillHash),
            bytes32("REJECTED_SKILL_HASH_MISMATCH")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, bytes32(0)),
            bytes32("REJECTED_SKILL_HASH_MISMATCH")
        );
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));

        // 3. REVOKED: retorna REJECTED_REVOKED_SKILL independentemente do skillHash passado.
        vm.prank(governance);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("REJECTED_REVOKED_SKILL")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, wrongSkillHash), bytes32("REJECTED_REVOKED_SKILL")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, bytes32(0)), bytes32("REJECTED_REVOKED_SKILL")
        );
    }

    /// 6. `setPinnedSkillRegistry` é restrito ao deployer e rejeita endereço zero.
    function test_set_pinned_skill_registry_guards() public {
        vm.prank(attacker);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setPinnedSkillRegistry(skillRegistry);

        vm.expectRevert(ActionGate.ZeroAddress.selector);
        gate.setPinnedSkillRegistry(PinnedSkillRegistry(address(0)));
    }

    /// 7. `ActionGate` aprova `TOOL_CALL` com skill pinado, invoca `chat()` e inclui `skill_hash` no recibo emitido.
    function test_tool_call_approved_emits_skill_hash_in_receipt() public {
        vm.prank(governance);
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

    /// 8. `ActionGate` rejeita `TOOL_CALL` fail-closed para `UNPINNED`, `SKILL_HASH_MISMATCH` (incluindo `bytes32(0)`) e `REVOKED`.
    function test_tool_call_rejected_fail_closed_for_unpinned_mismatch_and_revoked() public {
        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));

        // 1. UNPINNED → REJECTED_UNPINNED_SKILL.
        ActionGate.TypedActionRequest memory reqUnpinned = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.TypedGateResult memory resUnpinned = gate.executeTypedAction(reqUnpinned);

        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, bytes32("REJECTED_UNPINNED_SKILL"));
        assertEq(resUnpinned.receiptHash, bytes32(0));
        assertEq(resUnpinned.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. PINNED com hash diferente → REJECTED_SKILL_HASH_MISMATCH.
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        ActionGate.TypedActionRequest memory reqMismatch = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, wrongSkillHash
        );
        vm.recordLogs();
        ActionGate.TypedGateResult memory resMismatch = gate.executeTypedAction(reqMismatch);

        assertFalse(resMismatch.approved);
        assertEq(resMismatch.reasonCode, bytes32("REJECTED_SKILL_HASH_MISMATCH"));
        assertEq(resMismatch.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(signerKey), 0);

        // 3. PINNED com skillHash == bytes32(0) → REJECTED_SKILL_HASH_MISMATCH.
        ActionGate.TypedActionRequest memory reqZeroHash = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, bytes32(0)
        );
        vm.recordLogs();
        ActionGate.TypedGateResult memory resZeroHash = gate.executeTypedAction(reqZeroHash);

        assertFalse(resZeroHash.approved);
        assertEq(resZeroHash.reasonCode, bytes32("REJECTED_SKILL_HASH_MISMATCH"));
        assertEq(resZeroHash.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4. REVOKED → REJECTED_REVOKED_SKILL.
        bytes32 reasonHash = keccak256("MALICIOUS_PAYLOAD_DETECTED");
        vm.prank(governance);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        ActionGate.TypedActionRequest memory reqRevoked = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        vm.recordLogs();
        ActionGate.TypedGateResult memory resRevoked = gate.executeTypedAction(reqRevoked);

        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, bytes32("REJECTED_REVOKED_SKILL"));
        assertEq(resRevoked.receiptHash, bytes32(0));
        assertEq(resRevoked.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 9. `TOOL_CALL` falha fechado quando `pinnedSkillRegistry` não está configurado, reverte ou retorna `APPROVED` para `bytes32(0)`.
    function test_tool_call_fails_closed_when_registry_unset_reverting_or_permissive_zero_hash()
        public
    {
        ActionGate unsetGate =
            new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        ActionGate.TypedActionRequest memory reqUnset = _buildSignedTypedRequest(
            unsetGate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.TypedGateResult memory resUnset = unsetGate.executeTypedAction(reqUnset);
        assertFalse(resUnset.approved);
        assertEq(resUnset.reasonCode, bytes32("REJECTED_UNPINNED_SKILL"));

        // Registro que reverte falha fechado.
        RevertingPinnedSkillRegistry revertingRegistry = new RevertingPinnedSkillRegistry();
        unsetGate.setPinnedSkillRegistry(PinnedSkillRegistry(address(revertingRegistry)));

        ActionGate.TypedGateResult memory resReverting = unsetGate.executeTypedAction(reqUnset);
        assertFalse(resReverting.approved);
        assertEq(resReverting.reasonCode, bytes32("REJECTED_UNPINNED_SKILL"));

        // Defesa em profundidade: mesmo com registro permissivo, `skillHash == bytes32(0)` falha fechado.
        PermissiveMockSkillRegistry permissiveRegistry = new PermissiveMockSkillRegistry();
        unsetGate.setPinnedSkillRegistry(PinnedSkillRegistry(address(permissiveRegistry)));

        ActionGate.TypedActionRequest memory reqZeroHash = _buildSignedTypedRequest(
            unsetGate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, bytes32(0)
        );
        ActionGate.TypedGateResult memory resZeroHash = unsetGate.executeTypedAction(reqZeroHash);
        assertFalse(resZeroHash.approved);
        assertEq(resZeroHash.reasonCode, bytes32("REJECTED_SKILL_HASH_MISMATCH"));
    }

    /// 10. Ações não-`TOOL_CALL` (`ActionType.CHAT` e `executeAction` legado) não exigem pin de skill.
    function test_non_tool_call_actions_do_not_require_skill_pin() public {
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

    /// 11. `emergencyRevokeSkill` é restrito a `onlyRelayer` (rejeitando governança e atacantes) e valida `NOT_PINNED` / `EmptyDappName`.
    function test_emergency_revoke_restricted_to_only_relayer_and_guards() public {
        bytes32 reasonHash = keccak256("EMERGENCY_EXPLOIT_ACTIVE");

        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        // `governance` NÃO pode chamar `emergencyRevokeSkill`.
        vm.prank(governance);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedRelayer.selector);
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);

        // `attacker` NÃO pode chamar `emergencyRevokeSkill`.
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedRelayer.selector);
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);

        // `relayer` com `dappName` vazio reverte com `EmptyDappName`.
        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.EmptyDappName.selector);
        skillRegistry.emergencyRevokeSkill("", reasonHash);

        // `relayer` em dApp não pinado reverte com `"NOT_PINNED"`.
        vm.prank(relayer);
        vm.expectRevert("NOT_PINNED");
        skillRegistry.emergencyRevokeSkill("juno.unpinned.v1", reasonHash);

        // Estado do dApp pinado permanece inalterado.
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));
    }

    /// 12. `emergencyRevokeSkill` define estado `REVOKED` com `emergency == true`, prazo de 48h, emite `SkillRevoked(..., true)`, bloqueia `ActionGate` com `REJECTED_REVOKED_SKILL` e permite restauração pela governança via `pinSkill`.
    function test_emergency_revoke_blocks_action_gate_and_governance_restores_via_pin_skill()
        public
    {
        bytes32 dappKey = keccak256(bytes(DAPP_NAME));
        bytes32 reasonHash = keccak256("EMERGENCY_COMPROMISED_SKILL_001");
        uint256 emergencyTimestamp = 1_700_100_000;
        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));

        // Governança pina v1 inicialmente.
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        // Relayer aciona revogação emergencial.
        vm.warp(emergencyTimestamp);
        vm.prank(relayer);
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillRevoked(dappKey, reasonHash, emergencyTimestamp, true);
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);

        (
            bytes32 storedHash,
            uint256 storedVersion,
            PinnedSkillRegistry.SkillState storedState,
            bytes32 storedReason,
            uint256 storedRevokedAt,
            bool storedEmergency
        ) = skillRegistry.records(dappKey);
        assertEq(storedHash, skillHashV1);
        assertEq(storedVersion, 1);
        assertEq(uint8(storedState), uint8(PinnedSkillRegistry.SkillState.REVOKED));
        assertEq(storedReason, reasonHash);
        assertEq(storedRevokedAt, emergencyTimestamp);
        assertTrue(storedEmergency);
        assertEq(skillRegistry.emergencyRevokeDeadline(dappKey), emergencyTimestamp + 48 hours);

        // Chamada repetida de `emergencyRevokeSkill` enquanto já está REVOKED reverte com `"NOT_PINNED"`.
        vm.prank(relayer);
        vm.expectRevert("NOT_PINNED");
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);

        // `ActionGate` rejeita `TOOL_CALL` com `REJECTED_REVOKED_SKILL` sem invocar `chat()` nem consumir nonce.
        // Ao longo de todo o teste, `chat(PROMPT)` deve ser invocado exatamente 1 vez (apenas após restauração).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);

        ActionGate.TypedActionRequest memory reqBlocked = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        vm.recordLogs();
        ActionGate.TypedGateResult memory resBlocked = gate.executeTypedAction(reqBlocked);

        assertFalse(resBlocked.approved);
        assertEq(resBlocked.reasonCode, bytes32("REJECTED_REVOKED_SKILL"));
        assertEq(resBlocked.receiptHash, bytes32(0));
        assertEq(resBlocked.chatSeed, bytes32(0));
        assertEq(resBlocked.reply.length, 0);
        assertEq(resBlocked.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(signerKey), 0);

        // Governança restaura o dApp via `pinSkill`, limpando estado emergencial e prazo.
        vm.prank(governance);
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillPinned(dappKey, skillHashV2, 2);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);

        (storedHash, storedVersion, storedState, storedReason, storedRevokedAt, storedEmergency) =
            skillRegistry.records(dappKey);
        assertEq(storedHash, skillHashV2);
        assertEq(storedVersion, 2);
        assertEq(uint8(storedState), uint8(PinnedSkillRegistry.SkillState.PINNED));
        assertEq(storedReason, bytes32(0));
        assertEq(storedRevokedAt, 0);
        assertFalse(storedEmergency);
        assertEq(skillRegistry.emergencyRevokeDeadline(dappKey), 0);
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV2), bytes32("APPROVED"));

        // `ActionGate` volta a aprovar `TOOL_CALL` com o novo skill pinado.
        ActionGate.TypedActionRequest memory reqRestored = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV2
        );
        ActionGate.TypedGateResult memory resRestored = gate.executeTypedAction(reqRestored);

        assertTrue(resRestored.approved);
        assertEq(resRestored.reasonCode, ReasonCodes.APPROVED);
        assertEq(resRestored.skillHash, skillHashV2);
        assertTrue(resRestored.receiptHash != bytes32(0));
        assertEq(gate.lastNonce(signerKey), 1);
    }
}

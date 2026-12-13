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

/// @title PinnedSkillRegistryTest
/// @notice Testes unitários e de integração do `PinnedSkillRegistry` (v1.2/v1.3) e `_verifySkillPin` no `ActionGate`.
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
        unpinnedSkillHash = sha256("ipfs://unverified-malicious-skill.md");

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

    /// 1. Construtor rejeita endereços zero para `_relayer` ou `_governance` e expõe imutáveis.
    function test_constructor_reverts_on_zero_addresses() public {
        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(address(0), governance);

        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(relayer, address(0));

        assertEq(skillRegistry.relayer(), relayer);
        assertEq(skillRegistry.governance(), governance);
    }

    /// 2. `pinSkill` e `revokeSkill` são estritamente restritos a `onlyGovernance` (nunca `relayer` ou terceiros).
    function test_pin_and_revoke_restricted_to_only_governance() public {
        bytes32 reasonHash = keccak256("GOV_REVOCATION_REASON");

        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));

        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedGovernance.selector);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        // Pin permanece intacto após tentativas não autorizadas.
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));
    }

    /// 3. `emergencyRevokeSkill` é estritamente restrito a `onlyRelayer` (nem `governance` nem terceiros podem chamar).
    function test_emergency_revoke_restricted_to_only_relayer() public {
        bytes32 reasonHash = keccak256("EMERGENCY_INCIDENT_001");

        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedRelayer.selector);
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);

        vm.prank(governance);
        vm.expectRevert(PinnedSkillRegistry.UnauthorizedRelayer.selector);
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);

        // Pin permanece intacto após tentativas não autorizadas.
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));
    }

    /// 4. Ciclo de vida `UNPINNED -> PINNED -> REVOKED`, `ALREADY_PINNED`, `NOT_PINNED` e validações de entrada.
    function test_state_machine_already_pinned_not_pinned_and_guards() public {
        bytes32 dappKey = keccak256(bytes(DAPP_NAME));
        bytes32 reasonHash = keccak256("GOVERNANCE_POLICY_REVOKE");
        uint256 revokeTimestamp = 1_700_000_000;

        // Estado inicial UNPINNED: revokeSkill e emergencyRevokeSkill revertem com NOT_PINNED.
        vm.prank(governance);
        vm.expectRevert(bytes("NOT_PINNED"));
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        vm.prank(relayer);
        vm.expectRevert(bytes("NOT_PINNED"));
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);

        vm.startPrank(governance);

        vm.expectRevert(PinnedSkillRegistry.EmptyDappName.selector);
        skillRegistry.pinSkill("", skillHashV1, 1);

        vm.expectRevert(PinnedSkillRegistry.ZeroSkillHash.selector);
        skillRegistry.pinSkill(DAPP_NAME, bytes32(0), 1);

        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillPinned(dappKey, skillHashV1, 1);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        {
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
        }

        // Tentar pinar novamente enquanto PINNED deve reverter com ALREADY_PINNED.
        vm.expectRevert(bytes("ALREADY_PINNED"));
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);

        // Revogação por governança transita PINNED -> REVOKED com emergency = false e deadline = 0.
        vm.warp(revokeTimestamp);
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillRevoked(dappKey, reasonHash, revokeTimestamp, false);
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        {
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
        }

        // Revogar novamente quando já está REVOKED deve reverter com NOT_PINNED.
        vm.expectRevert(bytes("NOT_PINNED"));
        skillRegistry.revokeSkill(DAPP_NAME, reasonHash);

        vm.stopPrank();

        // emergencyRevokeSkill também reverte com NOT_PINNED quando já está REVOKED.
        vm.prank(relayer);
        vm.expectRevert(bytes("NOT_PINNED"));
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, reasonHash);
    }

    /// 5. `emergencyRevokeSkill` define `emergency = true`, `+48 hours` em `emergencyRevokeDeadline`, emite `SkillRevoked(..., true)` e governança pode restaurar via `pinSkill`.
    function test_emergency_revoke_deadline_and_governance_restore() public {
        bytes32 dappKey = keccak256(bytes(DAPP_NAME));
        bytes32 incidentReason = keccak256("CVE-2026-JUNO-EMERGENCY");
        uint256 incidentTimestamp = 1_750_000_000;

        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        vm.warp(incidentTimestamp);
        vm.prank(relayer);
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillRevoked(dappKey, incidentReason, incidentTimestamp, true);
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, incidentReason);

        {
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
            assertEq(storedReason, incidentReason);
            assertEq(storedRevokedAt, incidentTimestamp);
            assertTrue(storedEmergency);
        }
        assertEq(skillRegistry.emergencyRevokeDeadline(dappKey), incidentTimestamp + 48 hours);
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("REJECTED_REVOKED_SKILL")
        );

        // Governança restaura com v2 via `pinSkill`, limpando campos de revogação e deadline.
        vm.prank(governance);
        vm.expectEmit(true, false, false, true, address(skillRegistry));
        emit SkillPinned(dappKey, skillHashV2, 2);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);

        {
            (
                bytes32 storedHash,
                uint256 storedVersion,
                PinnedSkillRegistry.SkillState storedState,
                bytes32 storedReason,
                uint256 storedRevokedAt,
                bool storedEmergency
            ) = skillRegistry.records(dappKey);
            assertEq(storedHash, skillHashV2);
            assertEq(storedVersion, 2);
            assertEq(uint8(storedState), uint8(PinnedSkillRegistry.SkillState.PINNED));
            assertEq(storedReason, bytes32(0));
            assertEq(storedRevokedAt, 0);
            assertFalse(storedEmergency);
        }
        assertEq(skillRegistry.emergencyRevokeDeadline(dappKey), 0);
        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV2), bytes32("APPROVED"));
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, skillHashV1),
            bytes32("REJECTED_SKILL_HASH_MISMATCH")
        );
    }

    /// 6. `verifySkill` retorna todos os códigos canônicos (`REJECTED_UNPINNED_SKILL`, `REJECTED_REVOKED_SKILL`, `REJECTED_SKILL_HASH_MISMATCH`, `APPROVED`).
    function test_verify_skill_all_reason_codes() public {
        // dApp vazio ou não pinado -> REJECTED_UNPINNED_SKILL.
        assertEq(skillRegistry.verifySkill("", skillHashV1), bytes32("REJECTED_UNPINNED_SKILL"));
        assertEq(skillRegistry.verifySkill("", bytes32(0)), bytes32("REJECTED_UNPINNED_SKILL"));
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("REJECTED_UNPINNED_SKILL")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, bytes32(0)), bytes32("REJECTED_UNPINNED_SKILL")
        );

        // Após pin -> APPROVED para hash exato, REJECTED_SKILL_HASH_MISMATCH para zero ou divergente.
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        assertEq(skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("APPROVED"));
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, bytes32(0)),
            bytes32("REJECTED_SKILL_HASH_MISMATCH")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, unpinnedSkillHash),
            bytes32("REJECTED_SKILL_HASH_MISMATCH")
        );

        // Após revogação -> REJECTED_REVOKED_SKILL inclusive para hash zero ou divergente.
        vm.prank(governance);
        skillRegistry.revokeSkill(DAPP_NAME, keccak256("REVOKED"));

        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, skillHashV1), bytes32("REJECTED_REVOKED_SKILL")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, bytes32(0)), bytes32("REJECTED_REVOKED_SKILL")
        );
        assertEq(
            skillRegistry.verifySkill(DAPP_NAME, unpinnedSkillHash),
            bytes32("REJECTED_REVOKED_SKILL")
        );
    }

    /// 7. `setPinnedSkillRegistry` é restrito ao deployer e rejeita endereço zero.
    function test_set_pinned_skill_registry_guards() public {
        vm.prank(attacker);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setPinnedSkillRegistry(skillRegistry);

        vm.expectRevert(ActionGate.ZeroAddress.selector);
        gate.setPinnedSkillRegistry(PinnedSkillRegistry(address(0)));
    }

    /// 8. `TOOL_CALL` com `skill_hash` pinado aprova, chama `chat()` e inclui `skill_hash` no recibo emitido.
    function test_tool_call_with_pinned_skill_succeeds_and_emits_skill_hash() public {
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

    /// 9. `TOOL_CALL` para dApp não pinado ou vazio é rejeitado com `REJECTED_UNPINNED_SKILL`.
    function test_tool_call_with_unpinned_or_empty_dapp_rejected() public {
        ActionGate.TypedActionRequest memory reqUnpinned = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.TypedGateResult memory resUnpinned = gate.executeTypedAction(reqUnpinned);

        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resUnpinned.reasonCode, bytes32("REJECTED_UNPINNED_SKILL"));
        assertEq(resUnpinned.receiptHash, bytes32(0));
        assertEq(resUnpinned.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);

        ActionGate.TypedActionRequest memory reqEmpty = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, "", skillHashV1
        );

        vm.recordLogs();
        ActionGate.TypedGateResult memory resEmpty = gate.executeTypedAction(reqEmpty);

        assertFalse(resEmpty.approved);
        assertEq(resEmpty.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(vm.getRecordedLogs().length, 0);

        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 10. `TOOL_CALL` com `skill_hash == bytes32(0)` ou divergente em dApp pinado é rejeitado com `REJECTED_SKILL_HASH_MISMATCH`.
    function test_tool_call_with_zero_or_mismatched_skill_hash_rejected_mismatch() public {
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);

        ActionGate.TypedActionRequest memory reqZero = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, bytes32(0)
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.TypedGateResult memory resZero = gate.executeTypedAction(reqZero);

        assertFalse(resZero.approved);
        assertEq(resZero.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(resZero.reasonCode, bytes32("REJECTED_SKILL_HASH_MISMATCH"));
        assertEq(resZero.receiptHash, bytes32(0));
        assertEq(resZero.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);

        ActionGate.TypedActionRequest memory reqMismatch = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, unpinnedSkillHash
        );

        vm.recordLogs();
        ActionGate.TypedGateResult memory resMismatch = gate.executeTypedAction(reqMismatch);

        assertFalse(resMismatch.approved);
        assertEq(resMismatch.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(resMismatch.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);

        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 11. `ActionGate` rejeita `TOOL_CALL` com `REJECTED_REVOKED_SKILL` após revogação regular ou emergencial, e volta a aprovar após restauração pela governança.
    function test_tool_call_revoked_and_emergency_revoked_then_restored() public {
        assertTrue(ReasonCodes.REJECTED_REVOKED_SKILL != ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertTrue(ReasonCodes.REJECTED_REVOKED_SKILL != ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);

        bytes32 signerKey =
            keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));

        // 1. Pin + revogação por governança -> REJECTED_REVOKED_SKILL.
        vm.startPrank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV1, 1);
        skillRegistry.revokeSkill(DAPP_NAME, keccak256("MALICIOUS_PAYLOAD_DETECTED"));
        vm.stopPrank();

        ActionGate.TypedActionRequest memory reqV1 = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        vm.recordLogs();
        ActionGate.TypedGateResult memory resGovRevoked = gate.executeTypedAction(reqV1);

        assertFalse(resGovRevoked.approved);
        assertEq(resGovRevoked.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(resGovRevoked.reasonCode, bytes32("REJECTED_REVOKED_SKILL"));
        assertEq(resGovRevoked.receiptHash, bytes32(0));
        assertEq(resGovRevoked.skillHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Governança restaura com v2 e relayer aciona revogação emergencial -> REJECTED_REVOKED_SKILL.
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 2);

        vm.prank(relayer);
        skillRegistry.emergencyRevokeSkill(DAPP_NAME, keccak256("EMERGENCY_HALT"));

        ActionGate.TypedActionRequest memory reqV2 = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV2
        );
        ActionGate.TypedGateResult memory resEmergency = gate.executeTypedAction(reqV2);

        assertFalse(resEmergency.approved);
        assertEq(resEmergency.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(gate.lastNonce(signerKey), 0);

        // 3. Governança restaura novamente via pinSkill -> TOOL_CALL volta a aprovar.
        vm.prank(governance);
        skillRegistry.pinSkill(DAPP_NAME, skillHashV2, 3);

        ActionGate.TypedGateResult memory resRestored = gate.executeTypedAction(reqV2);
        assertTrue(resRestored.approved);
        assertEq(resRestored.reasonCode, ReasonCodes.APPROVED);
        assertEq(resRestored.skillHash, skillHashV2);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 12. `TOOL_CALL` falha fechado com `REJECTED_UNPINNED_SKILL` quando `pinnedSkillRegistry` não está configurado, não tem código ou reverte.
    function test_tool_call_fails_closed_when_registry_unset_codeless_or_reverting() public {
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

        // Gate apontando para endereço EOA sem código.
        unsetGate.setPinnedSkillRegistry(PinnedSkillRegistry(address(0x9999)));
        ActionGate.TypedGateResult memory resCodeless = unsetGate.executeTypedAction(reqUnset);
        assertFalse(resCodeless.approved);
        assertEq(resCodeless.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        // Gate apontando para registro que reverte.
        RevertingPinnedSkillRegistry revertingRegistry = new RevertingPinnedSkillRegistry();
        unsetGate.setPinnedSkillRegistry(PinnedSkillRegistry(address(revertingRegistry)));

        ActionGate.TypedGateResult memory resReverting = unsetGate.executeTypedAction(reqUnset);
        assertFalse(resReverting.approved);
        assertEq(resReverting.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
    }

    /// 13. Ações não-`TOOL_CALL` (`ActionType.CHAT` e `executeAction` legado) não exigem pin de skill.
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
}

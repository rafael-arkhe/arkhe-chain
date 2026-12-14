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
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

/// @notice Mock que reverte em `verifySkill` para validar o comportamento fail-closed do `ActionGate`.
contract RevertingPinnedSkillRegistry {
    function verifySkill(bytes32, bytes32) external pure returns (bool, bytes32) {
        revert("PINNED_SKILL_REGISTRY_UNAVAILABLE");
    }
}

/// @title PinnedSkillRegistryTest
/// @notice Testes unitários e de integração do `PinnedSkillRegistry` (`onlyGovernance`, `onlyRelayer` 48h timelock)
///         e da integração fail-closed no `ActionGate`.
contract PinnedSkillRegistryTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-juno-skill-001");
    bytes private constant PROMPT = bytes("executar skill pinado via ActionGate");
    bytes private constant DEFAULT_REPLY = bytes("skill-executado-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-juno-deterministica");

    string private constant DAPP_NAME = "juno.swap.v1";
    bytes32 private constant SKILL_ID = keccak256(bytes(DAPP_NAME));
    bytes32 private constant UNPINNED_SKILL_ID = keccak256("juno.unpinned.v1");

    bytes32 private skillHashV1;
    bytes32 private skillHashV2;
    bytes32 private wrongSkillHash;
    bytes32 private emergencyReasonHash;

    address private governance = address(0x1111);
    address private relayer = address(0x2222);
    address private newRelayer = address(0x3333);
    address private attacker = address(0xBAD1);
    address private eoaNoCode = address(0x4444);
    address private signer;

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    PinnedSkillRegistry private skillRegistry;
    ActionGate private gate;

    event RelayerUpdated(address indexed previousRelayer, address indexed newRelayer);
    event SkillPinned(bytes32 indexed skillId, bytes32 indexed skillHash, uint256 pinnedAt);
    event SkillRevoked(bytes32 indexed skillId, bytes32 indexed skillHash, uint256 revokedAt);
    event EmergencyRevokeScheduled(
        bytes32 indexed skillId,
        bytes32 indexed skillHash,
        bytes32 reasonHash,
        uint256 effectiveAt
    );
    event EmergencyRevokeCancelled(bytes32 indexed skillId, bytes32 indexed skillHash);

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        skillHashV1 =
            sha256("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill-v1.md");
        skillHashV2 =
            sha256("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill-v2.md");
        wrongSkillHash = sha256("ipfs://tampered-malicious-skill.md");
        emergencyReasonHash = keccak256("CVE-2026-JUNO-SKILL-COMPROMISED");

        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-juno", DEFAULT_REPLY, keccak256("salt-juno"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        skillRegistry = new PinnedSkillRegistry(governance, relayer);
        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setGovernance(governance);
        vm.prank(governance);
        gate.setPinnedSkillRegistry(skillRegistry);
    }

    function _signerKey() internal view returns (bytes32) {
        return keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
    }

    function _signSkillAction(
        ActionGate targetGate,
        uint256 nonce,
        bytes32 skillId,
        bytes32 skillHash
    ) internal view returns (bytes memory sig) {
        bytes32 digest = targetGate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, nonce, PROMPT, skillId, skillHash
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _executeSkillAction(
        ActionGate targetGate,
        uint256 nonce,
        bytes32 skillId,
        bytes32 skillHash
    ) internal returns (ActionGate.GateResult memory) {
        bytes memory sig = _signSkillAction(targetGate, nonce, skillId, skillHash);
        return targetGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            nonce,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            skillId,
            skillHash
        );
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

    /// 1. Construtor rejeita endereços zero para `governance` e `relayer`.
    function test_constructor_reverts_on_zero_addresses() public {
        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(address(0), relayer);

        vm.expectRevert(PinnedSkillRegistry.ZeroAddress.selector);
        new PinnedSkillRegistry(governance, address(0));

        assertEq(skillRegistry.governance(), governance);
        assertEq(skillRegistry.relayer(), relayer);
        assertEq(skillRegistry.EMERGENCY_REVOKE_DELAY(), 48 hours);
    }

    /// 2. `pinSkill`, `revokeSkill` e `setRelayer` revertem com `Unauthorized` para não-governança e funcionam para `governance`.
    function test_pin_revoke_and_set_relayer_only_governance() public {
        // Não-governança (incluindo relayer e atacante) não pode pinar.
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        // Governança consegue pinar.
        vm.warp(1_700_000_000);
        vm.prank(governance);
        vm.expectEmit(true, true, false, true, address(skillRegistry));
        emit SkillPinned(SKILL_ID, skillHashV1, 1_700_000_000);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        (bool allowed, bytes32 reason) = skillRegistry.verifySkill(SKILL_ID, skillHashV1);
        assertTrue(allowed);
        assertEq(reason, ReasonCodes.APPROVED);

        // Não-governança (incluindo relayer e atacante) não pode chamar revokeSkill imediato.
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.revokeSkill(SKILL_ID);

        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.revokeSkill(SKILL_ID);

        // Não-governança não pode trocar o relayer.
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.setRelayer(newRelayer);

        // Governança atualiza o relayer.
        vm.prank(governance);
        vm.expectEmit(true, true, false, false, address(skillRegistry));
        emit RelayerUpdated(relayer, newRelayer);
        skillRegistry.setRelayer(newRelayer);
        assertEq(skillRegistry.relayer(), newRelayer);

        // Governança revoga imediatamente.
        vm.warp(1_700_000_500);
        vm.prank(governance);
        vm.expectEmit(true, true, false, true, address(skillRegistry));
        emit SkillRevoked(SKILL_ID, skillHashV1, 1_700_000_500);
        skillRegistry.revokeSkill(SKILL_ID);

        (bool allowedAfter, bytes32 reasonAfter) = skillRegistry.verifySkill(SKILL_ID, skillHashV1);
        assertFalse(allowedAfter);
        assertEq(reasonAfter, ReasonCodes.REJECTED_REVOKED_SKILL);
    }

    /// 3. `emergencyRevokeSkill` é restrito a `onlyRelayer`, mantém skill ativo em +48h-1 e revoga em +48h.
    function test_emergency_revoke_timelock_48h_enforcement() public {
        uint256 startTs = 1_700_000_000;
        vm.warp(startTs);

        vm.prank(governance);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        // Não-relayer (incluindo atacante e governança) não pode acionar emergencyRevokeSkill.
        vm.prank(attacker);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);

        vm.prank(governance);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);

        // Relayer agenda revogação emergencial com timelock de 48h (172800s).
        uint256 expectedEffectiveAt = startTs + 48 hours;
        vm.prank(relayer);
        vm.expectEmit(true, true, false, true, address(skillRegistry));
        emit EmergencyRevokeScheduled(SKILL_ID, skillHashV1, emergencyReasonHash, expectedEffectiveAt);
        skillRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);

        // Em block.timestamp + 48 hours - 1: skill continua ativo no registro e no ActionGate.
        vm.warp(expectedEffectiveAt - 1);
        (bool allowedBefore, bytes32 reasonBefore) = skillRegistry.verifySkill(SKILL_ID, skillHashV1);
        assertTrue(allowedBefore);
        assertEq(reasonBefore, ReasonCodes.APPROVED);

        ActionGate.GateResult memory resBefore = _executeSkillAction(gate, 1, SKILL_ID, skillHashV1);
        assertTrue(resBefore.approved);
        assertEq(resBefore.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(_signerKey()), 1);

        // Em block.timestamp + 48 hours: verifySkill e ActionGate retornam REJECTED_REVOKED_SKILL.
        vm.warp(expectedEffectiveAt);
        (bool allowedAtDeadline, bytes32 reasonAtDeadline) =
            skillRegistry.verifySkill(SKILL_ID, skillHashV1);
        assertFalse(allowedAtDeadline);
        assertEq(reasonAtDeadline, ReasonCodes.REJECTED_REVOKED_SKILL);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory resAtDeadline =
            _executeSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(resAtDeadline.approved);
        assertEq(resAtDeadline.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(gate.lastNonce(_signerKey()), 1);
    }

    /// 4. Governança pode cancelar `emergencyRevokeSkill` pendente antes das 48h, mantendo skill ativo após o prazo original.
    function test_governance_can_cancel_pending_emergency_revoke_before_deadline() public {
        uint256 startTs = 1_700_000_000;
        vm.warp(startTs);

        vm.prank(governance);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.prank(relayer);
        skillRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);

        // Não-governança não pode cancelar.
        vm.prank(relayer);
        vm.expectRevert(PinnedSkillRegistry.Unauthorized.selector);
        skillRegistry.cancelEmergencyRevoke(SKILL_ID);

        // Governança cancela antes das 48h.
        vm.warp(startTs + 24 hours);
        vm.prank(governance);
        vm.expectEmit(true, true, false, false, address(skillRegistry));
        emit EmergencyRevokeCancelled(SKILL_ID, skillHashV1);
        skillRegistry.cancelEmergencyRevoke(SKILL_ID);

        // Mesmo após o prazo original de 48h, o skill permanece ativo.
        vm.warp(startTs + 48 hours + 100);
        (bool allowed, bytes32 reason) = skillRegistry.verifySkill(SKILL_ID, skillHashV1);
        assertTrue(allowed);
        assertEq(reason, ReasonCodes.APPROVED);

        ActionGate.GateResult memory res = _executeSkillAction(gate, 1, SKILL_ID, skillHashV1);
        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
    }

    /// 5. Cancelamento falha após o prazo de 48h; governança pode revogar imediatamente durante a janela.
    function test_cancel_after_deadline_reverts_and_immediate_revoke_works_in_window() public {
        uint256 startTs = 1_700_000_000;
        vm.warp(startTs);

        vm.prank(governance);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.prank(relayer);
        skillRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);

        // Após atingir 48h, cancelEmergencyRevoke reverte.
        vm.warp(startTs + 48 hours);
        vm.prank(governance);
        vm.expectRevert(PinnedSkillRegistry.EmergencyRevokeAlreadyEffective.selector);
        skillRegistry.cancelEmergencyRevoke(SKILL_ID);

        // Novo skill: governança pode revogar imediatamente durante a janela de 48h.
        bytes32 skillId2 = keccak256("juno.lending.v1");
        vm.prank(governance);
        skillRegistry.pinSkill(skillId2, skillHashV2);

        vm.prank(relayer);
        skillRegistry.emergencyRevokeSkill(skillId2, emergencyReasonHash);

        vm.warp(startTs + 48 hours + 1 hours);
        vm.prank(governance);
        skillRegistry.revokeSkill(skillId2);

        (bool allowed, bytes32 reason) = skillRegistry.verifySkill(skillId2, skillHashV2);
        assertFalse(allowed);
        assertEq(reason, ReasonCodes.REJECTED_REVOKED_SKILL);
    }

    /// 6. `ActionGate` rejeita unpinned, revoked e hash-mismatch com códigos distintos sem incrementar `lastNonce` nem chamar `chat()`.
    function test_action_gate_rejects_unpinned_revoked_and_hash_mismatch_without_nonce_or_chat()
        public
    {
        assertTrue(ReasonCodes.REJECTED_UNPINNED_SKILL != ReasonCodes.REJECTED_REVOKED_SKILL);
        assertTrue(ReasonCodes.REJECTED_UNPINNED_SKILL != ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertTrue(ReasonCodes.REJECTED_REVOKED_SKILL != ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);

        // A) Skill não pinado -> REJECTED_UNPINNED_SKILL
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.GateResult memory resUnpinned =
            _executeSkillAction(gate, 1, UNPINNED_SKILL_ID, skillHashV1);
        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resUnpinned.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(_signerKey()), 0);

        // B) Skill pinado com hash divergente -> REJECTED_SKILL_HASH_MISMATCH
        vm.prank(governance);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.recordLogs();
        ActionGate.GateResult memory resMismatch =
            _executeSkillAction(gate, 1, SKILL_ID, wrongSkillHash);
        assertFalse(resMismatch.approved);
        assertEq(resMismatch.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(resMismatch.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(_signerKey()), 0);

        // C) Skill revogado por governança -> REJECTED_REVOKED_SKILL
        vm.prank(governance);
        skillRegistry.revokeSkill(SKILL_ID);

        vm.recordLogs();
        ActionGate.GateResult memory resRevoked =
            _executeSkillAction(gate, 1, SKILL_ID, skillHashV1);
        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(resRevoked.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
        assertEq(gate.lastNonce(_signerKey()), 0);
    }

    /// 7. `ActionGate` falha fechado quando `pinnedSkillRegistry` não está configurado, é EOA sem código ou reverte.
    function test_action_gate_fails_closed_on_unset_zero_code_or_reverting_registry() public {
        ActionGate unsetGate =
            new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);

        // Registry não configurado (address(0)).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory resUnset =
            _executeSkillAction(unsetGate, 1, SKILL_ID, skillHashV1);
        assertFalse(resUnset.approved);
        assertEq(resUnset.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(unsetGate.lastNonce(_signerKey()), 0);

        // Registry apontando para EOA sem bytecode (zero code size).
        unsetGate.setPinnedSkillRegistry(PinnedSkillRegistry(eoaNoCode));
        ActionGate.GateResult memory resEoa =
            _executeSkillAction(unsetGate, 1, SKILL_ID, skillHashV1);
        assertFalse(resEoa.approved);
        assertEq(resEoa.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(unsetGate.lastNonce(_signerKey()), 0);

        // Registry apontando para contrato que reverte em `verifySkill`.
        RevertingPinnedSkillRegistry revertingRegistry = new RevertingPinnedSkillRegistry();
        unsetGate.setPinnedSkillRegistry(PinnedSkillRegistry(address(revertingRegistry)));
        ActionGate.GateResult memory resRev =
            _executeSkillAction(unsetGate, 1, SKILL_ID, skillHashV1);
        assertFalse(resRev.approved);
        assertEq(resRev.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(unsetGate.lastNonce(_signerKey()), 0);
    }

    /// 8. Isolamento de controle de acesso: `setPinnedSkillRegistry` exige `onlyGovernance` (não `onlyDeployer`).
    function test_set_pinned_skill_registry_enforces_only_governance() public {
        // Deployer (address(this)) perdeu acesso após `setGovernance(governance)`.
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setPinnedSkillRegistry(skillRegistry);

        vm.prank(attacker);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setPinnedSkillRegistry(skillRegistry);

        vm.prank(governance);
        vm.expectRevert(ActionGate.ZeroAddress.selector);
        gate.setPinnedSkillRegistry(PinnedSkillRegistry(address(0)));

        vm.prank(governance);
        gate.setPinnedSkillRegistry(skillRegistry);
        assertEq(address(gate.pinnedSkillRegistry()), address(skillRegistry));
    }

    /// 9. `executeTypedAction` (`TOOL_CALL`) também delega para `verifySkill` e retorna códigos distintos.
    function test_execute_typed_action_uses_verify_skill_fail_closed() public {
        vm.prank(governance);
        skillRegistry.pinSkill(SKILL_ID, skillHashV1);

        // Hash correto aprova.
        ActionGate.TypedActionRequest memory okReq = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        ActionGate.TypedGateResult memory okRes = gate.executeTypedAction(okReq);
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(okRes.skillHash, skillHashV1);

        // Hash incorreto retorna REJECTED_SKILL_HASH_MISMATCH sem incrementar nonce.
        ActionGate.TypedActionRequest memory wrongReq = _buildSignedTypedRequest(
            gate, 2, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, wrongSkillHash
        );
        ActionGate.TypedGateResult memory wrongRes = gate.executeTypedAction(wrongReq);
        assertFalse(wrongRes.approved);
        assertEq(wrongRes.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(gate.lastNonce(_signerKey()), 1);

        // Ação CHAT não exige pin de skill.
        ActionGate.TypedActionRequest memory chatReq = _buildSignedTypedRequest(
            gate, 2, ActionGate.ActionType.CHAT, "", bytes32(0)
        );
        ActionGate.TypedGateResult memory chatRes = gate.executeTypedAction(chatReq);
        assertTrue(chatRes.approved);
        assertEq(chatRes.reasonCode, ReasonCodes.APPROVED);
    }
}

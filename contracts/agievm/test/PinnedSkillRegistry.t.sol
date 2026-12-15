// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

/// @notice Mock que reverte em `verifySkill` para validar o comportamento fail-closed do `ActionGate`.
contract RevertingPolicyRegistry {
    function verifySkill(bytes32, bytes32) external pure returns (bool, bytes32) {
        revert("POLICY_REGISTRY_UNAVAILABLE");
    }
}

/// @title PinnedSkillRegistryTest
/// @notice Testes unitários e de integração de pin/revogação de skills consolidados em `AegisPolicyRegistry`
///         (`onlyGovernance`, `onlyRelayer` com timelock de 48h) e integração fail-closed no `ActionGate`.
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
    address private attacker = address(0xBAD1);
    address private signer;

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    AegisPolicyRegistry private policyRegistry;
    ActionGate private gate;

    event SkillReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 skillId,
        bytes32 skillHash,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);
        skillHashV1 = sha256("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill-v1.md");
        skillHashV2 = sha256("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill-v2.md");
        wrongSkillHash = sha256("ipfs://tampered-malicious-skill.md");
        emergencyReasonHash = keccak256("CVE-2026-JUNO-SKILL-COMPROMISED");

        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-juno", DEFAULT_REPLY, keccak256("salt-juno"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.setGovernance(governance);
        vm.prank(governance);
        policyRegistry.setRelayer(relayer);

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setPolicyRegistry(policyRegistry);
    }

    function _signerKey() internal view returns (bytes32) {
        return keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
    }

    function _buildSignedSkillRequestV2(ActionGate targetGate, uint256 nonce, bytes32 skillId, bytes32 skillHash)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory req)
    {
        req.proposalHash = PROPOSAL_HASH;
        req.modelId = MODEL_ID;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = targetGate.CAP_SKILL_PIN();
        req.skillId = skillId;
        req.skillHash = skillHash;

        bytes32 digest = targetGate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);
    }

    function _executeSkillAction(ActionGate targetGate, uint256 nonce, bytes32 skillId, bytes32 skillHash)
        internal
        returns (ActionGate.GateResult memory)
    {
        ActionGate.ActionRequestV2 memory req = _buildSignedSkillRequestV2(targetGate, nonce, skillId, skillHash);
        return targetGate.executeRequestV2(req);
    }

    /// 1. Somente `governance` pode pinar e revogar skills em `AegisPolicyRegistry`.
    function test_only_governance_can_pin_and_revoke() public {
        vm.prank(attacker);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.prank(relayer);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        (bool allowed, bytes32 reason) = policyRegistry.verifySkill(SKILL_ID, skillHashV1);
        assertTrue(allowed);
        assertEq(reason, ReasonCodes.APPROVED);

        vm.prank(attacker);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        policyRegistry.revokeSkill(SKILL_ID);
    }

    /// 2. `ActionGate.executeAction` aprova skill pinado e bloqueia imediatamente após revogação.
    function test_action_gate_blocks_after_governance_revocation() public {
        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        ActionGate.GateResult memory okRes = _executeSkillAction(gate, 1, SKILL_ID, skillHashV1);
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(_signerKey()), 1);

        // Revogação imediata por governança bloqueia próximas chamadas sem consumir nonce.
        vm.prank(governance);
        policyRegistry.revokeSkill(SKILL_ID);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 0);
        ActionGate.GateResult memory revRes = _executeSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(revRes.approved);
        assertEq(revRes.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(gate.lastNonce(_signerKey()), 1);
    }

    /// 3. Revogação emergencial do relayer respeita timelock de 48h e bloqueia após expiração.
    function test_emergency_revoke_timelock_48h_and_cancellation() public {
        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.prank(relayer);
        policyRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);

        // Antes de 48h, o skill continua permitido e pode ser cancelado por governança.
        vm.warp(block.timestamp + 47 hours);
        ActionGate.GateResult memory duringWindow = _executeSkillAction(gate, 1, SKILL_ID, skillHashV1);
        assertTrue(duringWindow.approved);

        vm.prank(governance);
        policyRegistry.cancelEmergencyRevokeSkill(SKILL_ID);

        // Nova revogação emergencial que atinge 48h passa a bloquear fail-closed.
        vm.prank(relayer);
        policyRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);
        vm.warp(block.timestamp + 48 hours);

        ActionGate.GateResult memory afterWindow = _executeSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(afterWindow.approved);
        assertEq(afterWindow.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(gate.lastNonce(_signerKey()), 1);
    }

    /// 4. Skill não pinado ou com hash divergente é rejeitado fail-closed antes de consumir nonce.
    function test_unpinned_or_mismatched_skill_rejected() public {
        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV2);

        ActionGate.GateResult memory unpinnedRes = _executeSkillAction(gate, 1, UNPINNED_SKILL_ID, skillHashV1);
        assertFalse(unpinnedRes.approved);
        assertEq(unpinnedRes.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        ActionGate.GateResult memory mismatchRes = _executeSkillAction(gate, 1, SKILL_ID, wrongSkillHash);
        assertFalse(mismatchRes.approved);
        assertEq(mismatchRes.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(gate.lastNonce(_signerKey()), 0);
    }

    /// 5. Registro de política indisponível ou revertendo falha fechado com `REJECTED_UNPINNED_SKILL`.
    function test_unavailable_policy_registry_fails_closed() public {
        ActionGate unsetGate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        ActionGate.GateResult memory unsetRes = _executeSkillAction(unsetGate, 1, SKILL_ID, skillHashV1);
        assertFalse(unsetRes.approved);
        assertEq(unsetRes.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        RevertingPolicyRegistry rev = new RevertingPolicyRegistry();
        unsetGate.setPolicyRegistry(AegisPolicyRegistry(address(rev)));
        ActionGate.GateResult memory revRes = _executeSkillAction(unsetGate, 1, SKILL_ID, skillHashV1);
        assertFalse(revRes.approved);
        assertEq(revRes.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
    }

    function _executeNineArgSkillAction(ActionGate targetGate, uint256 nonce, bytes32 skillId, bytes32 skillHash)
        internal
        returns (ActionGate.GateResult memory)
    {
        bytes32 digest = targetGate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, nonce, PROMPT, skillId, skillHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return targetGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            nonce,
            PROMPT,
            skillId,
            skillHash,
            abi.encodePacked(r, s, v),
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
    }

    /// 6. Sobrecarga de 9 argumentos emite SkillReceiptAnchored e impõe decaimento de confiança e esquema de prova.
    function test_nine_arg_emits_skill_receipt_and_enforces_trust_and_proof_scheme() public {
        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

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
                SKILL_ID,
                skillHashV1
            )
        );

        vm.expectEmit(true, true, true, true, address(gate));
        emit SkillReceiptAnchored(
            expectedReceiptHash,
            PROPOSAL_HASH,
            MODEL_ID,
            SKILL_ID,
            skillHashV1,
            FIXED_SEED,
            expectedReplyHash,
            GATE_VERSION,
            POLICY_ID,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        ActionGate.GateResult memory okRes = _executeNineArgSkillAction(gate, 1, SKILL_ID, skillHashV1);
        assertTrue(okRes.approved);
        assertEq(okRes.receiptHash, expectedReceiptHash);
        assertEq(gate.lastNonce(_signerKey()), 1);

        // Ativar confiança sem atestação -> REJECTED_LOW_TRUST antes de nonce/chat.
        gate.setTrustDecayConfig(1e17, 600_000, true);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory unattestedRes = _executeNineArgSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(unattestedRes.approved);
        assertEq(unattestedRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(_signerKey()), 1);

        // Atestar confiança fresca, mas vincular modelo a esquema duplo fator -> REJECTED_MISSING_TEE_ATTESTATION.
        gate.setAgentTrustAttestation(_signerKey(), 1_000_000, uint64(block.timestamp));
        modelRegistry.registerProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, true);
        modelRegistry.bindModelProofScheme(MODEL_ID, ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);

        ActionGate.GateResult memory dualRes = _executeNineArgSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(dualRes.approved);
        assertEq(dualRes.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        assertEq(gate.lastNonce(_signerKey()), 1);
    }

    /// 7. Falsificador de desvio: `executeAction` de 9 argumentos impõe decaimento de confiança atestada
    ///    e política de esquema de prova (`_verifyAttestedTrust` e `_checkModelProofScheme`) via `_preflightAndResolve`.
    function test_skill_action_enforces_trust_decay_and_proof_scheme() public {
        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        bytes32 signerKey = _signerKey();
        uint64 t0 = uint64(vm.getBlockTimestamp());
        gate.setTrustDecayConfig(1e17, 600_000, true);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, t0);

        // Dia 0: confiança atestada fresca aprova execução de skill pinado.
        ActionGate.GateResult memory okRes = _executeSkillAction(gate, 1, SKILL_ID, skillHashV1);
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        // Dia 6: confiança efetiva cai abaixo do limiar -> REJECTED_LOW_TRUST sem consumir nonce nem chamar chat().
        // Todas as tentativas rejeitadas abaixo devem resultar em 0 invocações de IChatModel.chat().
        uint64 t6 = t0 + 6 days;
        vm.warp(t6);
        assertLt(gate.getEffectiveTrust(signerKey), 600_000);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 0);
        ActionGate.GateResult memory lowTrustRes = _executeSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(lowTrustRes.approved);
        assertEq(lowTrustRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 1);

        // Renova atestação de confiança para isolar a verificação de esquema de prova.
        gate.setAgentTrustAttestation(signerKey, 1_000_000, t6);

        // Modelo vinculado a esquema BN254 duplo fator rejeita chamada single-factor com REJECTED_MISSING_TEE_ATTESTATION.
        modelRegistry.registerProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, true);
        modelRegistry.bindModelProofScheme(MODEL_ID, ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);

        ActionGate.GateResult memory missingTeeRes = _executeSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(missingTeeRes.approved);
        assertEq(missingTeeRes.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 1);

        // Esquema depreciado rejeita com REJECTED_DEPRECATED_PROOF_SCHEME preservando resolve() para replay().
        modelRegistry.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        assertEq(modelRegistry.resolve(MODEL_ID), address(mockModel));

        ActionGate.GateResult memory deprecatedRes = _executeSkillAction(gate, 2, SKILL_ID, skillHashV1);
        assertFalse(deprecatedRes.approved);
        assertEq(deprecatedRes.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
        assertEq(gate.lastNonce(signerKey), 1);
    }
}

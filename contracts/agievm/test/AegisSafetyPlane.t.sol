// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployStage3} from "../script/DeployStage3.s.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {ISeamS6} from "../src/ISeamS6.sol";
import {ISeamS7} from "../src/ISeamS7.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS6AxiomaticCore} from "../src/SeamS6AxiomaticCore.sol";
import {ISeamS7OperationalEnvelope, SeamS7AuthorityVerifier} from "../src/SeamS7AuthorityVerifier.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title AegisSafetyPlaneTest
/// @notice Testes de integração do `SafetyPlane` canônico com `AegisPolicyRegistry`
///         (Guardian AIs tipados, quórum 2-de-3 do Warden Triumvirate, estado HOLD,
///         hook opcional de alegação registrada, allowlist de modelo, rate limits e TTL de heartbeat).
contract AegisSafetyPlaneTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant WARDEN1_PK = 0x1111;
    uint256 private constant WARDEN2_PK = 0x2222;
    uint256 private constant WARDEN3_PK = 0x3333;
    address private constant GUARDIAN_ALPHA = address(0x60A2D1A1);
    address private constant GUARDIAN_BETA = address(0x60A2D1A2);
    address private constant GUARDIAN_GAMMA = address(0x60A2D1A3);

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 private constant POLICY_ID = keccak256("policy-aegis-v1");
    bytes32 private constant POLICY_HASH_V1 = keccak256("aegis-policy-document-v1");
    bytes32 private constant MODEL_ID = keccak256("chatevm-stage3-v1");
    bytes32 private constant MODEL_ID_DISALLOWED = keccak256("chatevm-stage3-unlisted");
    bytes32 private constant PROPOSAL_HASH = keccak256("claim-prediction-001");
    bytes32 private constant UNREGISTERED_PROPOSAL = keccak256("claim-unregistered-999");
    bytes private constant PROMPT = bytes("executar inferencia sob SafetyPlane canonico");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage3-aegis-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage3-aegis");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    address private signer;
    address private warden1;
    address private warden2;
    address private warden3;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);
        warden1 = vm.addr(WARDEN1_PK);
        warden2 = vm.addr(WARDEN2_PK);
        warden3 = vm.addr(WARDEN3_PK);

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope-aegis-v1"),
            uint64(block.timestamp + 86400),
            POLICY_HASH_V1
        );
        policyRegistry.registerClaim(
            PROPOSAL_HASH,
            AegisPolicyRegistry.ClaimKind.PREDICTION,
            POLICY_ID,
            1,
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("claim-content-001")
        );

        verifier = new ECDSAVerifier();
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: true,
                requireActionScope: false,
                policyBundleHash: POLICY_HASH_V1,
                activatedAt: 0
            })
        );
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, GUARDIAN_ALPHA);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.BETA, GUARDIAN_BETA);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.GAMMA, GUARDIAN_GAMMA);
        safetyPlane.setWindowConfig(60, 3);
        safetyPlane.setModelWindowBudget(MODEL_ID, 2);

        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage3", DEFAULT_REPLY, keccak256("salt-s3"));
        mockModel.setFixedSeed(true, FIXED_SEED);

        registry.setModel(MODEL_ID, address(mockModel));
        registry.setModel(MODEL_ID_DISALLOWED, address(mockModel));

        safetyPlane.setModelAllowed(MODEL_ID, true);

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));
        safetyPlane.configureWardenTriumvirate(warden1, warden2, warden3);
    }

    function _sign(bytes32 proposalHash, bytes32 modelId, uint256 nonce) internal view returns (bytes memory sig) {
        bytes32 digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _signRecoveryProof(
        uint256 signerPk,
        bytes32 envelopeDigest,
        bytes32 recoveryEvidenceDigest,
        uint64 measuredAt
    ) internal view returns (IGuardianHierarchy.EnvelopeRecoveryProof memory proof) {
        bytes32 digest = safetyPlane.computeRecoveryProofDigest(envelopeDigest, recoveryEvidenceDigest, measuredAt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, digest);
        proof = IGuardianHierarchy.EnvelopeRecoveryProof({
            envelopeDigest: envelopeDigest,
            recoveryEvidenceDigest: recoveryEvidenceDigest,
            measuredAt: measuredAt,
            signature: abi.encodePacked(r, s, v),
            pubkey: abi.encodePacked(vm.addr(signerPk)),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
    }

    function _validRecoveryProof(uint256 signerPk)
        internal
        view
        returns (IGuardianHierarchy.EnvelopeRecoveryProof memory)
    {
        return _signRecoveryProof(
            signerPk,
            keccak256("healthy-operational-envelope-v1"),
            keccak256("recovery-evidence-telemetry-ok-v1"),
            uint64(block.timestamp)
        );
    }

    function test_registered_claim_hook_blocks_unregistered_claim_before_chat() public {
        bytes memory sig = _sign(UNREGISTERED_PROPOSAL, MODEL_ID, 1);

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            UNREGISTERED_PROPOSAL,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);
    }

    function test_model_allowlist_blocks_disallowed_model_before_verifier() public {
        bytes memory sig = _sign(PROPOSAL_HASH, MODEL_ID_DISALLOWED, 1);

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_DISALLOWED,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED);
    }

    function test_rate_caps_enforce_and_reset_on_next_window() public {
        bytes memory pubkey = abi.encodePacked(signer);

        ActionGate.GateResult memory r1 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(r1.approved);

        ActionGate.GateResult memory r2 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(r2.approved);

        // Ação 3 na mesma janela deve ser bloqueada por REJECTED_RATE_LIMIT.
        bytes memory sig3 = _sign(PROPOSAL_HASH, MODEL_ID, 3);
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        ActionGate.GateResult memory r3 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            3,
            PROMPT,
            sig3,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(r3.approved);
        assertEq(r3.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);

        // Avança para a próxima janela de 60s -> orçamento é restaurado.
        vm.warp(1_700_000_060);
        ActionGate.GateResult memory r4 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            3,
            PROMPT,
            sig3,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(r4.approved);
    }

    function test_heartbeat_ttl_enforced_solely_by_safety_plane_fail_closed() public {
        bytes32 hbHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_HEARTBEAT_CONFIG(),
            keccak256(abi.encode(true, uint64(30))),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(hbHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(hbHash);
        vm.prank(warden2);
        safetyPlane.setHeartbeatConfig(true, 30);
        bytes32 relayerHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_HEARTBEAT_RELAYER(),
            keccak256(abi.encode(GUARDIAN_ALPHA)),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(relayerHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(relayerHash);
        vm.prank(warden2);
        safetyPlane.setHeartbeatRelayer(GUARDIAN_ALPHA);
        vm.prank(GUARDIAN_ALPHA);
        safetyPlane.recordHeartbeat(1, uint64(block.timestamp), keccak256("hb-1"));

        bytes memory pubkey = abi.encodePacked(signer);
        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(okRes.approved);

        // Após expirar o TTL do heartbeat, SafetyPlane bloqueia antes de chat() e sem mutar nonce.
        vm.warp(block.timestamp + 31);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory staleRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(staleRes.approved);
        assertEq(staleRes.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }

    function test_single_guardian_cannot_disarm_circuit_breaker_without_triumvirate_quorum() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // Contenção fail-closed imediata: Guardian AI ALPHA aciona o disjuntor sem quórum.
        vm.prank(GUARDIAN_ALPHA);
        safetyPlane.tripCircuitBreaker();
        assertTrue(safetyPlane.circuitBreakerTripped(), "disjuntor deve estar acionado");

        // Durante os 2 bloqueios por circuit breaker, verifier e chat NÃO são chamados
        // (verifier é chamado 2 vezes apenas na recuperação + execução final; chat 1 vez).
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 2);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        ActionGate.GateResult memory blockedRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(blockedRes.approved);
        assertEq(blockedRes.reasonCode, ReasonCodes.REJECTED_CIRCUIT_BREAKER);

        // Guardian AI não pode aprovar nem desarmar o disjuntor.
        bytes32 actionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), safetyPlane.recoveryNonce()
        );
        vm.prank(GUARDIAN_ALPHA);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.approveRecoveryAction(actionHash);

        IGuardianHierarchy.EnvelopeRecoveryProof memory recoveryProof = _validRecoveryProof(WARDEN2_PK);

        vm.prank(GUARDIAN_ALPHA);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.disarmCircuitBreaker(recoveryProof);

        // Um único Warden não consegue desarmar sem quórum 2-de-3 (0 ou 1 aprovação).
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, actionHash, uint8(0), uint8(2)));
        safetyPlane.disarmCircuitBreaker(recoveryProof);

        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(actionHash);

        // Reaprovação pelo mesmo Warden reverte.
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.AlreadyApproved.selector, actionHash, warden1));
        safetyPlane.approveRecoveryAction(actionHash);

        // Ainda com apenas 1 de 2 aprovações, desarme reverte e ActionGate continua bloqueando.
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, actionHash, uint8(1), uint8(2)));
        safetyPlane.disarmCircuitBreaker(recoveryProof);

        ActionGate.GateResult memory stillBlocked = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(stillBlocked.approved);
        assertEq(stillBlocked.reasonCode, ReasonCodes.REJECTED_CIRCUIT_BREAKER);

        // Segundo Warden distinto completa quórum 2-de-3 -> desarme bem-sucedido e execução restaurada.
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(actionHash);

        vm.prank(warden2);
        safetyPlane.disarmCircuitBreaker(recoveryProof);
        assertFalse(safetyPlane.circuitBreakerTripped(), "disjuntor deve estar desarmado apos quorum 2-de-3");

        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
    }

    function test_action_gate_blocks_proposal_under_warden_hold_before_chat() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // Guardian AI BETA coloca proposta em HOLD imediato (fail-closed).
        vm.prank(GUARDIAN_BETA);
        safetyPlane.placeProposalHold(PROPOSAL_HASH, ReasonCodes.SAFETY_HOLD);
        assertEq(
            uint256(safetyPlane.getProposalHoldState(PROPOSAL_HASH)), uint256(IGuardianHierarchy.ProposalHoldState.HELD)
        );

        // ActionGate deve curto-circuitar antes do verificador e de IChatModel.chat com SAFETY_HOLD
        // (verifier é chamado exatamente 1 vez depois, apenas em recordSignedSafetyVeto; chat nunca é chamado).
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory heldRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(heldRes.approved);
        assertEq(heldRes.reasonCode, ReasonCodes.SAFETY_HOLD);
        assertEq(gate.lastNonce(signerKey), 0);

        // Escalação do HOLD para SAFETY_VETO assinado por 1 Warden torna a proposta irreversível.
        bytes32 vetoDigest = safetyPlane.computeSignedVetoDigest(PROPOSAL_HASH, ReasonCodes.SAFETY_VETO);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(WARDEN1_PK, vetoDigest);
        vm.prank(warden1);
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_HASH,
            ReasonCodes.SAFETY_VETO,
            abi.encodePacked(r, s, v),
            abi.encodePacked(warden1),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertEq(
            uint256(safetyPlane.getProposalHoldState(PROPOSAL_HASH)),
            uint256(IGuardianHierarchy.ProposalHoldState.ESCALATED_VETO)
        );

        // Nem quórum 2-de-3 do Warden Triumvirate pode liberar uma proposta escalada para SAFETY_VETO.
        bytes32 releaseHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_RELEASE_HOLD(), PROPOSAL_HASH, safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(releaseHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(releaseHash);

        IGuardianHierarchy.EnvelopeRecoveryProof memory proof = _validRecoveryProof(WARDEN2_PK);
        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.SignedVetoIrreversible.selector, PROPOSAL_HASH));
        safetyPlane.releaseProposalHold(PROPOSAL_HASH, proof);
    }

    function test_rotated_out_warden_pre_staged_approval_cannot_count_toward_quorum() public {
        bytes memory pubkey = abi.encodePacked(signer);
        address newWarden = vm.addr(0x4444);

        // 1. Guardian AI ALPHA aciona o disjuntor global (fail-closed).
        vm.prank(GUARDIAN_ALPHA);
        safetyPlane.tripCircuitBreaker();
        assertTrue(safetyPlane.circuitBreakerTripped(), "disjuntor deve estar acionado");

        // 2. warden1 pré-aprova o desarme do disjuntor para o próximo nonce (tanto na época atual quanto para o hash da próxima época).
        uint256 nextNonce = safetyPlane.recoveryNonce() + 1;
        bytes32 preStagedSameEpochHash =
            safetyPlane.computeRecoveryActionHash(safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), nextNonce);
        bytes32 preStagedNextEpochHash = keccak256(
            abi.encode(
                "WARDEN_RECOVERY_ACTION",
                block.chainid,
                address(safetyPlane),
                safetyPlane.wardenEpoch() + 1,
                safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(),
                bytes32(0),
                nextNonce
            )
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(preStagedSameEpochHash);
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(preStagedNextEpochHash);

        // 3. warden2 e warden3 rotacionam o assento 0 (substituindo warden1 por newWarden).
        bytes32 rotateTarget = keccak256(abi.encode(uint8(0), newWarden));
        bytes32 rotateHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_ROTATE_WARDEN(), rotateTarget, safetyPlane.recoveryNonce()
        );
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(rotateHash);
        vm.prank(warden3);
        safetyPlane.approveRecoveryAction(rotateHash);

        vm.prank(warden2);
        safetyPlane.rotateWarden(0, newWarden);

        assertEq(safetyPlane.wardenEpoch(), 1, "wardenEpoch deve incrementar apos rotateWarden");
        assertFalse(safetyPlane.isWarden(warden1), "warden1 revogado nao deve mais ser Warden");
        assertTrue(safetyPlane.isWarden(newWarden), "newWarden deve assumir o assento 0");

        // 4. Na nova época, apenas 1 voto ativo (warden2) não pode desarmar o disjuntor (nem contando pré-aprovações de warden1).
        bytes32 disarmHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), safetyPlane.recoveryNonce()
        );
        assertEq(disarmHash, preStagedNextEpochHash, "hash da nova epoca deve coincidir com o pre-calculado");

        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(disarmHash);

        IGuardianHierarchy.EnvelopeRecoveryProof memory recoveryProof = _validRecoveryProof(WARDEN2_PK);

        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, disarmHash, uint8(1), uint8(2)));
        safetyPlane.disarmCircuitBreaker(recoveryProof);
        assertTrue(safetyPlane.circuitBreakerTripped(), "disjuntor deve permanecer acionado com apenas 1 voto ativo");

        // ActionGate continua bloqueando com REJECTED_CIRCUIT_BREAKER sem chamar verifier nem chat enquanto não houver quórum 2-de-3 ativo
        // (verifier é chamado 2 vezes apenas na recuperação + execução final; chat 1 vez).
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 2);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        ActionGate.GateResult memory blockedRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(blockedRes.approved);
        assertEq(blockedRes.reasonCode, ReasonCodes.REJECTED_CIRCUIT_BREAKER);

        // Ex-Warden revogado não pode mais aprovar nem desarmar.
        vm.prank(warden1);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.approveRecoveryAction(disarmHash);

        // 5. newWarden completa o quórum 2-de-3 ativo -> desarme bem-sucedido e ActionGate libera execução.
        vm.prank(newWarden);
        safetyPlane.approveRecoveryAction(disarmHash);

        vm.prank(newWarden);
        safetyPlane.disarmCircuitBreaker(recoveryProof);
        assertFalse(safetyPlane.circuitBreakerTripped(), "disjuntor deve desarmar apos quorum 2-de-3 ativo");

        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
    }

    /// @notice Teste consumidor de deploy Stage 3 sem stubs de S7: valida fiação ativa de
    ///         `SeamS6AxiomaticCore` e `SeamS7AuthorityVerifier`, rejeição fail-closed para `G_FAIL`
    ///         quando o atestado `AuthorityToken` L9 não está registrado, foi revogado ou expirou, e aprovação
    ///         com digest S7 ancorado após registro válido.
    function test_deploy_stage3_wires_s6_and_s7_and_rejects_unregistered_authority_to_g_fail() public {
        uint256 deployerPk = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
        address guardian = vm.addr(deployerPk);
        bytes memory guardianPubkey = abi.encodePacked(guardian);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, guardianPubkey));

        DeployStage3 deployStage3 = new DeployStage3();
        MockChatModel deployedModel = new MockChatModel(
            "stage3-s6-s7-unreg-model", bytes("resposta-stage3-s6-s7-unreg"), keccak256("salt-stage3-s6-s7-unreg")
        );
        DeployStage3.Deployment memory deployed =
            deployStage3.run(address(deployedModel), vm.addr(0xED25519), address(0), false);
        ActionGate deployedGate = deployed.gate;

        assertTrue(address(deployedGate.seamS6()) != address(0), "DeployStage3 deve conectar SeamS6AxiomaticCore");
        assertTrue(deployedGate.seamS6Required(), "DeployStage3 deve ativar seamS6Required");
        SeamS6AxiomaticCore deployedS6 = SeamS6AxiomaticCore(address(deployedGate.seamS6()));
        assertEq(
            deployedGate.expectedConstitutionalRoot(),
            deployedS6.CANONICAL_CONSTITUTIONAL_ROOT(),
            "expectedConstitutionalRoot deve coincidir com a raiz canonica"
        );
        assertEq(deployedS6.governance(), guardian, "governanca do SeamS6 deve ser o guardian do Stage 3");

        assertTrue(address(deployedGate.seamS7()) != address(0), "DeployStage3 deve conectar SeamS7AuthorityVerifier");
        SeamS7AuthorityVerifier deployedS7 = SeamS7AuthorityVerifier(address(deployedGate.seamS7()));
        assertEq(deployedS7.governance(), guardian, "governanca do SeamS7 deve ser o guardian do Stage 3");

        bytes32 modelId = deployStage3.DEFAULT_MODEL_ID();
        bytes32 proposalHash = keccak256("stage3-seam-s7-consumer-proposal");
        bytes memory prompt = bytes("executar inferencia Stage3 com Seam S6 e S7 reais");

        // Aprova decisão de quórum L7 no Seam S6 para isolar a validação do Seam S7.
        bytes32 constitutionalRoot = deployedS6.constitutionalRoot();
        vm.prank(guardian);
        deployedS6.recordQuorumDecision(
            proposalHash,
            ISeamS6.Verdict.APPROVED,
            constitutionalRoot,
            keccak256("stage3-l7-quorum-digest"),
            ReasonCodes.APPROVED
        );

        bytes32 msgHash1 = deployedGate.computeMessageHash(
            proposalHash, modelId, 1, prompt, deployedGate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(deployerPk, msgHash1);
        bytes memory sig1 = abi.encodePacked(r1, s1, v1);

        // Ao longo dos 4 cenários (não registrado, válido, revogado, expirado), chat() deve ser chamado exatamente 1 vez.
        vm.expectCall(address(deployedModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // 1. Sem atestado AuthorityToken L9 registrado: falha fechado em G_FAIL (nunca REJECTED_SEAM_S7_MISSING).
        ActionGate.GateResult memory resUnreg = deployedGate.executeAction(
            proposalHash,
            modelId,
            1,
            prompt,
            sig1,
            guardianPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            deployedGate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resUnreg.approved);
        assertEq(resUnreg.reasonCode, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertTrue(resUnreg.reasonCode != ReasonCodes.REJECTED_SEAM_S7_MISSING);
        assertEq(deployedGate.lastTerminalState(), ReasonCodes.G_FAIL);
        assertEq(deployedGate.lastFailureCause(), ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertEq(deployedGate.proposalTerminalState(proposalHash), ReasonCodes.G_FAIL);
        assertEq(deployedGate.lastNonce(signerKey), 0);

        // 2. Com AuthorityToken L9 válido registrado: aprova e ancora digest S7 no recibo.
        uint64 expiresAt = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes32 preregHash = keccak256("prereg-refutation-stage3-l9-001");
        vm.prank(guardian);
        bytes32 authorityDigest = deployedS7.registerAuthorityToken(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash1,
                signerKey: signerKey,
                tokenDigest: keccak256("commit-cert-l9-001"),
                expiresAt: expiresAt,
                preregRefutationHash: preregHash
            })
        );

        ActionGate.GateResult memory resOk = deployedGate.executeAction(
            proposalHash,
            modelId,
            1,
            prompt,
            sig1,
            guardianPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            deployedGate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(deployedGate.lastTerminalState(), ReasonCodes.APPROVED);
        assertEq(deployedGate.receiptSeamS7Digest(resOk.receiptHash), authorityDigest);

        // 3. Revogação explícita de AuthorityToken L9: falha fechado em G_FAIL com REJECTED_SEAM_S7_REVOKED.
        bytes32 msgHash2 = deployedGate.computeMessageHash(
            proposalHash, modelId, 2, prompt, deployedGate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(deployerPk, msgHash2);
        bytes memory sig2 = abi.encodePacked(r2, s2, v2);

        vm.startPrank(guardian);
        deployedS7.registerAuthorityToken(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash2,
                signerKey: signerKey,
                tokenDigest: keccak256("commit-cert-l9-002"),
                expiresAt: expiresAt,
                preregRefutationHash: preregHash
            })
        );
        deployedS7.revokeAuthorityToken(proposalHash, modelId, msgHash2, signerKey);
        vm.stopPrank();

        ActionGate.GateResult memory resRevoked = deployedGate.executeAction(
            proposalHash,
            modelId,
            2,
            prompt,
            sig2,
            guardianPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            deployedGate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_SEAM_S7_REVOKED);
        assertEq(deployedGate.lastTerminalState(), ReasonCodes.G_FAIL);

        // 4. Expiração do AuthorityToken L9: falha fechado em G_FAIL com REJECTED_SEAM_S7_FAILED.
        bytes32 msgHash3 = deployedGate.computeMessageHash(
            proposalHash, modelId, 3, prompt, deployedGate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v3, bytes32 r3, bytes32 s3) = vm.sign(deployerPk, msgHash3);
        bytes memory sig3 = abi.encodePacked(r3, s3, v3);

        vm.prank(guardian);
        deployedS7.registerAuthorityToken(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash3,
                signerKey: signerKey,
                tokenDigest: keccak256("commit-cert-l9-003"),
                expiresAt: expiresAt,
                preregRefutationHash: preregHash
            })
        );
        vm.warp(uint256(expiresAt) + 1);

        ActionGate.GateResult memory resExpired = deployedGate.executeAction(
            proposalHash,
            modelId,
            3,
            prompt,
            sig3,
            guardianPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            deployedGate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resExpired.approved);
        assertEq(resExpired.reasonCode, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertEq(deployedGate.lastTerminalState(), ReasonCodes.G_FAIL);
    }

    /// @notice Valida também o caminho `registerAuthority` / `revokeAuthority` e quarentena global L10 no Stage 3.
    function test_deploy_stage3_register_authority_and_global_pause_fail_closed() public {
        uint256 anvilDefaultPk = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
        address guardian = vm.addr(anvilDefaultPk);
        bytes memory pubkey = abi.encodePacked(guardian);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        DeployStage3 deployStage3 = new DeployStage3();
        MockChatModel stage3Model = new MockChatModel(
            "stage3-s6-s7-chat-model", bytes("resposta-stage3-s6-s7"), keccak256("salt-stage3-s6-s7")
        );
        DeployStage3.Deployment memory deployed =
            deployStage3.run(address(stage3Model), vm.addr(0xED25519), address(0), false);
        ActionGate stage3Gate = deployed.gate;

        SeamS6AxiomaticCore seamS6 = SeamS6AxiomaticCore(address(stage3Gate.seamS6()));
        SeamS7AuthorityVerifier seamS7 = SeamS7AuthorityVerifier(address(stage3Gate.seamS7()));

        bytes32 modelId = deployStage3.DEFAULT_MODEL_ID();
        bytes32 proposalHash = keccak256("stage3-s6-s7-authority-proposal-002");

        bytes32 canonicalRoot = seamS6.CANONICAL_CONSTITUTIONAL_ROOT();
        vm.prank(guardian);
        seamS6.recordQuorumDecision(
            proposalHash,
            ISeamS6.Verdict.APPROVED,
            canonicalRoot,
            keccak256("stage3-quorum-digest-002"),
            ReasonCodes.APPROVED
        );

        bytes32 messageHash1 = stage3Gate.computeMessageHash(
            proposalHash, modelId, 1, PROMPT, stage3Gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(anvilDefaultPk, messageHash1);
        bytes memory sig1 = abi.encodePacked(r1, s1, v1);

        vm.expectCall(address(stage3Model), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        bytes32 preregHash2 = keccak256("prereg-refutation-stage3-l9-002");
        vm.prank(guardian);
        seamS7.registerAuthority(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: messageHash1,
                signerKey: signerKey,
                tokenDigest: keccak256("authority-token-l9-001"),
                expiresAt: uint64(block.timestamp + 3600),
                preregRefutationHash: preregHash2
            })
        );

        // Pausa global L10 bloqueia mesmo com autoridade válida registrada.
        vm.prank(guardian);
        seamS7.setGlobalPaused(true);
        ActionGate.GateResult memory resPaused = stage3Gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            stage3Gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resPaused.approved, "pausa global L10 deve bloquear execucao");
        assertEq(resPaused.reasonCode, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertEq(stage3Gate.lastTerminalState(), ReasonCodes.G_FAIL);

        // Retoma e aprova com autoridade registrada.
        vm.prank(guardian);
        seamS7.setGlobalPaused(false);
        ActionGate.GateResult memory resApproved = stage3Gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            stage3Gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(resApproved.approved, "autoridade L9 registrada deve aprovar execucao");
        assertEq(resApproved.reasonCode, ReasonCodes.APPROVED);
        assertTrue(stage3Gate.receiptSeamS7Digest(resApproved.receiptHash) != bytes32(0));

        // Revogação via revokeAuthority bloqueia em G_FAIL.
        bytes32 messageHash2 = stage3Gate.computeMessageHash(
            proposalHash, modelId, 2, PROMPT, stage3Gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(anvilDefaultPk, messageHash2);
        bytes memory sig2 = abi.encodePacked(r2, s2, v2);

        vm.startPrank(guardian);
        seamS7.registerAuthority(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: messageHash2,
                signerKey: signerKey,
                tokenDigest: keccak256("authority-token-l9-002"),
                expiresAt: uint64(block.timestamp + 3600),
                preregRefutationHash: preregHash2
            })
        );
        seamS7.revokeAuthority(proposalHash, modelId, messageHash2, signerKey, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        vm.stopPrank();

        ActionGate.GateResult memory resRevoked = stage3Gate.executeAction(
            proposalHash,
            modelId,
            2,
            PROMPT,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            stage3Gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resRevoked.approved, "autoridade L9 revogada deve ser bloqueada");
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertEq(stage3Gate.lastTerminalState(), ReasonCodes.G_FAIL);
        assertEq(stage3Gate.lastNonce(signerKey), 1);
    }

    /// @notice Garante fail-closed em `registerAuthority` e `registerAuthorityWithEnvelope` para `expiresAt == 0`
    ///         (sem sentinela perpétua), revertendo com `InvalidExpiration`.
    function test_registerAuthority_reverts_on_zero_expiration() public {
        address governance = address(0x60A2D1A9);
        SeamS7AuthorityVerifier seamS7 = new SeamS7AuthorityVerifier(governance);

        bytes32 proposalHash = keccak256("seam-s7-zero-exp-proposal-001");
        bytes32 messageHash = keccak256("seam-s7-zero-exp-message-001");
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        bytes32 tokenDigest = keccak256("seam-s7-zero-exp-token-001");
        bytes32 preregHash = keccak256("seam-s7-zero-exp-prereg-001");

        ISeamS7.AuthorityGrant memory zeroExpGrant = ISeamS7.AuthorityGrant({
            proposalHash: proposalHash,
            modelId: MODEL_ID,
            messageHash: messageHash,
            signerKey: signerKey,
            tokenDigest: tokenDigest,
            expiresAt: 0,
            preregRefutationHash: preregHash
        });

        ISeamS7OperationalEnvelope.OperationalEnvelope memory envelope = ISeamS7OperationalEnvelope.OperationalEnvelope({
            modelId: MODEL_ID,
            chainId: block.chainid,
            maxLatencyMs: 5_000,
            hardwareProfileHash: keccak256("hw-profile-zero-exp-test-v1")
        });

        vm.startPrank(governance);
        vm.expectRevert(SeamS7AuthorityVerifier.InvalidExpiration.selector);
        seamS7.registerAuthority(zeroExpGrant);

        vm.expectRevert(SeamS7AuthorityVerifier.InvalidExpiration.selector);
        seamS7.registerAuthorityWithEnvelope(zeroExpGrant, envelope);
        vm.stopPrank();
    }

    /// @notice Garante que mesmo com quórum 2-de-3 de Wardens, `releaseProposalHold`, `disarmCircuitBreaker`
    ///         e `unpauseModel` revertem sem `EnvelopeRecoveryProof` assinado, fresco e compatível com o envelope ativo.
    function testDeescalationRevertsWithoutSignedEnvelopeRecoveryProof() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 expectedEnvelope = keccak256("operational-envelope-healthy-v1");
        bytes32 divergentEnvelope = keccak256("operational-envelope-divergent-v9");
        bytes32 evidenceDigest = keccak256("recovery-evidence-digest-001");
        uint64 nowTs = uint64(block.timestamp);

        bytes32 envelopeActionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST(),
            keccak256(abi.encode(expectedEnvelope)),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(envelopeActionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(envelopeActionHash);
        vm.prank(warden2);
        safetyPlane.setActiveEnvelopeDigest(expectedEnvelope);

        // 1. Escala HOLD (BETA), circuitBreaker e pauseModel (ALPHA) — contenção fail-closed por domínio.
        vm.prank(GUARDIAN_BETA);
        safetyPlane.placeProposalHold(PROPOSAL_HASH, ReasonCodes.SAFETY_HOLD);
        vm.startPrank(GUARDIAN_ALPHA);
        safetyPlane.tripCircuitBreaker();
        safetyPlane.pauseModel(MODEL_ID);
        vm.stopPrank();

        // 2. Atinge quórum 2-de-3 para releaseProposalHold.
        bytes32 releaseActionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_RELEASE_HOLD(), PROPOSAL_HASH, safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(releaseActionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(releaseActionHash);

        // 2a. Prova vazia / nula -> reverte InvalidRecoveryProof mesmo com quórum 2-de-3.
        IGuardianHierarchy.EnvelopeRecoveryProof memory emptyProof;
        assertFalse(safetyPlane.verifyRecoveryProof(emptyProof), "prova vazia deve falhar fechado");
        vm.prank(warden2);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.releaseProposalHold(PROPOSAL_HASH, emptyProof);

        // 2b. Prova expirada (measuredAt mais antigo que RECOVERY_PROOF_TTL) -> reverte InvalidRecoveryProof.
        IGuardianHierarchy.EnvelopeRecoveryProof memory expiredProof =
            _signRecoveryProof(WARDEN1_PK, expectedEnvelope, evidenceDigest, nowTs - uint64(1 hours) - 1);
        assertFalse(safetyPlane.verifyRecoveryProof(expiredProof), "prova expirada deve falhar fechado");
        vm.prank(warden2);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.releaseProposalHold(PROPOSAL_HASH, expiredProof);

        // 2c. Prova com envelopeDigest divergente do envelope ativo -> reverte InvalidRecoveryProof.
        IGuardianHierarchy.EnvelopeRecoveryProof memory divergentProof =
            _signRecoveryProof(WARDEN1_PK, divergentEnvelope, evidenceDigest, nowTs);
        assertFalse(safetyPlane.verifyRecoveryProof(divergentProof), "envelopeDigest divergente deve falhar fechado");
        vm.prank(warden2);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.releaseProposalHold(PROPOSAL_HASH, divergentProof);

        // 2d. Prova assinada por não-Warden (SIGNER_PK) -> reverte InvalidRecoveryProof.
        IGuardianHierarchy.EnvelopeRecoveryProof memory nonWardenProof =
            _signRecoveryProof(SIGNER_PK, expectedEnvelope, evidenceDigest, nowTs);
        assertFalse(safetyPlane.verifyRecoveryProof(nonWardenProof), "assinatura de nao-Warden deve falhar fechado");
        vm.prank(warden2);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.releaseProposalHold(PROPOSAL_HASH, nonWardenProof);

        // 2e. Prova adulterada (evidenceDigest alterado após assinatura) -> reverte InvalidRecoveryProof.
        IGuardianHierarchy.EnvelopeRecoveryProof memory tamperedProof =
            _signRecoveryProof(WARDEN1_PK, expectedEnvelope, evidenceDigest, nowTs);
        tamperedProof.recoveryEvidenceDigest = keccak256("tampered-evidence-digest");
        assertFalse(safetyPlane.verifyRecoveryProof(tamperedProof), "digest adulterado deve falhar fechado");
        vm.prank(warden2);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.releaseProposalHold(PROPOSAL_HASH, tamperedProof);

        assertEq(
            uint256(safetyPlane.getProposalHoldState(PROPOSAL_HASH)),
            uint256(IGuardianHierarchy.ProposalHoldState.HELD),
            "HOLD deve permanecer ativo apos todas as tentativas sem prova valida"
        );

        // 2f. Com EnvelopeRecoveryProof assinado por Warden e fresco -> libera HOLD e emite digests de auditoria.
        IGuardianHierarchy.EnvelopeRecoveryProof memory validProof =
            _signRecoveryProof(WARDEN1_PK, expectedEnvelope, evidenceDigest, nowTs);
        assertTrue(safetyPlane.verifyRecoveryProof(validProof), "prova assinada valida deve ser aceita");

        vm.expectEmit(true, true, true, true, address(safetyPlane));
        emit IGuardianHierarchy.ProposalHoldReleased(
            PROPOSAL_HASH, releaseActionHash, warden2, expectedEnvelope, evidenceDigest
        );
        vm.expectEmit(true, true, true, true, address(safetyPlane));
        emit IGuardianHierarchy.EnvelopeRecoveryExecuted(
            safetyPlane.RECOVERY_RELEASE_HOLD(),
            PROPOSAL_HASH,
            releaseActionHash,
            warden2,
            expectedEnvelope,
            evidenceDigest,
            nowTs
        );
        vm.prank(warden2);
        safetyPlane.releaseProposalHold(PROPOSAL_HASH, validProof);
        assertEq(
            uint256(safetyPlane.getProposalHoldState(PROPOSAL_HASH)),
            uint256(IGuardianHierarchy.ProposalHoldState.RELEASED)
        );

        // 3. Atinge quórum 2-de-3 para disarmCircuitBreaker e valida bloqueio fail-closed sem prova válida.
        bytes32 disarmActionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(disarmActionHash);
        vm.prank(warden3);
        safetyPlane.approveRecoveryAction(disarmActionHash);

        vm.prank(warden3);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.disarmCircuitBreaker(emptyProof);

        vm.prank(warden3);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.disarmCircuitBreaker(divergentProof);

        assertTrue(safetyPlane.circuitBreakerTripped(), "disjuntor deve permanecer acionado sem prova valida");

        vm.expectEmit(true, true, true, true, address(safetyPlane));
        emit IGuardianHierarchy.EnvelopeRecoveryExecuted(
            safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(),
            bytes32(0),
            disarmActionHash,
            warden3,
            expectedEnvelope,
            evidenceDigest,
            nowTs
        );
        vm.prank(warden3);
        safetyPlane.disarmCircuitBreaker(validProof);
        assertFalse(safetyPlane.circuitBreakerTripped(), "disjuntor deve desarmar com prova valida");

        // 4. Atinge quórum 2-de-3 para unpauseModel e valida bloqueio fail-closed sem prova válida.
        bytes32 unpauseActionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_UNPAUSE_MODEL(), MODEL_ID, safetyPlane.recoveryNonce()
        );
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(unpauseActionHash);
        vm.prank(warden3);
        safetyPlane.approveRecoveryAction(unpauseActionHash);

        vm.prank(warden3);
        vm.expectRevert(IGuardianHierarchy.InvalidRecoveryProof.selector);
        safetyPlane.unpauseModel(MODEL_ID, emptyProof);
        assertTrue(safetyPlane.pausedModel(MODEL_ID), "modelo deve permanecer pausado sem prova valida");

        vm.expectEmit(true, true, true, true, address(safetyPlane));
        emit IGuardianHierarchy.EnvelopeRecoveryExecuted(
            safetyPlane.RECOVERY_UNPAUSE_MODEL(),
            MODEL_ID,
            unpauseActionHash,
            warden3,
            expectedEnvelope,
            evidenceDigest,
            nowTs
        );
        vm.prank(warden3);
        safetyPlane.unpauseModel(MODEL_ID, validProof);
        assertFalse(safetyPlane.pausedModel(MODEL_ID), "modelo deve ser despausado com prova valida");

        // 5. Após todas as desescaladas com prova válida, ActionGate volta a aprovar execução.
        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(okRes.approved, "ActionGate deve aprovar apos desescaladas com EnvelopeRecoveryProof");
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
    }

    /// @notice Falsifica contenção cross-domain na matriz hierárquica L7:
    ///         ALPHA -> EXECUTION_AND_MODEL, BETA -> PROPOSAL_AND_ATTENDANT, GAMMA -> CONSENT_COMPLIANCE,
    ///         WARDEN -> todos os domínios.
    function test_guardian_domain_matrix_rejects_cross_domain_containment() public {
        address attendant = address(0xA77E4DA1);
        bytes32 consentScope = keccak256("consent-l7-domain-test");
        bytes32 actionType = keccak256("action:chat:l7-domain");
        bytes32 proposalBeta = keccak256("proposal-l7-beta-hold");
        bytes32 proposalWarden = keccak256("proposal-l7-warden-hold");

        bytes32 attendantActionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_AUTHORIZED_ATTENDANT(),
            keccak256(abi.encode(attendant, true)),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(attendantActionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(attendantActionHash);
        vm.prank(warden2);
        safetyPlane.setAuthorizedAttendant(attendant, true);
        uint64 consentExpiry = uint64(block.timestamp + 3600);
        bytes32 consentActionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_REGISTER_CONSENT_SCOPE(),
            keccak256(abi.encode(consentScope, true, consentExpiry, actionType)),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(consentActionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(consentActionHash);
        vm.prank(warden2);
        safetyPlane.registerConsentScope(consentScope, true, consentExpiry, actionType);

        // 1. Verifica projeção canônica `canPerformContainment` para cada papel e domínio.
        assertTrue(
            safetyPlane.canPerformContainment(GUARDIAN_ALPHA, IGuardianHierarchy.ContainmentDomain.EXECUTION_AND_MODEL)
        );
        assertFalse(
            safetyPlane.canPerformContainment(
                GUARDIAN_ALPHA, IGuardianHierarchy.ContainmentDomain.PROPOSAL_AND_ATTENDANT
            )
        );
        assertFalse(
            safetyPlane.canPerformContainment(GUARDIAN_ALPHA, IGuardianHierarchy.ContainmentDomain.CONSENT_COMPLIANCE)
        );

        assertFalse(
            safetyPlane.canPerformContainment(GUARDIAN_BETA, IGuardianHierarchy.ContainmentDomain.EXECUTION_AND_MODEL)
        );
        assertTrue(
            safetyPlane.canPerformContainment(
                GUARDIAN_BETA, IGuardianHierarchy.ContainmentDomain.PROPOSAL_AND_ATTENDANT
            )
        );
        assertFalse(
            safetyPlane.canPerformContainment(GUARDIAN_BETA, IGuardianHierarchy.ContainmentDomain.CONSENT_COMPLIANCE)
        );

        assertFalse(
            safetyPlane.canPerformContainment(GUARDIAN_GAMMA, IGuardianHierarchy.ContainmentDomain.EXECUTION_AND_MODEL)
        );
        assertFalse(
            safetyPlane.canPerformContainment(
                GUARDIAN_GAMMA, IGuardianHierarchy.ContainmentDomain.PROPOSAL_AND_ATTENDANT
            )
        );
        assertTrue(
            safetyPlane.canPerformContainment(GUARDIAN_GAMMA, IGuardianHierarchy.ContainmentDomain.CONSENT_COMPLIANCE)
        );

        assertTrue(safetyPlane.canPerformContainment(warden1, IGuardianHierarchy.ContainmentDomain.EXECUTION_AND_MODEL));
        assertTrue(
            safetyPlane.canPerformContainment(warden1, IGuardianHierarchy.ContainmentDomain.PROPOSAL_AND_ATTENDANT)
        );
        assertTrue(safetyPlane.canPerformContainment(warden1, IGuardianHierarchy.ContainmentDomain.CONSENT_COMPLIANCE));

        assertFalse(safetyPlane.canPerformContainment(signer, IGuardianHierarchy.ContainmentDomain.EXECUTION_AND_MODEL));
        assertFalse(
            safetyPlane.canPerformContainment(signer, IGuardianHierarchy.ContainmentDomain.PROPOSAL_AND_ATTENDANT)
        );
        assertFalse(safetyPlane.canPerformContainment(signer, IGuardianHierarchy.ContainmentDomain.CONSENT_COMPLIANCE));

        // 2. Contenção cross-domain deve reverter com Unauthorized() sem mutar estado.
        // ALPHA não pode executar ações de BETA ou GAMMA.
        vm.startPrank(GUARDIAN_ALPHA);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.placeProposalHold(proposalBeta, ReasonCodes.SAFETY_HOLD);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.revokeAuthorizedAttendant(attendant);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.revokeConsentScope(consentScope);
        vm.stopPrank();

        // BETA não pode executar ações de ALPHA ou GAMMA.
        vm.startPrank(GUARDIAN_BETA);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.tripCircuitBreaker();
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.pauseModel(MODEL_ID);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.revokeConsentScope(consentScope);
        vm.stopPrank();

        // GAMMA não pode executar ações de ALPHA ou BETA.
        vm.startPrank(GUARDIAN_GAMMA);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.tripCircuitBreaker();
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.pauseModel(MODEL_ID);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.placeProposalHold(proposalBeta, ReasonCodes.SAFETY_HOLD);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.revokeAuthorizedAttendant(attendant);
        vm.stopPrank();

        // 3. Contenção dentro do domínio autorizado funciona imediatamente (fail-closed).
        vm.prank(GUARDIAN_BETA);
        safetyPlane.placeProposalHold(proposalBeta, ReasonCodes.SAFETY_HOLD);
        assertEq(
            uint256(safetyPlane.getProposalHoldState(proposalBeta)), uint256(IGuardianHierarchy.ProposalHoldState.HELD)
        );

        vm.prank(GUARDIAN_BETA);
        safetyPlane.revokeAuthorizedAttendant(attendant);
        assertFalse(safetyPlane.isAuthorizedAttendant(attendant));

        vm.prank(GUARDIAN_GAMMA);
        safetyPlane.revokeConsentScope(consentScope);
        assertFalse(safetyPlane.isConsentScopeActive(consentScope));

        vm.prank(GUARDIAN_ALPHA);
        safetyPlane.pauseModel(MODEL_ID);
        assertTrue(safetyPlane.pausedModel(MODEL_ID));

        vm.prank(GUARDIAN_ALPHA);
        safetyPlane.tripCircuitBreaker();
        assertTrue(safetyPlane.circuitBreakerTripped());

        // 4. Warden tem superset de contenção em todos os três domínios.
        bytes32 consentScopeWarden = keccak256("consent-l7-warden-domain");
        bytes32 consentWardenHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_REGISTER_CONSENT_SCOPE(),
            keccak256(abi.encode(consentScopeWarden, true, consentExpiry, actionType)),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(consentWardenHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(consentWardenHash);
        vm.prank(warden2);
        safetyPlane.registerConsentScope(consentScopeWarden, true, consentExpiry, actionType);
        vm.startPrank(warden1);
        safetyPlane.placeProposalHold(proposalWarden, ReasonCodes.SAFETY_HOLD);
        safetyPlane.revokeConsentScope(consentScopeWarden);
        vm.stopPrank();
        assertEq(
            uint256(safetyPlane.getProposalHoldState(proposalWarden)),
            uint256(IGuardianHierarchy.ProposalHoldState.HELD)
        );
        assertFalse(safetyPlane.isConsentScopeActive(consentScopeWarden));
    }

    /// @notice Garante que após `configureWardenTriumvirate`, mutações críticas de administração
    ///         (`setGuardianAi`, `setAuthorizedGate`, `setSignatureVerifier`, `commitAtomicPolicyEpoch`,
    ///         `setHeartbeatConfig`) rejeitam `admin` unilateral e 1-de-3 Warden, exigindo quórum 2-de-3.
    function test_admin_mutations_require_triumvirate_quorum_after_bootstrap() public {
        // 1. Implanta SafetyPlane limpo para comprovar bootstrap unilateral pré-triunvirato.
        SafetyPlane freshPlane = new SafetyPlane(policyRegistry);
        ECDSAVerifier verifierV2 = new ECDSAVerifier();
        address newAlpha = address(0x60A2D1F1);
        address newGate = address(0x9A7E0001);

        // Pré-triunvirato: admin executa bootstrap unilateralmente nas 5 funções.
        freshPlane.setSignatureVerifier(verifier);
        freshPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, GUARDIAN_ALPHA);
        freshPlane.setAuthorizedGate(address(gate));
        freshPlane.setHeartbeatConfig(true, 60);
        freshPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: POLICY_HASH_V1,
                activatedAt: 0
            })
        );
        assertFalse(freshPlane.triumvirateConfigured());

        // 2. Configura Warden Triumvirate: encerra bootstrap unilateral.
        freshPlane.configureWardenTriumvirate(warden1, warden2, warden3);
        assertTrue(freshPlane.triumvirateConfigured());

        // 3a. setGuardianAi: admin falha (Unauthorized), 1 Warden falha (QuorumNotReached), 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, newAlpha);

        bytes32 setGuardianHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_GUARDIAN_AI(),
            keccak256(abi.encode(IGuardianHierarchy.GuardianRole.ALPHA, newAlpha)),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(setGuardianHash);
        vm.prank(warden1);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, setGuardianHash, uint8(1), uint8(2))
        );
        freshPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, newAlpha);

        vm.prank(warden2);
        freshPlane.approveRecoveryAction(setGuardianHash);
        vm.prank(warden2);
        freshPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, newAlpha);
        assertEq(freshPlane.getGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA), newAlpha);

        // 3b. setAuthorizedGate: admin falha, 1 Warden falha, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setAuthorizedGate(newGate);

        bytes32 setGateHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_AUTHORIZED_GATE(), keccak256(abi.encode(newGate)), freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(setGateHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, setGateHash, uint8(1), uint8(2)));
        freshPlane.setAuthorizedGate(newGate);

        vm.prank(warden3);
        freshPlane.approveRecoveryAction(setGateHash);
        vm.prank(warden3);
        freshPlane.setAuthorizedGate(newGate);
        assertEq(freshPlane.authorizedGate(), newGate);

        // 3c. setSignatureVerifier: admin falha, 1 Warden falha, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setSignatureVerifier(verifierV2);

        bytes32 setVerifierHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_SIGNATURE_VERIFIER(),
            keccak256(abi.encode(address(verifierV2))),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden2);
        freshPlane.approveRecoveryAction(setVerifierHash);
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, setVerifierHash, uint8(1), uint8(2))
        );
        freshPlane.setSignatureVerifier(verifierV2);

        vm.prank(warden3);
        freshPlane.approveRecoveryAction(setVerifierHash);
        vm.prank(warden3);
        freshPlane.setSignatureVerifier(verifierV2);
        assertEq(address(freshPlane.signatureVerifier()), address(verifierV2));

        // 3d. setHeartbeatConfig: admin falha, 1 Warden falha, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setHeartbeatConfig(false, 45);

        bytes32 setHbHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_HEARTBEAT_CONFIG(),
            keccak256(abi.encode(false, uint64(45))),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(setHbHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, setHbHash, uint8(1), uint8(2)));
        freshPlane.setHeartbeatConfig(false, 45);

        vm.prank(warden2);
        freshPlane.approveRecoveryAction(setHbHash);
        vm.prank(warden2);
        freshPlane.setHeartbeatConfig(false, 45);
        assertFalse(freshPlane.heartbeatEnforced());
        assertEq(freshPlane.heartbeatTtlSeconds(), 45);

        // 3e. commitAtomicPolicyEpoch (sucessor canônico de setActivePolicy): admin falha, 1 Warden falha, 2-de-3 sucede.
        ISafetyPlane.AtomicPolicyEpoch memory epoch2 = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 2,
            policyId: POLICY_ID,
            policyVersion: 1,
            requireRegisteredClaim: true,
            requireActionScope: false,
            policyBundleHash: keccak256("aegis-policy-document-v2"),
            activatedAt: 0
        });
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.commitAtomicPolicyEpoch(epoch2);

        bytes32 setPolicyHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_ACTIVE_POLICY(), keccak256(abi.encode(epoch2)), freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(setPolicyHash);
        vm.prank(warden1);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, setPolicyHash, uint8(1), uint8(2))
        );
        freshPlane.commitAtomicPolicyEpoch(epoch2);

        vm.prank(warden3);
        freshPlane.approveRecoveryAction(setPolicyHash);
        vm.prank(warden3);
        freshPlane.commitAtomicPolicyEpoch(epoch2);
        assertEq(freshPlane.activeEpochId(), 2);
        assertTrue(freshPlane.requireRegisteredClaim());
    }

    /// @notice Garante que após `configureWardenTriumvirate`, o `admin` unilateral não consegue contornar o
    ///         quórum 2-de-3 via `stagePolicyEpoch`, `activatePolicyEpoch`, `setActiveEnvelopeDigest`,
    ///         `setHeartbeatRelayer`, `setAuthorizedAttendant` ou `setModelAllowed`.
    function testAdminCannotBypassTriumvirateViaStageActivateOrEnvelopeOrRelayer() public {
        SafetyPlane freshPlane = new SafetyPlane(policyRegistry);
        bytes32 envelopeV1 = keccak256("operational-envelope-bootstrap-v1");
        bytes32 envelopeV2 = keccak256("operational-envelope-post-bootstrap-v2");
        address relayerV1 = address(0x2E1A1E21);
        address relayerV2 = address(0x2E1A1E22);
        address attendantV1 = address(0xA77E0001);
        address attendantV2 = address(0xA77E0002);
        bytes32 modelV2 = keccak256("chatevm-stage3-v2-post-bootstrap");

        // 1. Pré-bootstrap (!triumvirateConfigured): admin executa unilateralmente todas as 6 funções.
        uint256 epoch1 = freshPlane.stagePolicyEpoch(POLICY_ID, 1, false, false);
        assertEq(epoch1, 1);
        freshPlane.activatePolicyEpoch(epoch1);
        assertEq(freshPlane.activeEpochId(), epoch1);

        freshPlane.setActiveEnvelopeDigest(envelopeV1);
        assertEq(freshPlane.activeEnvelopeDigest(), envelopeV1);

        freshPlane.setHeartbeatRelayer(relayerV1);
        assertEq(freshPlane.heartbeatRelayer(), relayerV1);

        freshPlane.setAuthorizedAttendant(attendantV1, true);
        assertTrue(freshPlane.isAuthorizedAttendant(attendantV1));

        freshPlane.setModelAllowed(MODEL_ID, true);
        assertTrue(freshPlane.allowedModels(MODEL_ID));

        // 2. Configura o Warden Triumvirate: encerra administração unilateral.
        freshPlane.configureWardenTriumvirate(warden1, warden2, warden3);
        assertTrue(freshPlane.triumvirateConfigured());

        // 3a. stagePolicyEpoch: admin reverte Unauthorized, 1 Warden reverte QuorumNotReached, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.stagePolicyEpoch(POLICY_ID, 1, true, false);

        bytes32 stageHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_STAGE_POLICY_EPOCH(),
            keccak256(abi.encode(POLICY_ID, uint256(1), true, false)),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(stageHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, stageHash, uint8(1), uint8(2)));
        freshPlane.stagePolicyEpoch(POLICY_ID, 1, true, false);

        vm.prank(warden2);
        freshPlane.approveRecoveryAction(stageHash);
        vm.prank(warden2);
        uint256 epoch2 = freshPlane.stagePolicyEpoch(POLICY_ID, 1, true, false);
        assertEq(epoch2, 2);

        // 3b. activatePolicyEpoch: admin reverte Unauthorized, 1 Warden reverte QuorumNotReached, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.activatePolicyEpoch(epoch2);

        bytes32 activateHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_ACTIVATE_POLICY_EPOCH(), keccak256(abi.encode(epoch2)), freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(activateHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, activateHash, uint8(1), uint8(2)));
        freshPlane.activatePolicyEpoch(epoch2);

        vm.prank(warden3);
        freshPlane.approveRecoveryAction(activateHash);
        vm.prank(warden3);
        freshPlane.activatePolicyEpoch(epoch2);
        assertEq(freshPlane.activeEpochId(), epoch2);
        assertTrue(freshPlane.requireRegisteredClaim());

        // 3c. setActiveEnvelopeDigest: admin reverte Unauthorized, 1 Warden reverte QuorumNotReached, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setActiveEnvelopeDigest(envelopeV2);

        bytes32 envelopeHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST(),
            keccak256(abi.encode(envelopeV2)),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden2);
        freshPlane.approveRecoveryAction(envelopeHash);
        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, envelopeHash, uint8(1), uint8(2)));
        freshPlane.setActiveEnvelopeDigest(envelopeV2);

        vm.prank(warden3);
        freshPlane.approveRecoveryAction(envelopeHash);
        vm.prank(warden3);
        freshPlane.setActiveEnvelopeDigest(envelopeV2);
        assertEq(freshPlane.activeEnvelopeDigest(), envelopeV2);

        // 3d. setHeartbeatRelayer: admin reverte Unauthorized, 1 Warden reverte QuorumNotReached, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setHeartbeatRelayer(relayerV2);

        bytes32 relayerHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_HEARTBEAT_RELAYER(), keccak256(abi.encode(relayerV2)), freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(relayerHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, relayerHash, uint8(1), uint8(2)));
        freshPlane.setHeartbeatRelayer(relayerV2);

        vm.prank(warden2);
        freshPlane.approveRecoveryAction(relayerHash);
        vm.prank(warden2);
        freshPlane.setHeartbeatRelayer(relayerV2);
        assertEq(freshPlane.heartbeatRelayer(), relayerV2);

        // 3e. setAuthorizedAttendant: admin reverte Unauthorized, 1 Warden reverte QuorumNotReached, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setAuthorizedAttendant(attendantV2, true);

        bytes32 attendantHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_AUTHORIZED_ATTENDANT(),
            keccak256(abi.encode(attendantV2, true)),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden2);
        freshPlane.approveRecoveryAction(attendantHash);
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, attendantHash, uint8(1), uint8(2))
        );
        freshPlane.setAuthorizedAttendant(attendantV2, true);

        vm.prank(warden3);
        freshPlane.approveRecoveryAction(attendantHash);
        vm.prank(warden3);
        freshPlane.setAuthorizedAttendant(attendantV2, true);
        assertTrue(freshPlane.isAuthorizedAttendant(attendantV2));

        // 3f. setModelAllowed: admin reverte Unauthorized, 1 Warden reverte QuorumNotReached, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setModelAllowed(modelV2, true);

        bytes32 modelHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_MODEL_ALLOWED(), keccak256(abi.encode(modelV2, true)), freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(modelHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, modelHash, uint8(1), uint8(2)));
        freshPlane.setModelAllowed(modelV2, true);

        vm.prank(warden3);
        freshPlane.approveRecoveryAction(modelHash);
        vm.prank(warden3);
        freshPlane.setModelAllowed(modelV2, true);
        assertTrue(freshPlane.allowedModels(modelV2));
    }

    function _approveQuorumOn(
        SafetyPlane target,
        bytes32 actionType,
        bytes32 payloadHash,
        address firstWarden,
        address secondWarden
    ) internal returns (bytes32 actionHash) {
        actionHash = target.computeRecoveryActionHash(actionType, payloadHash, target.recoveryNonce());
        vm.prank(firstWarden);
        target.approveRecoveryAction(actionHash);
        vm.prank(secondWarden);
        target.approveRecoveryAction(actionHash);
    }

    /// @notice Garante que pós-bootstrap todas as 8 mutações residuais de orçamento/gás e consentimento LGPD/PII
    ///         (`setWindowConfig`, `setModelWindowBudget`, `setDefaultMaxGas`, `setModelMaxGas`,
    ///         `setStrictConsentRegistry`, `setProhibitedPiiScope`, `registerConsentScope` e `grantConsentScope`)
    ///         exigem quórum 2-de-3 do `Warden Triumvirate`, bloqueiam bypass unilateral e replay, preservam
    ///         revogação imediata por `Guardian GAMMA` e protegem o consumo real via `ActionGate`.
    function testPostBootstrapConsentAndBudgetMutationsRequireTriumvirateQuorum() public {
        SafetyPlane freshPlane = new SafetyPlane(policyRegistry);
        bytes32 scopeV1 = keccak256("consent-lgpd-bootstrap-v1");
        bytes32 scopeV2 = keccak256("consent-lgpd-post-bootstrap-v2");
        bytes32 prohibitedScopeV1 = keccak256("pii-prohibited-v1");
        bytes32 prohibitedScopeV2 = keccak256("pii-prohibited-v2");
        bytes32 purposeChat = keccak256("action:chat:lgpd-quorum");
        uint64 expiryV1 = uint64(block.timestamp + 3600);
        uint64 expiryV2 = uint64(block.timestamp + 7200);

        // 1. Pré-bootstrap (!triumvirateConfigured): admin configura todas as 7 funções unilateralmente.
        freshPlane.setSignatureVerifier(verifier);
        freshPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: true,
                requireActionScope: false,
                policyBundleHash: POLICY_HASH_V1,
                activatedAt: 0
            })
        );
        freshPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.GAMMA, GUARDIAN_GAMMA);
        freshPlane.setModelAllowed(MODEL_ID, true);
        freshPlane.setWindowConfig(60, 10);
        freshPlane.setModelWindowBudget(MODEL_ID, 5);
        freshPlane.setDefaultMaxGas(500_000);
        freshPlane.setModelMaxGas(MODEL_ID, 300_000);
        freshPlane.setStrictConsentRegistry(true);
        freshPlane.setProhibitedPiiScope(prohibitedScopeV1, true);
        freshPlane.registerConsentScope(scopeV1, true, expiryV1, purposeChat);

        ActionGate freshGate = new ActionGate(freshPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        freshGate.setSeamS7(new SeamS7Stub());
        freshPlane.setAuthorizedGate(address(freshGate));

        // 2. Finaliza bootstrap configurando o Warden Triumvirate.
        freshPlane.configureWardenTriumvirate(warden1, warden2, warden3);
        assertTrue(freshPlane.triumvirateConfigured());

        // 3a. setWindowConfig: admin reverte Unauthorized, 1 Warden reverte QuorumNotReached,
        //     substituição de argumentos reverte, 2-de-3 sucede e replay reverte.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setWindowConfig(120, 1);

        bytes32 windowHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_WINDOW_CONFIG(),
            keccak256(abi.encode(uint64(120), uint256(1))),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(windowHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, windowHash, uint8(1), uint8(2)));
        freshPlane.setWindowConfig(120, 1);

        vm.prank(warden2);
        freshPlane.approveRecoveryAction(windowHash);
        // Substituição de argumentos deve falhar fechado (digest diferente).
        bytes32 forgedWindowHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_WINDOW_CONFIG(),
            keccak256(abi.encode(uint64(120), uint256(999))),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, forgedWindowHash, uint8(0), uint8(2))
        );
        freshPlane.setWindowConfig(120, 999);

        vm.prank(warden2);
        freshPlane.setWindowConfig(120, 1);
        assertEq(freshPlane.windowDuration(), 120);
        assertEq(freshPlane.defaultWindowBudget(), 1);

        // Replay imediato com o novo recoveryNonce deve reverter.
        bytes32 replayWindowHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_WINDOW_CONFIG(),
            keccak256(abi.encode(uint64(120), uint256(1))),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, replayWindowHash, uint8(0), uint8(2))
        );
        freshPlane.setWindowConfig(120, 1);

        // 3b. setModelWindowBudget: admin reverte, 1 Warden reverte, 2-de-3 sucede (define orçamento = 1).
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setModelWindowBudget(MODEL_ID, 1);
        _approveQuorumOn(
            freshPlane,
            freshPlane.RECOVERY_SET_MODEL_WINDOW_BUDGET(),
            keccak256(abi.encode(MODEL_ID, uint256(1))),
            warden1,
            warden3
        );
        vm.prank(warden3);
        freshPlane.setModelWindowBudget(MODEL_ID, 1);
        assertEq(freshPlane.modelWindowBudget(MODEL_ID), 1);

        // 3c. setDefaultMaxGas: admin reverte, 1 Warden reverte, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setDefaultMaxGas(750_000);
        _approveQuorumOn(
            freshPlane,
            freshPlane.RECOVERY_SET_DEFAULT_MAX_GAS(),
            keccak256(abi.encode(uint256(750_000))),
            warden2,
            warden3
        );
        vm.prank(warden3);
        freshPlane.setDefaultMaxGas(750_000);
        assertEq(freshPlane.defaultMaxGas(), 750_000);

        // 3d. setModelMaxGas: admin reverte, 1 Warden reverte, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setModelMaxGas(MODEL_ID, 450_000);
        _approveQuorumOn(
            freshPlane,
            freshPlane.RECOVERY_SET_MODEL_MAX_GAS(),
            keccak256(abi.encode(MODEL_ID, uint256(450_000))),
            warden1,
            warden2
        );
        vm.prank(warden1);
        freshPlane.setModelMaxGas(MODEL_ID, 450_000);
        assertEq(freshPlane.modelMaxGas(MODEL_ID), 450_000);

        // 3e. setStrictConsentRegistry: admin reverte, 2-de-3 sucede (desliga e religa).
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setStrictConsentRegistry(false);
        _approveQuorumOn(
            freshPlane,
            freshPlane.RECOVERY_SET_STRICT_CONSENT_REGISTRY(),
            keccak256(abi.encode(false)),
            warden1,
            warden3
        );
        vm.prank(warden1);
        freshPlane.setStrictConsentRegistry(false);
        assertFalse(freshPlane.strictConsentRegistry());

        _approveQuorumOn(
            freshPlane, freshPlane.RECOVERY_SET_STRICT_CONSENT_REGISTRY(), keccak256(abi.encode(true)), warden2, warden3
        );
        vm.prank(warden2);
        freshPlane.setStrictConsentRegistry(true);
        assertTrue(freshPlane.strictConsentRegistry());

        // 3f. setProhibitedPiiScope: admin reverte, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setProhibitedPiiScope(prohibitedScopeV2, true);
        _approveQuorumOn(
            freshPlane,
            freshPlane.RECOVERY_SET_PROHIBITED_PII_SCOPE(),
            keccak256(abi.encode(prohibitedScopeV2, true)),
            warden1,
            warden2
        );
        vm.prank(warden2);
        freshPlane.setProhibitedPiiScope(prohibitedScopeV2, true);
        assertTrue(freshPlane.prohibitedPiiScopes(prohibitedScopeV2));

        // 3g. registerConsentScope: admin reverte, 2-de-3 sucede.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.registerConsentScope(scopeV2, true, expiryV2, purposeChat);
        _approveQuorumOn(
            freshPlane,
            freshPlane.RECOVERY_REGISTER_CONSENT_SCOPE(),
            keccak256(abi.encode(scopeV2, true, expiryV2, purposeChat)),
            warden1,
            warden3
        );
        vm.prank(warden3);
        freshPlane.registerConsentScope(scopeV2, true, expiryV2, purposeChat);
        assertTrue(freshPlane.isConsentScopeActive(scopeV2));

        // 4. Assimetria de segurança LGPD: Guardian GAMMA revoga imediatamente (1-de-3 fail-closed),
        //    mas reativar via grantConsentScope com 1 Warden ou admin reverte; exige quórum 2-de-3.
        vm.prank(GUARDIAN_GAMMA);
        freshPlane.revokeConsentScope(scopeV1);
        assertFalse(freshPlane.isConsentScopeActive(scopeV1));

        ISafetyPlane.ComplianceContext memory complianceCtx = ISafetyPlane.ComplianceContext({
            consentScope: scopeV1,
            piiCommitment: keccak256("pii-commit-sanitized"),
            regulatoryTrailHash: keccak256("reg-trail-decree-13135"),
            piiExposed: true,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });
        (bool complianceAllowed, bytes32 complianceReason, bytes32 vetoReason) = freshPlane.evaluateCompliance(
            PROPOSAL_HASH, MODEL_ID, purposeChat, bytes("payload pseudonimizado sem cpf"), complianceCtx
        );
        assertFalse(complianceAllowed);
        assertEq(complianceReason, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(vetoReason, freshPlane.VETO_REASON_CONSENT_SCOPE_INVALID());

        // Admin não pode chamar grantConsentScope.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.grantConsentScope(scopeV1, true, expiryV2, purposeChat);

        // Apenas 1 Warden não pode reativar o consentScope revogado por Guardian GAMMA.
        bytes32 grantHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_CONSENT_SCOPE(),
            keccak256(abi.encode(scopeV1, true, expiryV2, purposeChat)),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden1);
        freshPlane.approveRecoveryAction(grantHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, grantHash, uint8(1), uint8(2)));
        freshPlane.grantConsentScope(scopeV1, true, expiryV2, purposeChat);
        assertFalse(freshPlane.isConsentScopeActive(scopeV1));

        // Com 2-de-3 Wardens, grantConsentScope reativa o escopo e bloqueia replay.
        vm.prank(warden2);
        freshPlane.approveRecoveryAction(grantHash);
        vm.prank(warden2);
        freshPlane.grantConsentScope(scopeV1, true, expiryV2, purposeChat);
        assertTrue(freshPlane.isConsentScopeActive(scopeV1));

        bytes32 replayGrantHash = freshPlane.computeRecoveryActionHash(
            freshPlane.RECOVERY_SET_CONSENT_SCOPE(),
            keccak256(abi.encode(scopeV1, true, expiryV2, purposeChat)),
            freshPlane.recoveryNonce()
        );
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, replayGrantHash, uint8(0), uint8(2))
        );
        freshPlane.grantConsentScope(scopeV1, true, expiryV2, purposeChat);

        (complianceAllowed, complianceReason, vetoReason) = freshPlane.evaluateCompliance(
            PROPOSAL_HASH, MODEL_ID, purposeChat, bytes("payload pseudonimizado sem cpf"), complianceCtx
        );
        assertTrue(complianceAllowed);
        assertEq(complianceReason, ReasonCodes.APPROVED);
        assertEq(vetoReason, bytes32(0));

        // 5. Consumo real via ActionGate: orçamento = 1 definido por quórum é imposto por consumeActionBudget;
        //    tentativa unilateral de admin elevar orçamento reverte e ActionGate permanece em REJECTED_RATE_LIMIT.
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 digest1 =
            freshGate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, freshPlane.currentPolicyEpoch().epochId);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(SIGNER_PK, digest1);
        ActionGate.GateResult memory res1 = freshGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            abi.encodePacked(r1, s1, v1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            freshPlane.currentPolicyEpoch().epochId
        );
        assertTrue(res1.approved);
        assertEq(res1.reasonCode, ReasonCodes.APPROVED);

        // Tentativa unilateral de bypass de rate limit por admin falha fechado.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setModelWindowBudget(MODEL_ID, 100);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.setWindowConfig(1, 100);

        bytes32 digest2 =
            freshGate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 2, PROMPT, freshPlane.currentPolicyEpoch().epochId);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(SIGNER_PK, digest2);
        ActionGate.GateResult memory res2 = freshGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            abi.encodePacked(r2, s2, v2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            freshPlane.currentPolicyEpoch().epochId
        );
        assertFalse(res2.approved);
        assertEq(res2.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);
    }
}

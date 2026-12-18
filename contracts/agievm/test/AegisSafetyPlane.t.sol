// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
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
        safetyPlane.setActivePolicy(POLICY_ID, 1);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, GUARDIAN_ALPHA);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.BETA, GUARDIAN_BETA);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.GAMMA, GUARDIAN_GAMMA);
        safetyPlane.setWindowConfig(60, 3);
        safetyPlane.setModelWindowBudget(MODEL_ID, 2);
        safetyPlane.setRequireRegisteredClaim(true);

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

    function _approveGovernance(bytes32 actionType, bytes32 targetId) internal returns (bytes32 actionHash) {
        actionHash = safetyPlane.computeRecoveryActionHash(actionType, targetId, safetyPlane.recoveryNonce());
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(actionHash);
    }

    function _sign(bytes32 proposalHash, bytes32 modelId, uint256 nonce) internal view returns (bytes memory sig) {
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(r1.approved);

        ActionGate.GateResult memory r2 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(r2.approved);

        // Ação 3 na mesma janela deve ser bloqueada por REJECTED_RATE_LIMIT.
        bytes memory sig3 = _sign(PROPOSAL_HASH, MODEL_ID, 3);
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        ActionGate.GateResult memory r3 =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 3, PROMPT, sig3, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assertFalse(r3.approved);
        assertEq(r3.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);

        // Avança para a próxima janela de 60s -> orçamento é restaurado.
        vm.warp(1_700_000_060);
        ActionGate.GateResult memory r4 =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 3, PROMPT, sig3, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assertTrue(r4.approved);
    }

    function test_heartbeat_ttl_enforced_solely_by_safety_plane_fail_closed() public {
        _approveGovernance(safetyPlane.RECOVERY_SET_HEARTBEAT_CONFIG(), keccak256(abi.encode(true, uint64(30))));
        vm.prank(warden1);
        safetyPlane.setHeartbeatConfig(true, 30);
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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

        // Durante os 2 bloqueios por circuit breaker, verifier e chat NÃO são chamados (1 chamada total apenas após desarme 2-de-3).
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        ActionGate.GateResult memory blockedRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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

        vm.prank(GUARDIAN_ALPHA);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.disarmCircuitBreaker();

        // Um único Warden não consegue desarmar sem quórum 2-de-3 (0 ou 1 aprovação).
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, actionHash, uint8(0), uint8(2)));
        safetyPlane.disarmCircuitBreaker();

        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(actionHash);

        // Reaprovação pelo mesmo Warden reverte.
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.AlreadyApproved.selector, actionHash, warden1));
        safetyPlane.approveRecoveryAction(actionHash);

        // Ainda com apenas 1 de 2 aprovações, desarme reverte e ActionGate continua bloqueando.
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, actionHash, uint8(1), uint8(2)));
        safetyPlane.disarmCircuitBreaker();

        ActionGate.GateResult memory stillBlocked = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(stillBlocked.approved);
        assertEq(stillBlocked.reasonCode, ReasonCodes.REJECTED_CIRCUIT_BREAKER);

        // Segundo Warden distinto completa quórum 2-de-3 -> desarme bem-sucedido e execução restaurada.
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(actionHash);

        vm.prank(warden2);
        safetyPlane.disarmCircuitBreaker();
        assertFalse(safetyPlane.circuitBreakerTripped(), "disjuntor deve estar desarmado apos quorum 2-de-3");

        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1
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

        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.SignedVetoIrreversible.selector, PROPOSAL_HASH));
        safetyPlane.releaseProposalHold(PROPOSAL_HASH);
    }

    function test_admin_mutations_require_triumvirate_quorum_after_bootstrap() public {
        assertTrue(safetyPlane.triumvirateConfigured(), "triunvirato deve estar configurado apos bootstrap");

        address newGuardianAlpha = address(0x60A2D1F1);
        address newGate = address(0x6A7E0002);
        ECDSAVerifier newVerifier = new ECDSAVerifier();
        uint256 policyV2 = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope-aegis-v2"),
            uint64(block.timestamp + 86400),
            keccak256("aegis-policy-document-v2")
        );

        // 1. Admin unilateral não pode executar nenhuma das 5 mutações sensíveis após bootstrap.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, newGuardianAlpha);

        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.setAuthorizedGate(newGate);

        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.setSignatureVerifier(newVerifier);

        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.setActivePolicy(POLICY_ID, policyV2);

        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.setHeartbeatConfig(true, 45);

        // 2. Um único Warden sem quórum 2-de-3 (0 ou 1 aprovação) reverte com QuorumNotReached.
        bytes32 guardianTarget = keccak256(abi.encode(IGuardianHierarchy.GuardianRole.ALPHA, newGuardianAlpha));
        bytes32 guardianHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_GUARDIAN_AI(), guardianTarget, safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, guardianHash, uint8(0), uint8(2)));
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, newGuardianAlpha);

        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(guardianHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, guardianHash, uint8(1), uint8(2)));
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, newGuardianAlpha);

        // 3. Quórum 2-de-3 do Warden Triumvirate aprova e executa cada uma das 5 mutações críticas.
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(guardianHash);
        vm.prank(warden2);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, newGuardianAlpha);
        assertEq(safetyPlane.guardianAlpha(), newGuardianAlpha);

        _approveGovernance(safetyPlane.RECOVERY_SET_AUTHORIZED_GATE(), keccak256(abi.encode(newGate)));
        vm.prank(warden1);
        safetyPlane.setAuthorizedGate(newGate);
        assertEq(safetyPlane.authorizedGate(), newGate);

        _approveGovernance(safetyPlane.RECOVERY_SET_SIGNATURE_VERIFIER(), keccak256(abi.encode(address(newVerifier))));
        vm.prank(warden2);
        safetyPlane.setSignatureVerifier(newVerifier);
        assertEq(address(safetyPlane.signatureVerifier()), address(newVerifier));

        _approveGovernance(safetyPlane.RECOVERY_SET_ACTIVE_POLICY(), keccak256(abi.encode(POLICY_ID, policyV2)));
        vm.prank(warden3);
        safetyPlane.setActivePolicy(POLICY_ID, policyV2);
        assertEq(safetyPlane.activePolicyVersion(), policyV2);

        _approveGovernance(safetyPlane.RECOVERY_SET_HEARTBEAT_CONFIG(), keccak256(abi.encode(true, uint64(45))));
        vm.prank(warden1);
        safetyPlane.setHeartbeatConfig(true, 45);
        assertTrue(safetyPlane.heartbeatEnforced());
        assertEq(safetyPlane.heartbeatTtlSeconds(), 45);
    }
}

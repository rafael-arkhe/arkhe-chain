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
import {SafetyPlane} from "../src/SafetyPlane.sol";

/// @notice Testes unitários e de fuzzing Foundry para decaimento monotônico de confiança
///         (`effective_trust = trust_score * exp(-lambda * days)`) e não-relaxamento de `SafetyPlane.sol`.
contract ActionGateTrustDecayTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;

    bytes32 private constant GATE_VERSION = keccak256("agievm-uni7-trust-decay-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-uni7-safety-v1");
    bytes32 private constant MODEL_ID = keccak256("arkhe-chat-v1");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-trust-001");
    bytes private constant PROMPT = bytes("executar acao com trust decay");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;

    address private signer;
    bytes private signerPubkey;
    bytes32 private signerKey;

    function setUp() public {
        vm.warp(1_765_000_000);
        signer = vm.addr(SIGNER_PK);
        signerPubkey = abi.encodePacked(signer);
        signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, signerPubkey));

        policyRegistry = new AegisPolicyRegistry();
        uint256 ver = policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("chat"),
            uint64(block.timestamp + 400 days),
            keccak256("aegis-policy-v1")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setActivePolicy(POLICY_ID, ver);
        safetyPlane.setModelAllowed(MODEL_ID, true);

        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("arkhe-chat-v1", bytes("ok"), keccak256("salt"));
        registry.setModel(MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        safetyPlane.setAuthorizedGate(address(gate));
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (bytes memory sig)
    {
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, nonce, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Fuzz: `effective_trust = trust_score * exp(-lambda * days)` é estritamente monotônica
    ///    não-crescente com `days` e nunca excede `trust_score`.
    function testFuzz_computeEffectiveTrust_monotonic_and_bounded(
        uint256 trustScore,
        uint256 lambdaPerDay,
        uint256 day1,
        uint256 deltaDays
    ) public view {
        trustScore = bound(trustScore, 0, gate.TRUST_SCALE());
        lambdaPerDay = bound(lambdaPerDay, 0, 10_000_000); // até 10.0 / dia
        day1 = bound(day1, 0, 10_000);
        deltaDays = bound(deltaDays, 0, 10_000);
        uint256 day2 = day1 + deltaDays;

        uint256 eff0 = gate.computeEffectiveTrust(trustScore, lambdaPerDay, 0);
        uint256 eff1 = gate.computeEffectiveTrust(trustScore, lambdaPerDay, day1);
        uint256 eff2 = gate.computeEffectiveTrust(trustScore, lambdaPerDay, day2);

        assertEq(eff0, trustScore);
        assertLe(eff1, trustScore);
        assertLe(eff2, trustScore);
        assertLe(eff2, eff1);
    }

    /// 2. Precisão determinística em pontos de referência (`exp(-0.5)`, `exp(-1)`, `exp(-2)`).
    function test_computeEffectiveTrust_reference_vectors() public view {
        // trust_score = 1.0 (1_000_000), lambda = 0.05 (50_000), days = 10 => exp(-0.5) ~= 0.606530
        uint256 effHalf = gate.computeEffectiveTrust(1_000_000, 50_000, 10);
        assertApproxEqAbs(effHalf, 606_530, 2);

        // exp(-1.0) ~= 0.367879
        uint256 effOne = gate.computeEffectiveTrust(1_000_000, 100_000, 10);
        assertApproxEqAbs(effOne, 367_879, 2);

        // exp(-2.0) ~= 0.135335
        uint256 effTwo = gate.computeEffectiveTrust(1_000_000, 200_000, 10);
        assertApproxEqAbs(effTwo, 135_335, 2);
    }

    /// 3. Fuzz: ações abaixo do limiar de confiança são rejeitadas com `REJECTED_INSUFFICIENT_TRUST`
    ///    sem invocar `IChatModel.chat()` e sem avançar `lastNonce[signerKey]`.
    function testFuzz_below_threshold_rejects_without_advancing_nonce(uint16 elapsedDaysRaw) public {
        uint256 elapsedDays = bound(uint256(elapsedDaysRaw), 10, 365);
        // trust = 900_000, lambda = 100_000 (0.1/dia), threshold = 500_000.
        // Para days >= 10: 900_000 * exp(-1.0) ~= 331_091 < 500_000.
        gate.configureTrustDecay(true, 100_000, 500_000);
        gate.setSignerTrust(signerKey, 900_000, uint64(block.timestamp));

        vm.warp(block.timestamp + elapsedDays * 1 days);
        assertLt(gate.getEffectiveTrust(signerKey), 500_000);

        bytes memory sig = _signAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 4. Confiança máxima (1.0, 0 dias) NUNCA relaxa vetos, circuit breaker, allowlist ou rate limit do `SafetyPlane.sol`.
    function test_trust_decay_never_relaxes_safety_plane_vetoes_or_circuit_breaker() public {
        gate.configureTrustDecay(true, 50_000, 500_000);
        gate.setSignerTrust(signerKey, 1_000_000, uint64(block.timestamp));

        // 4a. Circuit breaker acionado -> REJECTED_CIRCUIT_BREAKER prevalece (ordem M1).
        safetyPlane.setCircuitBreaker(true);
        bytes memory sig1 = _signAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        ActionGate.GateResult memory resCb = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig1, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resCb.approved);
        assertEq(resCb.reasonCode, ReasonCodes.REJECTED_CIRCUIT_BREAKER);
        assertEq(gate.lastNonce(signerKey), 0);
        safetyPlane.setCircuitBreaker(false);

        // 4b. Veto explícito de proposta -> REJECTED_SAFETY_PLANE prevalece.
        safetyPlane.setProposalVeto(PROPOSAL_HASH, true);
        ActionGate.GateResult memory resVeto = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig1, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resVeto.approved);
        assertEq(resVeto.reasonCode, ReasonCodes.REJECTED_SAFETY_PLANE);
        assertEq(gate.lastNonce(signerKey), 0);
        safetyPlane.setProposalVeto(PROPOSAL_HASH, false);

        // 4c. Rate limit esgotado (orçamento 1 por janela) -> primeira aprova, segunda retorna REJECTED_RATE_LIMIT.
        safetyPlane.setWindowConfig(3_600, 1);
        ActionGate.GateResult memory resOk = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig1, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(resOk.approved);
        assertEq(gate.lastNonce(signerKey), 1);

        bytes memory sig2 = _signAction(PROPOSAL_HASH, MODEL_ID, 2, PROMPT);
        ActionGate.GateResult memory resRate = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, sig2, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resRate.approved);
        assertEq(resRate.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);
        assertEq(gate.lastNonce(signerKey), 1);
    }
}

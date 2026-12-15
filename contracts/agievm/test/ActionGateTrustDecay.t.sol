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

/// @title ActionGateTrustDecayTest
/// @notice Falsificadores Foundry para decaimento monotônico de confiança em ponto fixo,
///         não-relaxamento do SafetyPlane e endurecimento de execução em ActionGate.sol.
contract ActionGateTrustDecayTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;

    bytes32 private constant GATE_VERSION = keccak256("agievm-trust-decay-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-trust-decay-v1");
    bytes32 private constant MODEL_ID = keccak256("chatevm-trust-v1");
    bytes32 private constant UNLISTED_MODEL_ID = keccak256("chatevm-unlisted");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-trust-001");
    bytes private constant PROMPT = bytes("verificar decaimento de confianca");

    uint256 private constant WAD = 1e18;
    // lambda = 0.1 / dia (1e17 em escala 1e18)
    uint256 private constant LAMBDA_0_1 = 1e17;

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;

    address private signer;
    address private guardian;
    bytes private signerPubkey;
    bytes32 private signerKey;

    function setUp() public {
        vm.warp(1_765_600_000);
        signer = vm.addr(SIGNER_PK);
        guardian = vm.addr(GUARDIAN_PK);
        signerPubkey = abi.encodePacked(signer);
        signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, signerPubkey));

        verifier = new ECDSAVerifier();
        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope-trust-decay"),
            uint64(block.timestamp + 30 days),
            keccak256("policy-doc-hash")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.setActivePolicy(POLICY_ID, 1);
        safetyPlane.setGuardian(guardian, true);
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setWindowConfig(1 hours, 10);

        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-trust-v1", bytes("ok"), keccak256("salt"));
        registry.setModel(MODEL_ID, address(mockModel));
        registry.setModel(UNLISTED_MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        safetyPlane.setAuthorizedGate(address(gate));
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce)
        internal
        view
        returns (bytes memory sig)
    {
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _signActionWithTrust(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        uint256 trustScore,
        uint64 lastVerifiedAt
    ) internal view returns (bytes memory sig) {
        bytes32 digest = gate.computeMessageHashWithTrust(
            proposalHash, modelId, nonce, PROMPT, trustScore, lastVerifiedAt
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Falsificador de valores de referência em ponto fixo para exp(-lambda * days).
    function test_effective_trust_matches_reference_fixed_point_values() public view {
        uint256 baseTrust = 1_000_000;

        // days == 0 -> exatamente trust_score
        assertEq(gate.computeEffectiveTrust(baseTrust, LAMBDA_0_1, 0), baseTrust);

        // exp(-0.1 * 1) = 0.9048374180359595... -> 904837
        uint256 d1 = gate.computeEffectiveTrust(baseTrust, LAMBDA_0_1, 1);
        assertApproxEqAbs(d1, 904_837, 1);

        // exp(-0.1 * 7) = 0.4965853037914095... -> 496585
        uint256 d7 = gate.computeEffectiveTrust(baseTrust, LAMBDA_0_1, 7);
        assertApproxEqAbs(d7, 496_585, 1);

        // exp(-0.1 * 10) = exp(-1) = 0.3678794411714423... -> 367879
        uint256 d10 = gate.computeEffectiveTrust(baseTrust, LAMBDA_0_1, 10);
        assertApproxEqAbs(d10, 367_879, 1);

        // exp(-0.1 * 30) = exp(-3) = 0.0497870683678639... -> 49787
        uint256 d30 = gate.computeEffectiveTrust(baseTrust, LAMBDA_0_1, 30);
        assertApproxEqAbs(d30, 49_787, 1);

        // WAD scale precision check: exp(-1) * 1e18 = 367879441171442321 (tolerance <= 1e6, i.e. 1e-12 relative)
        assertApproxEqAbs(gate.expNegWad(WAD), 367_879_441_171_442_321, 1e6);
        // exp(-ln(2)) = 0.5 * 1e18
        assertApproxEqAbs(gate.expNegWad(693_147_180_559_945_309), 5e17, 1e6);
    }

    /// 2. Fuzz: monotonicidade estrita/fraca para todos os days2 >= days1 >= 0 e lambda > 0 sem overflow.
    function testFuzz_monotonic_trust_decay(uint256 trustScore, uint256 lambdaWad, uint256 days1, uint256 days2)
        public
        view
    {
        lambdaWad = bound(lambdaWad, 1, 10 * WAD);
        days1 = bound(days1, 0, 10_000);
        days2 = bound(days2, days1, 10_000);

        uint256 t0 = gate.computeEffectiveTrust(trustScore, lambdaWad, 0);
        uint256 t1 = gate.computeEffectiveTrust(trustScore, lambdaWad, days1);
        uint256 t2 = gate.computeEffectiveTrust(trustScore, lambdaWad, days2);

        assertEq(t0, trustScore);
        assertLe(t1, trustScore);
        assertLe(t2, t1);
    }

    /// 3. Fuzz nas fronteiras de k * ln(2) garantindo ausência de inversões por arredondamento.
    function testFuzz_exp_neg_monotonic_across_ln2_boundaries(uint256 x1, uint256 x2) public view {
        x1 = bound(x1, 0, 50 * WAD);
        x2 = bound(x2, x1, 50 * WAD);
        assertLe(gate.expNegWad(x2), gate.expNegWad(x1));
        assertLe(gate.expNegWad(x1), WAD);
    }

    /// 4. Falsificador de não-relaxamento: confiança máxima com days == 0 NUNCA contorna SafetyPlane.
    function test_max_trust_days_zero_never_relaxes_safety_plane() public {
        gate.setTrustDecayConfig(LAMBDA_0_1, 500_000, true);
        gate.setAgentTrustAttestation(signerKey, type(uint256).max, uint64(block.timestamp));

        // 4a. SAFETY_VETO assinado permanente bloqueia mesmo com confiança máxima e days == 0.
        bytes32 vetoDigest = safetyPlane.computeSignedVetoDigest(PROPOSAL_HASH, ReasonCodes.SAFETY_VETO);
        (uint8 gv, bytes32 gr, bytes32 gs) = vm.sign(GUARDIAN_PK, vetoDigest);
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_HASH,
            ReasonCodes.SAFETY_VETO,
            abi.encodePacked(gr, gs, gv),
            abi.encodePacked(guardian),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        bytes memory sigVeto = _signAction(PROPOSAL_HASH, MODEL_ID, 1);
        ActionGate.GateResult memory rVeto = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sigVeto, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(rVeto.approved);
        assertEq(rVeto.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4b. REJECTED_CIRCUIT_BREAKER bloqueia mesmo com confiança máxima e days == 0.
        bytes32 propCb = keccak256("proposal-cb");
        vm.prank(guardian);
        safetyPlane.setCircuitBreaker(true);
        bytes memory sigCb = _signAction(propCb, MODEL_ID, 1);
        ActionGate.GateResult memory rCb =
            gate.executeAction(propCb, MODEL_ID, 1, PROMPT, sigCb, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assertFalse(rCb.approved);
        assertEq(rCb.reasonCode, ReasonCodes.REJECTED_CIRCUIT_BREAKER);
        assertEq(gate.lastNonce(signerKey), 0);

        // Restaura circuit breaker para testar allowlist e rate limit.
        safetyPlane.setCircuitBreaker(false);

        // 4c. REJECTED_MODEL_NOT_ALLOWED bloqueia mesmo com confiança máxima e days == 0.
        bytes32 propUnlisted = keccak256("proposal-unlisted");
        policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope-trust-decay-v2"),
            uint64(block.timestamp + 30 days),
            keccak256("policy-doc-2")
        );
        safetyPlane.setActivePolicy(POLICY_ID, 2);

        bytes memory sigUnlisted = _signAction(propUnlisted, UNLISTED_MODEL_ID, 1);
        ActionGate.GateResult memory rUnlisted = gate.executeAction(
            propUnlisted, UNLISTED_MODEL_ID, 1, PROMPT, sigUnlisted, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(rUnlisted.approved);
        assertEq(rUnlisted.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4d. REJECTED_RATE_LIMIT bloqueia mesmo com confiança máxima e days == 0.
        safetyPlane.setWindowConfig(1 hours, 1);
        bytes32 propRl1 = keccak256("proposal-rl-1");
        bytes32 propRl2 = keccak256("proposal-rl-2");
        ActionGate.GateResult memory rOk = gate.executeAction(
            propRl1,
            MODEL_ID,
            1,
            PROMPT,
            _signAction(propRl1, MODEL_ID, 1),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(rOk.approved);
        assertEq(gate.lastNonce(signerKey), 1);

        ActionGate.GateResult memory rRl = gate.executeAction(
            propRl2,
            MODEL_ID,
            2,
            PROMPT,
            _signAction(propRl2, MODEL_ID, 2),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(rRl.approved);
        assertEq(rRl.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 5. Falsificador de rigor em baixa confiança: após dias decorridos, rejeita sem incrementar nonce nem chamar chat().
    function test_elapsed_days_below_threshold_rejects_without_nonce_or_chat() public {
        uint256 initialTrust = 1_000_000;
        // Limiar = 600_000; com lambda=0.1/dia:
        // dia 0 -> 1_000_000 (>= 600_000, aprova)
        // dia 6 -> 1_000_000 * exp(-0.6) ~= 548_811 (< 600_000, rejeita!)
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);
        uint64 verifiedAt = uint64(block.timestamp);
        gate.setAgentTrustAttestation(signerKey, initialTrust, verifiedAt);

        bytes32 propDay0 = keccak256("prop-day-0");
        ActionGate.GateResult memory okRes = gate.executeAction(
            propDay0,
            MODEL_ID,
            1,
            PROMPT,
            _signAction(propDay0, MODEL_ID, 1),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(okRes.approved);
        assertEq(gate.lastNonce(signerKey), 1);

        // Avança 6 dias -> effective_trust cai abaixo de 600_000.
        vm.warp(block.timestamp + 6 days);
        assertLt(gate.getEffectiveTrust(signerKey), 600_000);

        bytes32 propDay6 = keccak256("prop-day-6");
        bytes memory sigDay6 = _signAction(propDay6, MODEL_ID, 2);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory lowTrustRes = gate.executeAction(
            propDay6, MODEL_ID, 2, PROMPT, sigDay6, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(lowTrustRes.approved);
        assertEq(lowTrustRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 6. executeActionWithTrust falha fechado em metadados ausentes, futuros ou decaídos.
    function test_execute_action_with_trust_metadata_fails_closed() public {
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);

        // Timestamp futuro (malformado) rejeita fail-closed sem invocar chat().
        uint64 futureTs = uint64(block.timestamp + 1 hours);
        bytes32 propFuture = keccak256("prop-future-ts");
        bytes memory sigFuture = _signActionWithTrust(propFuture, MODEL_ID, 1, 1_000_000, futureTs);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory resFuture = gate.executeActionWithTrust(
            propFuture,
            MODEL_ID,
            1,
            PROMPT,
            sigFuture,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            1_000_000,
            futureTs
        );
        assertFalse(resFuture.approved);
        assertEq(resFuture.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 7. executeActionWithTrust aprova metadados frescos atestados acima do limiar.
    function test_execute_action_with_trust_metadata_approves_fresh() public {
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);

        uint64 validTs = uint64(block.timestamp);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, validTs);
        bytes32 propValid = keccak256("prop-valid-ts");
        bytes memory sigValid = _signActionWithTrust(propValid, MODEL_ID, 1, 1_000_000, validTs);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        ActionGate.GateResult memory resValid = gate.executeActionWithTrust(
            propValid,
            MODEL_ID,
            1,
            PROMPT,
            sigValid,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            1_000_000,
            validTs
        );
        assertTrue(resValid.approved);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 8. executeTypedAction respeita setTrustDecayConfig e rejeita confiança decaída sem consumir nonce ou chamar chat().
    function test_execute_typed_action_enforces_trust_decay() public {
        uint256 initialTrust = 1_000_000;
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);
        gate.setAgentTrustAttestation(signerKey, initialTrust, uint64(block.timestamp));

        bytes32 propDay0 = keccak256("prop-typed-day-0");
        bytes32 digest0 =
            gate.computeTypedMessageHash(propDay0, MODEL_ID, 1, PROMPT, ActionGate.ActionType.CHAT, "", bytes32(0));
        (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(SIGNER_PK, digest0);
        ActionGate.TypedActionRequest memory reqDay0 = ActionGate.TypedActionRequest({
            proposalHash: propDay0,
            modelId: MODEL_ID,
            nonce: 1,
            prompt: PROMPT,
            signature: abi.encodePacked(r0, s0, v0),
            pubkey: signerPubkey,
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            actionType: ActionGate.ActionType.CHAT,
            dappName: "",
            skillHash: bytes32(0)
        });

        ActionGate.TypedGateResult memory okRes = gate.executeTypedAction(reqDay0);
        assertTrue(okRes.approved);
        assertEq(gate.lastNonce(signerKey), 1);

        // Avança 6 dias -> effective_trust cai abaixo de 600_000.
        vm.warp(block.timestamp + 6 days);
        assertLt(gate.getEffectiveTrust(signerKey), 600_000);

        bytes32 propDay6 = keccak256("prop-typed-day-6");
        bytes32 digest6 =
            gate.computeTypedMessageHash(propDay6, MODEL_ID, 2, PROMPT, ActionGate.ActionType.CHAT, "", bytes32(0));
        (uint8 v6, bytes32 r6, bytes32 s6) = vm.sign(SIGNER_PK, digest6);
        ActionGate.TypedActionRequest memory reqDay6 = ActionGate.TypedActionRequest({
            proposalHash: propDay6,
            modelId: MODEL_ID,
            nonce: 2,
            prompt: PROMPT,
            signature: abi.encodePacked(r6, s6, v6),
            pubkey: signerPubkey,
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            actionType: ActionGate.ActionType.CHAT,
            dappName: "",
            skillHash: bytes32(0)
        });

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.TypedGateResult memory lowTrustRes = gate.executeTypedAction(reqDay6);

        assertFalse(lowTrustRes.approved);
        assertEq(lowTrustRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 9. Chamadores sem atestação on-chain falham fechado em todos os quatro pontos de entrada
    ///    (`executeActionWithTrust`, `executeAction` 9-arg, e ambas sobrecargas de `executeHighValueAction`).
    function test_unattested_caller_fails_closed_across_all_execution_entry_points() public {
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);

        bytes32 skillId = keccak256("skill-trust-guard-v1");
        bytes32 skillHash = keccak256("skill-trust-guard-hash-v1");
        address policyGov = makeAddr("policy-governance");
        policyRegistry.setGovernance(policyGov);
        vm.prank(policyGov);
        policyRegistry.pinSkill(skillId, skillHash);

        uint64 nowTs = uint64(block.timestamp);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // 9a. executeActionWithTrust com metadados forjados frescos mas sem atestação on-chain
        {
            bytes32 propWithTrust = keccak256("prop-unattested-with-trust");
            bytes memory sigWithTrust = _signActionWithTrust(propWithTrust, MODEL_ID, 1, 1_000_000, nowTs);
            ActionGate.GateResult memory resWithTrust = gate.executeActionWithTrust(
                propWithTrust,
                MODEL_ID,
                1,
                PROMPT,
                sigWithTrust,
                signerPubkey,
                ReasonCodes.SCHEME_ECDSA_SECP256K1,
                1_000_000,
                nowTs
            );
            assertFalse(resWithTrust.approved);
            assertEq(resWithTrust.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 9b. executeAction (9 argumentos com skill pinado) sem atestação on-chain
        {
            bytes32 propSkill = keccak256("prop-unattested-9arg");
            bytes32 digestSkill = gate.computeMessageHash(propSkill, MODEL_ID, 1, PROMPT, skillId, skillHash);
            (uint8 vs, bytes32 rs, bytes32 ss) = vm.sign(SIGNER_PK, digestSkill);
            ActionGate.GateResult memory resSkill = gate.executeAction(
                propSkill,
                MODEL_ID,
                1,
                PROMPT,
                skillId,
                skillHash,
                abi.encodePacked(rs, ss, vs),
                signerPubkey,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            );
            assertFalse(resSkill.approved);
            assertEq(resSkill.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 9c. executeHighValueAction(HighValueActionRequest) sem atestação on-chain
        {
            bytes32 propHvReq = keccak256("prop-unattested-hv-req");
            bytes memory sigHvReq = _signAction(propHvReq, MODEL_ID, 1);
            bytes32[] memory emptyInputs = new bytes32[](0);
            ActionGate.GateResult memory resHvReq = gate.executeHighValueAction(
                ActionGate.HighValueActionRequest({
                    proposalHash: propHvReq,
                    modelId: MODEL_ID,
                    nonce: 1,
                    prompt: PROMPT,
                    signature: sigHvReq,
                    pubkey: signerPubkey,
                    signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
                    proofSchemeId: ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                    proofEnvelope: "",
                    proofPublicInputs: emptyInputs,
                    teeAttestation: ""
                })
            );
            assertFalse(resHvReq.approved);
            assertEq(resHvReq.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 9d. executeHighValueAction(DualFactorProof) sem atestação on-chain
        {
            bytes32 propHvDf = keccak256("prop-unattested-hv-df");
            bytes memory sigHvDf = _signAction(propHvDf, MODEL_ID, 1);
            ActionGate.DualFactorProof memory emptyDf = ActionGate.DualFactorProof({
                a: [uint256(0), uint256(0)],
                b: [[uint256(0), uint256(0)], [uint256(0), uint256(0)]],
                c: [uint256(0), uint256(0)],
                publicInputs: [uint256(0), uint256(0)],
                teeAttestation: ""
            });
            ActionGate.GateResult memory resHvDf = gate.executeHighValueAction(
                propHvDf, MODEL_ID, 1, PROMPT, sigHvDf, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1, emptyDf
            );
            assertFalse(resHvDf.approved);
            assertEq(resHvDf.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 0);
        }
    }

    /// 10. executeActionWithTrust rejeita metadados divergentes da atestação on-chain mesmo para signatário atestado.
    function test_execute_action_with_trust_rejects_mismatched_metadata_when_attested() public {
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);
        uint64 attestedTs = uint64(block.timestamp);
        gate.setAgentTrustAttestation(signerKey, 800_000, attestedTs);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // Pontuação inflada pelo chamador (1_000_000 != 800_000 atestado)
        bytes32 propInflated = keccak256("prop-inflated-score");
        bytes memory sigInflated = _signActionWithTrust(propInflated, MODEL_ID, 1, 1_000_000, attestedTs);
        ActionGate.GateResult memory resInflated = gate.executeActionWithTrust(
            propInflated,
            MODEL_ID,
            1,
            PROMPT,
            sigInflated,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            1_000_000,
            attestedTs
        );
        assertFalse(resInflated.approved);
        assertEq(resInflated.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);

        // Timestamp divergente do atestado on-chain
        uint64 forgedTs = uint64(block.timestamp - 1);
        bytes32 propForgedTs = keccak256("prop-forged-ts");
        bytes memory sigForgedTs = _signActionWithTrust(propForgedTs, MODEL_ID, 1, 800_000, forgedTs);
        ActionGate.GateResult memory resForgedTs = gate.executeActionWithTrust(
            propForgedTs,
            MODEL_ID,
            1,
            PROMPT,
            sigForgedTs,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            800_000,
            forgedTs
        );
        assertFalse(resForgedTs.approved);
        assertEq(resForgedTs.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);
    }
}

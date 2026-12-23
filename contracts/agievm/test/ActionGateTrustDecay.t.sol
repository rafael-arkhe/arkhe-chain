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
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title ActionGateTrustDecayTest
/// @notice Falsificadores Foundry para decaimento monotônico de confiança em ponto fixo,
///         não-relaxamento do SafetyPlane e endurecimento de execução em ActionGate.sol.
contract ActionGateTrustDecayTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;
    uint256 private constant TRUST_ATTESTOR_PK = 0xA77E57;
    uint256 private constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    bytes32 private constant GATE_VERSION = keccak256("agievm-trust-decay-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-trust-decay-v1");
    bytes32 private constant MODEL_ID = keccak256("chatevm-trust-v1");
    bytes32 private constant MODEL_ID_BN254 = keccak256("chatevm-trust-bn254-v1");
    bytes32 private constant UNLISTED_MODEL_ID = keccak256("chatevm-unlisted");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-trust-001");
    bytes32 private constant EVIDENCE_DIGEST = keccak256("acal-functional-evidence-v2-001");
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
    address private trustAttestor;
    bytes private signerPubkey;
    bytes32 private signerKey;

    function setUp() public {
        vm.warp(1_765_600_000);
        signer = vm.addr(SIGNER_PK);
        guardian = vm.addr(GUARDIAN_PK);
        trustAttestor = vm.addr(TRUST_ATTESTOR_PK);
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
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-doc-hash"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setWindowConfig(1 hours, 10);

        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-trust-v1", bytes("ok"), keccak256("salt"));
        registry.setModel(MODEL_ID, address(mockModel));
        registry.setModel(UNLISTED_MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));
        safetyPlane.configureWardenTriumvirate(guardian, address(0x2002), address(0x2003));
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce)
        internal
        view
        returns (bytes memory sig)
    {
        bytes32 digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _buildSignedRequestV2(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        uint256 capabilityFlags,
        ActionGate.ActionType actionType,
        string memory dappName,
        bytes32 skillHash
    ) internal view returns (ActionGate.ActionRequestV2 memory req) {
        req.proposalHash = proposalHash;
        req.modelId = modelId;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = signerPubkey;
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = capabilityFlags;
        req.actionType = actionType;
        req.dappName = dappName;
        req.skillHash = skillHash;
        req.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;

        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);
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
        gate.setAgentTrustAttestation(
            signerKey, type(uint256).max, uint64(block.timestamp), EVIDENCE_DIGEST, gate.TAU_CONFIRMADO()
        );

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
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sigVeto,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(rVeto.approved);
        assertEq(rVeto.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4b. REJECTED_CIRCUIT_BREAKER bloqueia mesmo com confiança máxima e days == 0.
        bytes32 propCb = keccak256("proposal-cb");
        vm.prank(guardian);
        safetyPlane.tripCircuitBreaker();
        bytes memory sigCb = _signAction(propCb, MODEL_ID, 1);
        ActionGate.GateResult memory rCb = gate.executeAction(
            propCb,
            MODEL_ID,
            1,
            PROMPT,
            sigCb,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(rCb.approved);
        assertEq(rCb.reasonCode, ReasonCodes.REJECTED_CIRCUIT_BREAKER);
        assertEq(gate.lastNonce(signerKey), 0);

        // Restaura circuit breaker sob quórum 2-de-3 para testar allowlist e rate limit.
        bytes32 disarmHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), safetyPlane.recoveryNonce()
        );
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(disarmHash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(disarmHash);
        bytes32 envelopeDigest = keccak256("trust-decay-healthy-envelope");
        bytes32 evidenceDigest = keccak256("trust-decay-recovery-evidence");
        uint64 measuredAt = uint64(block.timestamp);
        bytes32 proofDigest = safetyPlane.computeRecoveryProofDigest(envelopeDigest, evidenceDigest, measuredAt);
        (uint8 pv, bytes32 pr, bytes32 ps) = vm.sign(GUARDIAN_PK, proofDigest);
        IGuardianHierarchy.EnvelopeRecoveryProof memory proof = IGuardianHierarchy.EnvelopeRecoveryProof({
            envelopeDigest: envelopeDigest,
            recoveryEvidenceDigest: evidenceDigest,
            measuredAt: measuredAt,
            signature: abi.encodePacked(pr, ps, pv),
            pubkey: abi.encodePacked(guardian),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
        vm.prank(address(0x2002));
        safetyPlane.disarmCircuitBreaker(proof);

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
        ISafetyPlane.AtomicPolicyEpoch memory epoch2 = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 2,
            policyId: POLICY_ID,
            policyVersion: 2,
            requireRegisteredClaim: false,
            requireActionScope: false,
            policyBundleHash: keccak256("policy-doc-2"),
            activatedAt: 0
        });
        bytes32 epoch2Hash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_ACTIVE_POLICY(), keccak256(abi.encode(epoch2)), safetyPlane.recoveryNonce()
        );
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(epoch2Hash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(epoch2Hash);
        vm.prank(address(0x2002));
        safetyPlane.commitAtomicPolicyEpoch(epoch2);

        bytes memory sigUnlisted = _signAction(propUnlisted, UNLISTED_MODEL_ID, 1);
        ActionGate.GateResult memory rUnlisted = gate.executeAction(
            propUnlisted,
            UNLISTED_MODEL_ID,
            1,
            PROMPT,
            sigUnlisted,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(rUnlisted.approved);
        assertEq(rUnlisted.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4d. REJECTED_RATE_LIMIT bloqueia mesmo com confiança máxima e days == 0.
        bytes32 windowHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_WINDOW_CONFIG(),
            keccak256(abi.encode(uint64(1 hours), uint256(1))),
            safetyPlane.recoveryNonce()
        );
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(windowHash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(windowHash);
        vm.prank(address(0x2002));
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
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
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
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
        gate.setAgentTrustAttestation(signerKey, initialTrust, verifiedAt, EVIDENCE_DIGEST, gate.TAU_CONFIRMADO());

        bytes32 propDay0 = keccak256("prop-day-0");
        ActionGate.GateResult memory okRes = gate.executeAction(
            propDay0,
            MODEL_ID,
            1,
            PROMPT,
            _signAction(propDay0, MODEL_ID, 1),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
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
            propDay6,
            MODEL_ID,
            2,
            PROMPT,
            sigDay6,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(lowTrustRes.approved);
        assertEq(lowTrustRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 6. Agente sem atestação on-chain falha fechado quando o endurecimento de confiança está ativo,
    ///    e `setAgentTrustAttestation` rejeita timestamps futuros ou nulos.
    function test_unattested_agent_and_invalid_attestation_fail_closed() public {
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);
        gate.setTrustAttestor(trustAttestor);

        // Timestamp futuro ou nulo em setAgentTrustAttestation reverte com InvalidTrustAttestation.
        uint8 tauConfirmado = gate.TAU_CONFIRMADO();
        uint64 futureTs = uint64(block.timestamp + 1 hours);
        vm.expectRevert(ActionGate.InvalidTrustAttestation.selector);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, futureTs, EVIDENCE_DIGEST, tauConfirmado);

        vm.expectRevert(ActionGate.InvalidTrustAttestation.selector);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, 0, EVIDENCE_DIGEST, tauConfirmado);

        // Signatário sem atestação on-chain rejeita fail-closed sem consumir nonce nem invocar chat().
        bytes32 propUnattested = keccak256("prop-unattested");
        bytes memory sigUnattested = _signAction(propUnattested, MODEL_ID, 1);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory resUnattested = gate.executeAction(
            propUnattested,
            MODEL_ID,
            1,
            PROMPT,
            sigUnattested,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resUnattested.approved);
        assertEq(resUnattested.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 7. executeRequestV2 com CAP_SKILL_PIN impõe decaimento monotônico de confiança antes de nonce e chat().
    function test_skill_pin_request_v2_enforces_trust_decay() public {
        bytes32 skillId = keccak256("skill.trust.decay.v1");
        bytes32 skillHash = sha256("skill-trust-decay-manifest-v1");
        address skillGov = address(0x607E);
        policyRegistry.setGovernance(skillGov);
        vm.prank(skillGov);
        policyRegistry.pinSkill(skillId, skillHash);

        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);
        gate.setAgentTrustAttestation(
            signerKey, 1_000_000, uint64(block.timestamp), EVIDENCE_DIGEST, gate.TAU_CONFIRMADO()
        );

        ActionGate.ActionRequestV2 memory req0;
        req0.proposalHash = keccak256("prop-skill-day-0");
        req0.modelId = MODEL_ID;
        req0.nonce = 1;
        req0.prompt = PROMPT;
        req0.pubkey = signerPubkey;
        req0.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req0.capabilityFlags = gate.CAP_SKILL_PIN();
        req0.skillId = skillId;
        req0.skillHash = skillHash;
        req0.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        bytes32 digest0 = gate.computeRequestV2MessageHash(req0);
        (uint8 v0, bytes32 r0, bytes32 s0) = vm.sign(SIGNER_PK, digest0);
        req0.signature = abi.encodePacked(r0, s0, v0);

        ActionGate.GateResult memory okRes = gate.executeRequestV2(req0);
        assertTrue(okRes.approved);
        assertEq(gate.lastNonce(signerKey), 1);

        vm.warp(block.timestamp + 6 days);
        assertLt(gate.getEffectiveTrust(signerKey), 600_000);

        ActionGate.ActionRequestV2 memory req6;
        req6.proposalHash = keccak256("prop-skill-day-6");
        req6.modelId = MODEL_ID;
        req6.nonce = 2;
        req6.prompt = PROMPT;
        req6.pubkey = signerPubkey;
        req6.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req6.capabilityFlags = gate.CAP_SKILL_PIN();
        req6.skillId = skillId;
        req6.skillHash = skillHash;
        req6.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        bytes32 digest6 = gate.computeRequestV2MessageHash(req6);
        (uint8 v6, bytes32 r6, bytes32 s6) = vm.sign(SIGNER_PK, digest6);
        req6.signature = abi.encodePacked(r6, s6, v6);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory lowRes = gate.executeRequestV2(req6);
        assertFalse(lowRes.approved);
        assertEq(lowRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 8. executeTypedAction respeita setTrustDecayConfig e rejeita confiança decaída sem consumir nonce ou chamar chat().
    function test_execute_typed_action_enforces_trust_decay() public {
        uint256 initialTrust = 1_000_000;
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);
        gate.setAgentTrustAttestation(
            signerKey, initialTrust, uint64(block.timestamp), EVIDENCE_DIGEST, gate.TAU_CONFIRMADO()
        );

        bytes32 propDay0 = keccak256("prop-typed-day-0");
        ActionGate.ActionRequestV2 memory reqDay0 = _buildSignedRequestV2(
            propDay0, MODEL_ID, 1, gate.CAP_TYPED_ACTION(), ActionGate.ActionType.CHAT, "", bytes32(0)
        );

        ActionGate.GateResult memory okRes = gate.executeRequestV2(reqDay0);
        assertTrue(okRes.approved);
        assertEq(gate.lastNonce(signerKey), 1);

        // Avança 6 dias -> effective_trust cai abaixo de 600_000.
        vm.warp(vm.getBlockTimestamp() + 6 days);
        assertLt(gate.getEffectiveTrust(signerKey), 600_000);

        bytes32 propDay6 = keccak256("prop-typed-day-6");
        ActionGate.ActionRequestV2 memory reqDay6 = _buildSignedRequestV2(
            propDay6, MODEL_ID, 2, gate.CAP_TYPED_ACTION(), ActionGate.ActionType.CHAT, "", bytes32(0)
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory lowTrustRes = gate.executeRequestV2(reqDay6);

        assertFalse(lowTrustRes.approved);
        assertEq(lowTrustRes.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 8. Chamadores sem atestação on-chain falham fechado em todos os pontos de entrada de execução
    ///    (`executeAction` 9-arg e `executeRequestV2` com `CAP_PROOF_ENVELOPE` e `CAP_DUAL_FACTOR_BN254_TEE`).
    function test_unattested_caller_fails_closed_across_all_execution_entry_points() public {
        gate.setTrustDecayConfig(LAMBDA_0_1, 600_000, true);

        bytes32 skillId = keccak256("skill-trust-guard-v1");
        bytes32 skillHash = keccak256("skill-trust-guard-hash-v1");
        address policyGov = makeAddr("policy-governance");
        policyRegistry.setGovernance(policyGov);
        vm.prank(policyGov);
        policyRegistry.pinSkill(skillId, skillHash);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // 8a. executeRequestV2 (CAP_SKILL_PIN) sem atestação on-chain
        {
            ActionGate.ActionRequestV2 memory reqSkill;
            reqSkill.proposalHash = keccak256("prop-unattested-9arg");
            reqSkill.modelId = MODEL_ID;
            reqSkill.nonce = 1;
            reqSkill.prompt = PROMPT;
            reqSkill.pubkey = signerPubkey;
            reqSkill.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
            reqSkill.capabilityFlags = gate.CAP_SKILL_PIN();
            reqSkill.skillId = skillId;
            reqSkill.skillHash = skillHash;
            reqSkill.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
            bytes32 digestSkill = gate.computeRequestV2MessageHash(reqSkill);
            (uint8 vs, bytes32 rs, bytes32 ss) = vm.sign(SIGNER_PK, digestSkill);
            reqSkill.signature = abi.encodePacked(rs, ss, vs);
            ActionGate.GateResult memory resSkill = gate.executeRequestV2(reqSkill);
            assertFalse(resSkill.approved);
            assertEq(resSkill.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 8b. executeRequestV2 (CAP_PROOF_ENVELOPE) sem atestação on-chain
        {
            ActionGate.ActionRequestV2 memory reqHvReq;
            reqHvReq.proposalHash = keccak256("prop-unattested-hv-req");
            reqHvReq.modelId = MODEL_ID;
            reqHvReq.nonce = 1;
            reqHvReq.prompt = PROMPT;
            reqHvReq.pubkey = signerPubkey;
            reqHvReq.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
            reqHvReq.capabilityFlags = gate.CAP_PROOF_ENVELOPE();
            reqHvReq.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
            reqHvReq.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
            bytes32 digestHvReq = gate.computeRequestV2MessageHash(reqHvReq);
            (uint8 vh, bytes32 rh, bytes32 sh) = vm.sign(SIGNER_PK, digestHvReq);
            reqHvReq.signature = abi.encodePacked(rh, sh, vh);
            ActionGate.GateResult memory resHvReq = gate.executeRequestV2(reqHvReq);
            assertFalse(resHvReq.approved);
            assertEq(resHvReq.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 8c. executeRequestV2 (CAP_DUAL_FACTOR_BN254_TEE) sem atestação on-chain
        {
            ActionGate.ActionRequestV2 memory reqHvDf;
            reqHvDf.proposalHash = keccak256("prop-unattested-hv-df");
            reqHvDf.modelId = MODEL_ID;
            reqHvDf.nonce = 1;
            reqHvDf.prompt = PROMPT;
            reqHvDf.pubkey = signerPubkey;
            reqHvDf.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
            reqHvDf.capabilityFlags = gate.CAP_DUAL_FACTOR_BN254_TEE();
            reqHvDf.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
            bytes32 digestHvDf = gate.computeRequestV2MessageHash(reqHvDf);
            (uint8 vd, bytes32 rd, bytes32 sd) = vm.sign(SIGNER_PK, digestHvDf);
            reqHvDf.signature = abi.encodePacked(rd, sd, vd);
            ActionGate.GateResult memory resHvDf = gate.executeRequestV2(reqHvDf);
            assertFalse(resHvDf.approved);
            assertEq(resHvDf.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
            assertEq(gate.lastNonce(signerKey), 0);
        }
    }

    /// 9. Falsificador consumidor ACAL: confiança elevada sem `evidenceDigest` válido ou com `tauLabel`
    ///    não verificável falha fechado com `REJECTED_LOW_TRUST` (e heartbeat expirado preserva `REJECTED_INDETERMINATE`).
    function test_action_gate_rejects_high_trust_without_evidence_digest() public {
        uint8 tauConfirmado = gate.TAU_CONFIRMADO();
        uint8 tauHipotese = gate.TAU_HIPOTESE();
        uint8 tauNaoEncontrado = gate.TAU_NAO_ENCONTRADO();
        uint64 nowTs = uint64(block.timestamp);

        // 9a. Atestação registrada antes de ativar enforcement com evidenceDigest nulo e confiança máxima.
        gate.setAgentTrustAttestation(signerKey, 1_000_000, nowTs, bytes32(0), tauConfirmado);
        gate.setTrustDecayConfig(LAMBDA_0_1, 500_000, true);
        assertEq(gate.getEffectiveTrust(signerKey), 0);

        // Apenas a execução válida 9d pode invocar IChatModel.chat(); nenhuma rejeição (9a/9c/9e) pode invocá-lo.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        bytes32 propZeroDigest = keccak256("prop-zero-evidence-digest");
        bytes memory sigZeroDigest = _signAction(propZeroDigest, MODEL_ID, 1);
        ActionGate.GateResult memory resZero = gate.executeAction(
            propZeroDigest,
            MODEL_ID,
            1,
            PROMPT,
            sigZeroDigest,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resZero.approved);
        assertEq(resZero.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);

        // 9b. Com trustEnforcementEnabled == true, setAgentTrustAttestation rejeita bytes32(0) e tauLabel fora do enum.
        vm.expectRevert(ActionGate.InvalidTrustAttestation.selector);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, nowTs, bytes32(0), tauConfirmado);

        vm.expectRevert(ActionGate.InvalidTrustAttestation.selector);
        gate.setAgentTrustAttestation(signerKey, 1_000_000, nowTs, EVIDENCE_DIGEST, tauNaoEncontrado + 1);

        // 9c. Rótulos epistêmicos HIPÓTESE e NÃO ENCONTRADO falham fechado mesmo com evidenceDigest preenchido.
        gate.setAgentTrustAttestation(signerKey, 1_000_000, nowTs, EVIDENCE_DIGEST, tauHipotese);
        ActionGate.GateResult memory resHyp = gate.executeAction(
            keccak256("prop-tau-hipotese"),
            MODEL_ID,
            1,
            PROMPT,
            _signAction(keccak256("prop-tau-hipotese"), MODEL_ID, 1),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resHyp.approved);
        assertEq(resHyp.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);

        gate.setAgentTrustAttestation(signerKey, 1_000_000, nowTs, EVIDENCE_DIGEST, tauNaoEncontrado);
        ActionGate.GateResult memory resNotFound = gate.executeAction(
            keccak256("prop-tau-nao-encontrado"),
            MODEL_ID,
            1,
            PROMPT,
            _signAction(keccak256("prop-tau-nao-encontrado"), MODEL_ID, 1),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resNotFound.approved);
        assertEq(resNotFound.reasonCode, ReasonCodes.REJECTED_LOW_TRUST);
        assertEq(gate.lastNonce(signerKey), 0);

        // 9d. Com evidenceDigest válido e TAU_CONFIRMADO, aprova normalmente e computeTrustAttestationDigest vincula os novos campos.
        gate.setAgentTrustAttestation(signerKey, 1_000_000, nowTs, EVIDENCE_DIGEST, tauConfirmado);
        bytes32 digestA = gate.computeTrustAttestationDigest(
            signerKey, 1_000_000, nowTs, nowTs + 1 days, EVIDENCE_DIGEST, tauConfirmado
        );
        bytes32 digestB = gate.computeTrustAttestationDigest(
            signerKey, 1_000_000, nowTs, nowTs + 1 days, keccak256("other-evidence"), tauConfirmado
        );
        assertTrue(digestA != digestB);

        bytes32 propOk = keccak256("prop-valid-evidence");
        ActionGate.GateResult memory resOk = gate.executeAction(
            propOk,
            MODEL_ID,
            1,
            PROMPT,
            _signAction(propOk, MODEL_ID, 1),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        // 9e. Heartbeat expirado no SafetyPlane continua curto-circuitando com REJECTED_INDETERMINATE antes do trust check.
        bytes32 relayerHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_HEARTBEAT_RELAYER(),
            keccak256(abi.encode(address(this))),
            safetyPlane.recoveryNonce()
        );
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(relayerHash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(relayerHash);
        vm.prank(address(0x2002));
        safetyPlane.setHeartbeatRelayer(address(this));
        bytes32 hbHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_HEARTBEAT_CONFIG(),
            keccak256(abi.encode(true, uint64(60))),
            safetyPlane.recoveryNonce()
        );
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(hbHash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(hbHash);
        vm.prank(address(0x2002));
        safetyPlane.setHeartbeatConfig(true, 60);
        safetyPlane.recordHeartbeat(1, uint64(block.timestamp), keccak256("juno-xclock-hb-1"));
        vm.warp(block.timestamp + 120);
        bytes32 propStaleHb = keccak256("prop-stale-heartbeat");
        ActionGate.GateResult memory resStale = gate.executeAction(
            propStaleHb,
            MODEL_ID,
            2,
            PROMPT,
            _signAction(propStaleHb, MODEL_ID, 2),
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resStale.approved);
        assertEq(resStale.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertEq(gate.lastNonce(signerKey), 1);
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "@agievm/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ISafetyPlane} from "@agievm/ISafetyPlane.sol";
import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {SafetyPlane} from "@agievm/SafetyPlane.sol";
import {SeamS7Stub} from "@agievm-test/mocks/SafetyPlaneStub.sol";

/// @notice Mock de ISafetyPlane que reverte para testar modo fail-closed em G2.
contract RevertingSafetyPlaneFailClosed is ISafetyPlane {
    function getGuardianRole(address) external pure override returns (GuardianRole) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function getGuardianAi(GuardianRole) external pure override returns (address) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function getWardenTriumvirate() external pure override returns (address[3] memory) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function isWarden(address) external pure override returns (bool) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function isGuardianOrWarden(address) external pure override returns (bool) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function getProposalHoldState(bytes32) external pure override returns (ProposalHoldState) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function computeRecoveryActionHash(bytes32, bytes32, uint256) external pure override returns (bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function tripCircuitBreaker() external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function pauseModel(bytes32) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function placeProposalHold(bytes32, bytes32) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function approveRecoveryAction(bytes32) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function computeRecoveryProofDigest(bytes32, bytes32, uint64) external pure override returns (bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function verifyRecoveryProof(EnvelopeRecoveryProof calldata) external pure override returns (bool) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function disarmCircuitBreaker(EnvelopeRecoveryProof calldata) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function unpauseModel(bytes32, EnvelopeRecoveryProof calldata) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function releaseProposalHold(bytes32, EnvelopeRecoveryProof calldata) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function rotateWarden(uint8, address) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function commitAtomicPolicyEpoch(AtomicPolicyEpoch calldata) external pure override {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function currentPolicyEpoch() external pure override returns (AtomicPolicyEpoch memory) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function isActionAllowed(bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function isActionAllowed(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function evaluateAction(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function evaluateAction(bytes32, bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function consumeActionBudget(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function getEffectiveMaxGas(bytes32) external pure override returns (uint256) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function recordSignedSafetyVeto(bytes32, bytes32, bytes calldata, bytes calldata, bytes32)
        external
        pure
        override
        returns (bytes32)
    {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function getSignedSafetyVeto(bytes32) external pure override returns (SignedSafetyVeto memory) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function isConsentScopeActive(bytes32) external pure override returns (bool) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function strictConsentRegistry() external pure override returns (bool) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function prohibitedPiiScopes(bytes32) external pure override returns (bool) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function evaluateCompliance(bytes32, bytes32, bytes32, bytes calldata, ComplianceContext calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function isAuthorizedAttendant(address) external pure override returns (bool) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function isStrictContextAllowed(StrictSafetyContext calldata, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }

    function evaluateStrictAction(StrictSafetyContext calldata, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }
}

/// @notice Mock de ISignatureVerifier que reverte para testar modo fail-closed em G1.
contract RevertingSignatureVerifier is ISignatureVerifier {
    function verify(bytes32, bytes calldata, bytes calldata, bytes32) external pure override returns (bool, bytes32) {
        revert("SIGNATURE_VERIFIER_UNAVAILABLE");
    }
}

/// @notice Mock de ModelRegistry que reverte para testar modo fail-closed em G1.
contract RevertingModelRegistryFailClosed {
    function pinnedVersion(string calldata) external pure returns (string memory) {
        revert("MODEL_REGISTRY_UNAVAILABLE");
    }

    function resolveVersion(string calldata, string calldata) external pure returns (address, string memory, bool) {
        revert("MODEL_REGISTRY_UNAVAILABLE");
    }

    function resolve(bytes32) external pure returns (address) {
        revert("MODEL_REGISTRY_UNAVAILABLE");
    }
}

/// @title ActionGateFailClosedTest
/// @notice Suíte fail-closed do pipeline G1 -> G2 -> G3 -> G4 sobre os contratos canônicos
///         `AgiN1GateFacade`, `SafetyPlane` e `ModelRegistry` da AGIEVM.
contract ActionGateFailClosedTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;
    uint256 private constant ATTACKER_PK = 0xBAD001;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_VERSION = "1.0.0";
    string private constant UNKNOWN_MODEL_VERSION = "9.9.9-unknown";
    address private constant MODEL_IMPL = address(0x1001);

    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage0");
    string private constant POLICY_VERSION = "0.1.0";

    uint16 private constant POLICY_MAX_RISK = 5000;
    uint16 private constant MIN_EVIDENCE_COVERAGE = 8000;
    uint256 private constant MIN_EVIDENCE_REFS = 1;

    bytes32 private constant ACTION_READ = keccak256("READ_QUERY");
    bytes32 private constant ACTION_WRITE_ALLOWED = keccak256("WRITE_LEDGER");
    bytes32 private constant ACTION_WRITE_DENIED = keccak256("WRITE_ADMIN_OVERRIDE");

    bytes32 private constant CONTEXT_HASH = keccak256("proposal-n1-001");
    bytes private constant PAYLOAD = bytes("atendimento-n1-acao-verificada");

    ECDSAVerifier private verifier;
    AegisPolicyRegistry private policyRegistry;
    ModelRegistry private modelRegistry;
    SafetyPlane private safetyPlane;
    AgiN1GateFacade private gate;

    bytes32 private modelId;
    address private signer;
    address private guardian;
    address private attacker;
    uint256 private nextNonce = 1;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        guardian = vm.addr(GUARDIAN_PK);
        attacker = vm.addr(ATTACKER_PK);

        verifier = new ECDSAVerifier();
        policyRegistry = new AegisPolicyRegistry();
        modelRegistry = new ModelRegistry();

        modelId = modelRegistry.registerModelVersion(
            MODEL_NAME, MODEL_VERSION, MODEL_IMPL, keccak256("agi-n1-fail-closed-prereg-v1")
        );
        modelRegistry.pinModelVersion(MODEL_NAME, MODEL_VERSION);

        uint256 policyVersionNum = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_READ,
            uint64(block.timestamp + 365 days),
            keccak256("agi-n1-fail-closed-policy")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.configureWardenTriumvirate(guardian, address(0x2002), address(0x2003));
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersionNum,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agi-n1-fail-closed-policy"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelId, true);

        gate = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        safetyPlane.setAuthorizedGate(address(gate));
        gate.setSeamS7(new SeamS7Stub());
        gate.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);
        gate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
    }

    function _baseProposal(bytes32 proposalHash) internal returns (AgiN1GateFacade.Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-doc-001");
        p = AgiN1GateFacade.Proposal({
            proposalHash: proposalHash,
            modelId: modelId,
            modelName: MODEL_NAME,
            modelVersion: MODEL_VERSION,
            contextHash: CONTEXT_HASH,
            payload: PAYLOAD,
            actionType: ACTION_READ,
            riskScore: 2000,
            isWriteAction: false,
            evidenceRefs: refs,
            evidenceCoverage: 9000,
            pubkey: abi.encodePacked(signer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            nonce: nextNonce++
        });
    }

    function _defaultCompliance() internal pure returns (AgiN1GateFacade.ComplianceContext memory) {
        return AgiN1GateFacade.ComplianceContext({
            consentScope: bytes32(0),
            piiCommitment: bytes32(0),
            regulatoryTrailHash: keccak256("DECRETO_13135_2026_FAIL_CLOSED"),
            piiExposed: false,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });
    }

    function _signProposal(
        AgiN1GateFacade targetGate,
        uint256 pk,
        AgiN1GateFacade.Proposal memory p,
        AgiN1GateFacade.ComplianceContext memory ctx
    ) internal view returns (bytes memory) {
        bytes32 digest = targetGate.computeSigningDigest(p, ctx);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// 1. Caminho feliz: G1 -> G2 -> G3 -> G4 aprova e sela o recibo com metadados exatos.
    function test_happy_path_approves_g1_to_g4() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("fc-happy-001"));
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertTrue(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.APPROVED);
        assertEq(decision.receipt.decisionCode, ReasonCodes.APPROVED);
        assertEq(decision.receipt.modelVersion, MODEL_VERSION);
        assertTrue(decision.receipt.receiptHash != bytes32(0));
    }

    /// 2. Veto assinado do SafetyPlane em G2 é não sobrescrevível e exige assinatura válida do guardião.
    function test_signed_safety_veto_blocks_at_g2() public {
        bytes32 propHash = keccak256("fc-veto-001");
        AgiN1GateFacade.Proposal memory p = _baseProposal(propHash);

        bytes32 vetoDigest = safetyPlane.computeSignedVetoDigest(propHash, ReasonCodes.SAFETY_VETO);

        // Assinatura de atacante não autorizada deve reverter.
        (uint8 av, bytes32 ar, bytes32 as_) = vm.sign(ATTACKER_PK, vetoDigest);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.recordSignedSafetyVeto(
            propHash,
            ReasonCodes.SAFETY_VETO,
            abi.encodePacked(ar, as_, av),
            abi.encodePacked(attacker),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // Guardião autorizado registra assinatura de veto válida.
        (uint8 gv, bytes32 gr, bytes32 gs) = vm.sign(GUARDIAN_PK, vetoDigest);
        bytes memory guardianSig = abi.encodePacked(gr, gs, gv);
        bytes32 recordedVetoHash = safetyPlane.recordSignedSafetyVeto(
            propHash,
            ReasonCodes.SAFETY_VETO,
            guardianSig,
            abi.encodePacked(guardian),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertFalse(decision.receipt.safetyApproved);
        assertEq(decision.receipt.safetyVetoHash, recordedVetoHash);
        assertTrue(safetyPlane.hasPermanentSafetyVeto(propHash));
    }

    /// 3. Assinatura inválida é rejeitada no G1 com REJECTED_INVALID_SIGNATURE.
    function test_invalid_signature_rejected_at_g1() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("fc-invalid-sig"));
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);
        sig[0] = bytes1(uint8(sig[0]) ^ 0xFF);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// 4. Modelo desconhecido/não-pinado ou alias mutável é rejeitado no G1 (fail-closed).
    function test_unknown_model_or_alias_rejected_at_g1() public {
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        AgiN1GateFacade.Proposal memory pUnknown = _baseProposal(keccak256("fc-unknown-model"));
        pUnknown.modelVersion = UNKNOWN_MODEL_VERSION;
        bytes memory sigUnknown = _signProposal(gate, SIGNER_PK, pUnknown, ctx);

        AgiN1GateFacade.FacadeDecision memory resUnknown =
            gate.evaluateProposalWithCompliance(pUnknown, ctx, sigUnknown);
        assertFalse(resUnknown.approved);
        assertEq(resUnknown.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_PINNED);

        AgiN1GateFacade.Proposal memory pAlias = _baseProposal(keccak256("fc-alias-model"));
        pAlias.modelVersion = "latest";
        bytes memory sigAlias = _signProposal(gate, SIGNER_PK, pAlias, ctx);

        AgiN1GateFacade.FacadeDecision memory resAlias = gate.evaluateProposalWithCompliance(pAlias, ctx, sigAlias);
        assertFalse(resAlias.approved);
        assertEq(resAlias.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// 5. Violação de política de risco ou ação de escrita não permitida é rejeitada em G3.
    function test_policy_violation_rejected_at_g3() public {
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        AgiN1GateFacade.Proposal memory pRisk = _baseProposal(keccak256("fc-g3-risk"));
        pRisk.riskScore = POLICY_MAX_RISK + 1;
        bytes memory sigRisk = _signProposal(gate, SIGNER_PK, pRisk, ctx);

        AgiN1GateFacade.FacadeDecision memory resRisk = gate.evaluateProposalWithCompliance(pRisk, ctx, sigRisk);
        assertFalse(resRisk.approved);
        assertEq(resRisk.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);

        AgiN1GateFacade.Proposal memory pWrite = _baseProposal(keccak256("fc-g3-write"));
        pWrite.actionType = ACTION_WRITE_DENIED;
        pWrite.isWriteAction = true;
        bytes memory sigWrite = _signProposal(gate, SIGNER_PK, pWrite, ctx);

        AgiN1GateFacade.FacadeDecision memory resWrite = gate.evaluateProposalWithCompliance(pWrite, ctx, sigWrite);
        assertFalse(resWrite.approved);
        assertEq(resWrite.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    /// 6. Evidência insuficiente é rejeitada em G4 com REJECTED_INSUFFICIENT_EVIDENCE.
    function test_insufficient_evidence_rejected_at_g4() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("fc-g4-low-cov"));
        p.evidenceCoverage = MIN_EVIDENCE_COVERAGE - 1;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    /// 7. Indisponibilidade fail-closed: reversão ou ausência de código em G1 ou G2 retorna REJECTED_INDETERMINATE.
    function test_dependency_unavailability_returns_rejected_indeterminate() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("fc-indeterminate"));
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        // Caso G1A: ISignatureVerifier reverte.
        AgiN1GateFacade gateRevertingVerifier = new AgiN1GateFacade(
            new RevertingSignatureVerifier(),
            modelRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateRevertingVerifier.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        AgiN1GateFacade.FacadeDecision memory resG1A = gateRevertingVerifier.evaluateProposalWithCompliance(
            p, ctx, _signProposal(gateRevertingVerifier, SIGNER_PK, p, ctx)
        );
        assertFalse(resG1A.approved);
        assertEq(resG1A.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G1B: ISignatureVerifier sem bytecode.
        AgiN1GateFacade gateNoCodeVerifier = new AgiN1GateFacade(
            ISignatureVerifier(address(0xDEAD1)),
            modelRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateNoCodeVerifier.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        AgiN1GateFacade.FacadeDecision memory resG1B = gateNoCodeVerifier.evaluateProposalWithCompliance(
            p, ctx, _signProposal(gateNoCodeVerifier, SIGNER_PK, p, ctx)
        );
        assertFalse(resG1B.approved);
        assertEq(resG1B.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G1C: ModelRegistry reverte.
        AgiN1GateFacade gateRevertingRegistry = new AgiN1GateFacade(
            verifier,
            ModelRegistry(address(new RevertingModelRegistryFailClosed())),
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateRevertingRegistry.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        AgiN1GateFacade.FacadeDecision memory resG1C = gateRevertingRegistry.evaluateProposalWithCompliance(
            p, ctx, _signProposal(gateRevertingRegistry, SIGNER_PK, p, ctx)
        );
        assertFalse(resG1C.approved);
        assertEq(resG1C.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G1D: ModelRegistry sem bytecode.
        AgiN1GateFacade gateNoCodeRegistry = new AgiN1GateFacade(
            verifier,
            ModelRegistry(address(0xDEAD2)),
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateNoCodeRegistry.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        AgiN1GateFacade.FacadeDecision memory resG1D = gateNoCodeRegistry.evaluateProposalWithCompliance(
            p, ctx, _signProposal(gateNoCodeRegistry, SIGNER_PK, p, ctx)
        );
        assertFalse(resG1D.approved);
        assertEq(resG1D.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G2A: ISafetyPlane reverte.
        AgiN1GateFacade gateRevertingSafety = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            new RevertingSafetyPlaneFailClosed(),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateRevertingSafety.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        AgiN1GateFacade.FacadeDecision memory resG2A = gateRevertingSafety.evaluateProposalWithCompliance(
            p, ctx, _signProposal(gateRevertingSafety, SIGNER_PK, p, ctx)
        );
        assertFalse(resG2A.approved);
        assertEq(resG2A.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G2B: ISafetyPlane sem bytecode.
        AgiN1GateFacade gateNoCodeSafety = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            ISafetyPlane(address(0xDEAD3)),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateNoCodeSafety.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        AgiN1GateFacade.FacadeDecision memory resG2B =
            gateNoCodeSafety.evaluateProposalWithCompliance(p, ctx, _signProposal(gateNoCodeSafety, SIGNER_PK, p, ctx));
        assertFalse(resG2B.approved);
        assertEq(resG2B.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }

    /// 8. Orçamento por janela temporal aprova exatamente N propostas, rejeita a N+1 com REJECTED_RATE_LIMIT
    ///    sem selar recibo e volta a aprovar após virada de janela.
    function test_g2_rate_limit_enforces_window_budget_and_resets_next_window() public {
        uint64 windowDuration = 60;
        safetyPlane.setWindowConfig(windowDuration, 2);
        uint256 startTs = vm.getBlockTimestamp();
        uint256 windowId = startTs / windowDuration;
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 0);

        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        // Proposta 1/2 aprovada e consome 1 unidade de orçamento.
        AgiN1GateFacade.Proposal memory p1 = _baseProposal(keccak256("fc-rate-limit-1"));
        AgiN1GateFacade.FacadeDecision memory d1 =
            gate.evaluateProposalWithCompliance(p1, ctx, _signProposal(gate, SIGNER_PK, p1, ctx));
        assertTrue(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.APPROVED);
        assertTrue(gate.isReceiptSealed(d1.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 1);

        // Proposta 2/2 aprovada e esgota o orçamento da janela.
        AgiN1GateFacade.Proposal memory p2 = _baseProposal(keccak256("fc-rate-limit-2"));
        AgiN1GateFacade.FacadeDecision memory d2 =
            gate.evaluateProposalWithCompliance(p2, ctx, _signProposal(gate, SIGNER_PK, p2, ctx));
        assertTrue(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.APPROVED);
        assertTrue(gate.isReceiptSealed(d2.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 2);

        // Proposta 3/2 (N + 1) rejeitada com REJECTED_RATE_LIMIT e sem selar recibo.
        AgiN1GateFacade.Proposal memory p3 = _baseProposal(keccak256("fc-rate-limit-3"));
        AgiN1GateFacade.FacadeDecision memory d3 =
            gate.evaluateProposalWithCompliance(p3, ctx, _signProposal(gate, SIGNER_PK, p3, ctx));
        assertFalse(d3.approved);
        assertEq(d3.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);
        assertFalse(d3.receipt.safetyApproved);
        assertFalse(gate.isReceiptSealed(d3.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 2);

        // Virada de janela temporal restaura o orçamento para o novo windowId.
        vm.warp(startTs + windowDuration);
        uint256 nextWindowId = vm.getBlockTimestamp() / windowDuration;
        assertTrue(nextWindowId > windowId);
        assertEq(safetyPlane.windowActionCount(modelId, nextWindowId), 0);

        AgiN1GateFacade.Proposal memory p4 = _baseProposal(keccak256("fc-rate-limit-next-window"));
        AgiN1GateFacade.FacadeDecision memory d4 =
            gate.evaluateProposalWithCompliance(p4, ctx, _signProposal(gate, SIGNER_PK, p4, ctx));
        assertTrue(d4.approved);
        assertEq(d4.reasonCode, ReasonCodes.APPROVED);
        assertTrue(gate.isReceiptSealed(d4.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, nextWindowId), 1);
    }

    /// 9. Rejeições em G1, G2, G3 ou G4 preservam o orçamento e fachada não autorizada falha fechada com REJECTED_INDETERMINATE.
    function test_g2_rejections_preserve_action_budget_and_unauthorized_gate_fails_closed() public {
        uint64 windowDuration = 60;
        safetyPlane.setWindowConfig(windowDuration, 2);
        uint256 windowId = block.timestamp / windowDuration;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        // Rejeição G1 (assinatura inválida) não consome cota.
        AgiN1GateFacade.Proposal memory pG1 = _baseProposal(keccak256("fc-preserve-g1"));
        bytes memory badSig = _signProposal(gate, SIGNER_PK, pG1, ctx);
        badSig[0] = bytes1(uint8(badSig[0]) ^ 0xFF);
        AgiN1GateFacade.FacadeDecision memory dG1 = gate.evaluateProposalWithCompliance(pG1, ctx, badSig);
        assertFalse(dG1.approved);
        assertEq(dG1.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 0);

        // Rejeição G2 (veto assinado) não consome cota.
        bytes32 vetoPropHash = keccak256("fc-preserve-g2");
        bytes32 vetoDigest = safetyPlane.computeSignedVetoDigest(vetoPropHash, ReasonCodes.SAFETY_VETO);
        (uint8 gv, bytes32 gr, bytes32 gs) = vm.sign(GUARDIAN_PK, vetoDigest);
        safetyPlane.recordSignedSafetyVeto(
            vetoPropHash,
            ReasonCodes.SAFETY_VETO,
            abi.encodePacked(gr, gs, gv),
            abi.encodePacked(guardian),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        AgiN1GateFacade.Proposal memory pG2 = _baseProposal(vetoPropHash);
        AgiN1GateFacade.FacadeDecision memory dG2 =
            gate.evaluateProposalWithCompliance(pG2, ctx, _signProposal(gate, SIGNER_PK, pG2, ctx));
        assertFalse(dG2.approved);
        assertEq(dG2.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 0);

        // Rejeição G3 (violação de política) não consome cota.
        AgiN1GateFacade.Proposal memory pG3 = _baseProposal(keccak256("fc-preserve-g3"));
        pG3.riskScore = POLICY_MAX_RISK + 1;
        AgiN1GateFacade.FacadeDecision memory dG3 =
            gate.evaluateProposalWithCompliance(pG3, ctx, _signProposal(gate, SIGNER_PK, pG3, ctx));
        assertFalse(dG3.approved);
        assertEq(dG3.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 0);

        // Rejeição G4 (evidência insuficiente) não consome cota.
        AgiN1GateFacade.Proposal memory pG4 = _baseProposal(keccak256("fc-preserve-g4"));
        pG4.evidenceCoverage = MIN_EVIDENCE_COVERAGE - 1;
        AgiN1GateFacade.FacadeDecision memory dG4 =
            gate.evaluateProposalWithCompliance(pG4, ctx, _signProposal(gate, SIGNER_PK, pG4, ctx));
        assertFalse(dG4.approved);
        assertEq(dG4.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 0);

        // Fachada secundária não registrada como authorizedGate no SafetyPlane falha fechada com REJECTED_INDETERMINATE.
        AgiN1GateFacade unauthorizedGate = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        unauthorizedGate.setSeamS7(new SeamS7Stub());
        unauthorizedGate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);

        AgiN1GateFacade.Proposal memory pUnauth = _baseProposal(keccak256("fc-unauth-gate"));
        AgiN1GateFacade.FacadeDecision memory dUnauth = unauthorizedGate.evaluateProposalWithCompliance(
            pUnauth, ctx, _signProposal(unauthorizedGate, SIGNER_PK, pUnauth, ctx)
        );
        assertFalse(dUnauth.approved);
        assertEq(dUnauth.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertFalse(unauthorizedGate.isReceiptSealed(dUnauth.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 0);
    }
}

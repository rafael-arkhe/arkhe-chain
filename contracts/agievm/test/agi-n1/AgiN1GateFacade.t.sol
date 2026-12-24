// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {AegisPolicyRegistry} from "../../src/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "../../src/AgiN1GateFacade.sol";
import {BitLlmReceiptValidator} from "../../src/BitLlmReceiptValidator.sol";
import {ECDSAVerifier} from "../../src/ECDSAVerifier.sol";
import {IBitLlmReceiptValidator} from "../../src/IBitLlmReceiptValidator.sol";
import {IGuardianHierarchy} from "../../src/IGuardianHierarchy.sol";
import {ISafetyPlane} from "../../src/ISafetyPlane.sol";
import {ISignatureVerifier} from "../../src/ISignatureVerifier.sol";
import {MockChatModel} from "../../src/MockChatModel.sol";
import {ModelRegistry} from "../../src/ModelRegistry.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";
import {SafetyPlane} from "../../src/SafetyPlane.sol";
import {SeamS7Stub} from "../mocks/SafetyPlaneStub.sol";

/// @notice Mock de ModelRegistry que reverte para validar fallback fail-closed (REJECTED_INDETERMINATE).
contract RevertingModelRegistry {
    function resolve(bytes32) external pure returns (address) {
        revert("model-registry-unavailable");
    }
}

/// @notice Mock de SafetyPlane que reverte para validar fallback fail-closed (REJECTED_INDETERMINATE).
contract RevertingSafetyPlane is ISafetyPlane {
    function getGuardianRole(address) external pure override returns (GuardianRole) {
        revert("safety-plane-unavailable");
    }

    function getGuardianAi(GuardianRole) external pure override returns (address) {
        revert("safety-plane-unavailable");
    }

    function getWardenTriumvirate() external pure override returns (address[3] memory) {
        revert("safety-plane-unavailable");
    }

    function isWarden(address) external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function isGuardianOrWarden(address) external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function canPerformContainment(address, ContainmentDomain) external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function getProposalHoldState(bytes32) external pure override returns (ProposalHoldState) {
        revert("safety-plane-unavailable");
    }

    function computeRecoveryActionHash(bytes32, bytes32, uint256) external pure override returns (bytes32) {
        revert("safety-plane-unavailable");
    }

    function tripCircuitBreaker() external pure override {
        revert("safety-plane-unavailable");
    }

    function pauseModel(bytes32) external pure override {
        revert("safety-plane-unavailable");
    }

    function placeProposalHold(bytes32, bytes32) external pure override {
        revert("safety-plane-unavailable");
    }

    function approveRecoveryAction(bytes32) external pure override {
        revert("safety-plane-unavailable");
    }

    function computeRecoveryProofDigest(bytes32, bytes32, uint64) external pure override returns (bytes32) {
        revert("safety-plane-unavailable");
    }

    function verifyRecoveryProof(EnvelopeRecoveryProof calldata) external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function disarmCircuitBreaker(EnvelopeRecoveryProof calldata) external pure override {
        revert("safety-plane-unavailable");
    }

    function unpauseModel(bytes32, EnvelopeRecoveryProof calldata) external pure override {
        revert("safety-plane-unavailable");
    }

    function releaseProposalHold(bytes32, EnvelopeRecoveryProof calldata) external pure override {
        revert("safety-plane-unavailable");
    }

    function rotateWarden(uint8, address) external pure override {
        revert("safety-plane-unavailable");
    }

    function commitAtomicPolicyEpoch(AtomicPolicyEpoch calldata) external pure override {
        revert("safety-plane-unavailable");
    }

    function currentPolicyEpoch() external pure override returns (AtomicPolicyEpoch memory) {
        revert("safety-plane-unavailable");
    }

    function isActionAllowed(bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("safety-plane-unavailable");
    }

    function isActionAllowed(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("safety-plane-unavailable");
    }

    function evaluateAction(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("safety-plane-unavailable");
    }

    function evaluateAction(bytes32, bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("safety-plane-unavailable");
    }

    function consumeActionBudget(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("safety-plane-unavailable");
    }

    function getEffectiveMaxGas(bytes32) external pure override returns (uint256) {
        revert("safety-plane-unavailable");
    }

    function recordSignedSafetyVeto(bytes32, bytes32, bytes calldata, bytes calldata, bytes32)
        external
        pure
        override
        returns (bytes32)
    {
        revert("safety-plane-unavailable");
    }

    function getSignedSafetyVeto(bytes32) external pure override returns (SignedSafetyVeto memory) {
        revert("safety-plane-unavailable");
    }

    function isConsentScopeActive(bytes32) external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function strictConsentRegistry() external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function prohibitedPiiScopes(bytes32) external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function isAuthorizedAttendant(address) external pure override returns (bool) {
        revert("safety-plane-unavailable");
    }

    function evaluateCompliance(bytes32, bytes32, bytes32, bytes calldata, ComplianceContext calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        revert("safety-plane-unavailable");
    }

    function isStrictContextAllowed(StrictSafetyContext calldata, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        revert("safety-plane-unavailable");
    }

    function evaluateStrictAction(StrictSafetyContext calldata, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        revert("safety-plane-unavailable");
    }
}

/// @notice Mock de ISignatureVerifier que reverte para validar fallback fail-closed (REJECTED_INDETERMINATE).
contract RevertingSignatureVerifier is ISignatureVerifier {
    function verify(bytes32, bytes calldata, bytes calldata, bytes32) external pure override returns (bool, bytes32) {
        revert("verifier-unavailable");
    }
}

/// @title AgiN1GateFacadeTest
/// @notice Os 7 testes Foundry obrigatórios da fachada AGI-N1 em `contracts/agievm/test/agi-n1/`.
contract AgiN1GateFacadeTest is Test {
    uint256 private constant PROPOSER_PK = 0xA11CE;
    uint256 private constant ATTACKER_PK = 0xB0B;
    uint256 private constant GUARDIAN_PK = 0xC0DE;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_VERSION = "0.1.0+sha256.7a9c1b";
    bytes32 private constant REGULATORY_TRAIL = keccak256("DECRETO_13135_2026_FACADE_TEST");

    bytes32 private constant POLICY_ID = keccak256("agi-n1-facade-policy-v1");
    string private constant POLICY_VERSION = "2026.12.13-stage0";
    uint16 private constant MAX_RISK_SCORE = 4_000;
    uint16 private constant MIN_EVIDENCE_COVERAGE = 7_500;
    uint256 private constant MIN_EVIDENCE_REFS = 1;

    bytes32 private constant ACTION_READ = keccak256("action:read:context");
    bytes32 private constant ACTION_WRITE_ALLOWED = keccak256("action:write:governed");
    bytes32 private constant ACTION_WRITE_BLOCKED = keccak256("action:write:unapproved");

    bytes32 private constant PROPOSAL_HASH = keccak256("agi-n1-proposal-001");
    bytes32 private constant CONTEXT_HASH = keccak256("agi-n1-context-001");
    bytes private constant PAYLOAD = bytes("executar proposta governada agi-n1");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    AgiN1GateFacade private facade;
    SeamS7Stub private seamS7;

    bytes32 private modelId;
    address private proposer;
    address private guardian;

    function setUp() public {
        vm.warp(1_700_000_000);

        proposer = vm.addr(PROPOSER_PK);
        guardian = vm.addr(GUARDIAN_PK);

        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-agi-n1", bytes("ok"), keccak256("salt-agi-n1"));
        modelId = modelRegistry.registerModelVersion(
            MODEL_NAME, MODEL_VERSION, address(mockModel), keccak256("agi-n1-prereg-v1")
        );
        modelRegistry.pinModelVersion(MODEL_NAME, MODEL_VERSION);

        policyRegistry = new AegisPolicyRegistry();
        uint256 policyVer = policyRegistry.registerPolicy(
            POLICY_ID,
            modelId,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:agi-n1:stage0"),
            uint64(block.timestamp + 1 days),
            keccak256("agi-n1-policy-doc-v1")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVer,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agi-n1-policy-doc-v1"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelId, true);
        safetyPlane.setWindowConfig(3600, 100);
        safetyPlane.setSignatureVerifier(verifier);

        facade = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        facade.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);
        facade.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        seamS7 = new SeamS7Stub();
        facade.setSeamS7(seamS7);
        safetyPlane.setAuthorizedGate(address(facade));
        safetyPlane.configureWardenTriumvirate(guardian, address(0x2002), address(0x2003));
    }

    function _defaultProposal() internal view returns (AgiN1GateFacade.Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-ref-001");

        p = AgiN1GateFacade.Proposal({
            proposalHash: PROPOSAL_HASH,
            modelId: modelId,
            modelName: MODEL_NAME,
            modelVersion: MODEL_VERSION,
            contextHash: CONTEXT_HASH,
            payload: PAYLOAD,
            actionType: ACTION_READ,
            riskScore: 1_500,
            isWriteAction: false,
            evidenceRefs: refs,
            evidenceCoverage: 9_000,
            pubkey: abi.encodePacked(proposer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            nonce: 1
        });
    }

    function _defaultCompliance() internal pure returns (AgiN1GateFacade.ComplianceContext memory) {
        return AgiN1GateFacade.ComplianceContext({
            consentScope: bytes32(0),
            piiCommitment: bytes32(0),
            regulatoryTrailHash: REGULATORY_TRAIL,
            piiExposed: false,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });
    }

    function _signProposal(
        AgiN1GateFacade targetFacade,
        uint256 pk,
        AgiN1GateFacade.Proposal memory p,
        AgiN1GateFacade.ComplianceContext memory ctx
    ) internal view returns (bytes memory) {
        bytes32 digest = targetFacade.computeSigningDigest(p, ctx);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _recordGuardianSignedVeto(bytes32 proposalHash, bytes32 reasonCode) internal returns (bytes32 vetoHash) {
        bytes32 digest = safetyPlane.computeSignedVetoDigest(proposalHash, reasonCode);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GUARDIAN_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        vetoHash = safetyPlane.recordSignedSafetyVeto(
            proposalHash, reasonCode, sig, abi.encodePacked(guardian), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
    }

    /// 1. G1: Assinatura inválida rejeita com REJECTED_INVALID_SIGNATURE.
    function test_g1_invalid_signature_rejects() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory wrongSig = _signProposal(facade, ATTACKER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposalWithCompliance(p, ctx, wrongSig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertTrue(decision.receipt.receiptHash != bytes32(0));
    }

    /// 2. G2: SAFETY_VETO assinado bloqueia aprovação e é irreversível frente a setProposalVeto(hash, false).
    function test_g2_safety_veto_blocks_approval() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p, ctx);

        bytes32 vetoHash = _recordGuardianSignedVeto(p.proposalHash, ReasonCodes.SAFETY_VETO);
        assertTrue(safetyPlane.hasPermanentSafetyVeto(p.proposalHash));

        // releaseProposalHold não pode remover um SAFETY_VETO assinado (nem sob quórum 2-de-3).
        bytes32 envelopeDigest = keccak256("agi-n1-healthy-envelope");
        bytes32 evidenceDigest = keccak256("agi-n1-recovery-evidence");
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
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.SignedVetoIrreversible.selector, p.proposalHash));
        safetyPlane.releaseProposalHold(p.proposalHash, proof);

        // Outros mutadores de recuperação (desarmar disjuntor / despausar modelo) também não removem o veto.
        bytes32 disarmHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), safetyPlane.recoveryNonce()
        );
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(disarmHash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(disarmHash);
        vm.prank(address(0x2002));
        safetyPlane.disarmCircuitBreaker(proof);

        bytes32 unpauseHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_UNPAUSE_MODEL(), p.modelId, safetyPlane.recoveryNonce()
        );
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(unpauseHash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(unpauseHash);
        vm.prank(address(0x2002));
        safetyPlane.unpauseModel(p.modelId, proof);
        assertTrue(safetyPlane.hasPermanentSafetyVeto(p.proposalHash));

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertFalse(decision.receipt.safetyApproved);
        assertEq(decision.receipt.safetyReasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.safetyVetoHash, vetoHash);
    }

    /// 3. G3: Violação de política (risco acima do teto ou ação de escrita não autorizada) rejeita com REJECTED_POLICY_VIOLATION.
    function test_g3_policy_violation_rejects() public {
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        AgiN1GateFacade.Proposal memory pRisk = _defaultProposal();
        pRisk.riskScore = MAX_RISK_SCORE + 1;
        bytes memory sigRisk = _signProposal(facade, PROPOSER_PK, pRisk, ctx);

        AgiN1GateFacade.FacadeDecision memory dRisk = facade.evaluateProposalWithCompliance(pRisk, ctx, sigRisk);
        assertFalse(dRisk.approved);
        assertEq(dRisk.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertEq(dRisk.receipt.decisionCode, ReasonCodes.REJECTED_POLICY_VIOLATION);

        AgiN1GateFacade.Proposal memory pWrite = _defaultProposal();
        pWrite.proposalHash = keccak256("agi-n1-proposal-write-blocked");
        pWrite.isWriteAction = true;
        pWrite.actionType = ACTION_WRITE_BLOCKED;
        pWrite.nonce = 2;
        bytes memory sigWrite = _signProposal(facade, PROPOSER_PK, pWrite, ctx);

        AgiN1GateFacade.FacadeDecision memory dWrite = facade.evaluateProposalWithCompliance(pWrite, ctx, sigWrite);
        assertFalse(dWrite.approved);
        assertEq(dWrite.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    /// 4. G4: Evidências vazias ou cobertura abaixo do mínimo rejeitam com REJECTED_INSUFFICIENT_EVIDENCE.
    function test_g4_empty_evidence_rejects() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        p.evidenceRefs = new bytes32[](0);
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    /// 5. Dependências indisponíveis (revertendo ou sem bytecode) falham fechadas com REJECTED_INDETERMINATE.
    function test_indeterminate_on_unavailable_dependency() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        // A. ModelRegistry revertendo
        RevertingModelRegistry revertingRegistry = new RevertingModelRegistry();
        AgiN1GateFacade facadeRevRegistry = new AgiN1GateFacade(
            verifier,
            ModelRegistry(address(revertingRegistry)),
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        facadeRevRegistry.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        bytes memory sig1 = _signProposal(facadeRevRegistry, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory d1 = facadeRevRegistry.evaluateProposalWithCompliance(p, ctx, sig1);
        assertFalse(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // B. SafetyPlane revertendo
        RevertingSafetyPlane revertingSafety = new RevertingSafetyPlane();
        AgiN1GateFacade facadeRevSafety = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            revertingSafety,
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        facadeRevSafety.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        bytes memory sig2 = _signProposal(facadeRevSafety, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory d2 = facadeRevSafety.evaluateProposalWithCompliance(p, ctx, sig2);
        assertFalse(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // C. ISignatureVerifier revertendo
        RevertingSignatureVerifier revertingVerifier = new RevertingSignatureVerifier();
        AgiN1GateFacade facadeRevVerifier = new AgiN1GateFacade(
            revertingVerifier,
            modelRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        facadeRevVerifier.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        bytes memory sig3 = _signProposal(facadeRevVerifier, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory d3 = facadeRevVerifier.evaluateProposalWithCompliance(p, ctx, sig3);
        assertFalse(d3.approved);
        assertEq(d3.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // D. Endereço sem bytecode (EOA) no SafetyPlane
        AgiN1GateFacade facadeNoCode = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            ISafetyPlane(address(0xDEAD)),
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        facadeNoCode.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        bytes memory sig4 = _signProposal(facadeNoCode, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory d4 = facadeNoCode.evaluateProposalWithCompliance(p, ctx, sig4);
        assertFalse(d4.approved);
        assertEq(d4.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }

    /// 6. Proposta válida aprova G1->G4 e sela recibo com `modelVersion` exata (rejeitando aliases mutáveis).
    function test_receipt_contains_model_version() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        p.isWriteAction = true;
        p.actionType = ACTION_WRITE_ALLOWED;
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposalWithCompliance(p, ctx, sig);

        assertTrue(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.APPROVED);
        assertEq(decision.receipt.modelName, MODEL_NAME);
        assertEq(decision.receipt.modelVersion, MODEL_VERSION);
        assertEq(decision.receipt.policyId, POLICY_ID);
        assertEq(decision.receipt.policyVersion, POLICY_VERSION);
        assertEq(decision.receipt.evidenceCoverage, p.evidenceCoverage);
        assertEq(decision.receipt.riskScore, p.riskScore);
        assertTrue(decision.receipt.safetyApproved);
        assertEq(decision.receipt.safetyVetoHash, bytes32(0));
        assertTrue(decision.receipt.receiptHash != bytes32(0));

        // Alias mutável ("latest") deve ser rejeitado no G1.
        AgiN1GateFacade.Proposal memory pAlias = _defaultProposal();
        pAlias.modelVersion = "latest";
        pAlias.nonce = 2;
        bytes memory sigAlias = _signProposal(facade, PROPOSER_PK, pAlias, ctx);
        AgiN1GateFacade.FacadeDecision memory dAlias = facade.evaluateProposalWithCompliance(pAlias, ctx, sigAlias);
        assertFalse(dAlias.approved);
        assertEq(dAlias.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// 7. Recibo selado em caso de SAFETY_VETO preserva o `vetoHash` determinístico e assinatura no SafetyPlane.
    function test_safety_veto_hash_in_receipt() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        p.proposalHash = keccak256("agi-n1-proposal-veto-receipt");
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p, ctx);

        bytes32 expectedVetoHash = _recordGuardianSignedVeto(p.proposalHash, ReasonCodes.SAFETY_VETO);

        SafetyPlane.SignedSafetyVeto memory stored = safetyPlane.getSignedSafetyVeto(p.proposalHash);
        assertTrue(stored.active);
        assertEq(stored.vetoHash, expectedVetoHash);
        assertEq(stored.guardian, guardian);
        assertEq(stored.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(stored.signature.length, 65);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.decisionCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.safetyVetoHash, expectedVetoHash);
        assertTrue(decision.receipt.receiptHash != bytes32(0));
    }

    function _approveSafetyPlaneQuorum(bytes32 actionType, bytes32 targetId) internal {
        bytes32 actionHash = safetyPlane.computeRecoveryActionHash(actionType, targetId, safetyPlane.recoveryNonce());
        vm.prank(guardian);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(address(0x2002));
        safetyPlane.approveRecoveryAction(actionHash);
    }

    function _setHeartbeatConfigWithQuorum(bool enforced, uint64 ttlSeconds) internal {
        _approveSafetyPlaneQuorum(
            safetyPlane.RECOVERY_SET_HEARTBEAT_CONFIG(), keccak256(abi.encode(enforced, ttlSeconds))
        );
        vm.prank(address(0x2002));
        safetyPlane.setHeartbeatConfig(enforced, ttlSeconds);
    }

    /// 8. Heartbeat ausente, zero-TTL ou expirado no SafetyPlane faz AgiN1GateFacade retornar REJECTED_INDETERMINATE.
    function test_g2_stale_missing_and_zero_ttl_heartbeat_returns_indeterminate() public {
        address relayer = address(0xBEEF);
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p, ctx);

        _approveSafetyPlaneQuorum(safetyPlane.RECOVERY_SET_HEARTBEAT_RELAYER(), keccak256(abi.encode(relayer)));
        vm.prank(address(0x2002));
        safetyPlane.setHeartbeatRelayer(relayer);
        _setHeartbeatConfigWithQuorum(true, 120);

        // Ausente -> REJECTED_INDETERMINATE
        AgiN1GateFacade.FacadeDecision memory dMissing = facade.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(dMissing.approved);
        assertEq(dMissing.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertEq(dMissing.receipt.safetyReasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Relayer posta heartbeat -> APPROVED
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(200, uint64(block.timestamp), keccak256("agi-n1-hb-200"));
        p.nonce = 2;
        sig = _signProposal(facade, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory dFresh = facade.evaluateProposalWithCompliance(p, ctx, sig);
        assertTrue(dFresh.approved);
        assertEq(dFresh.reasonCode, ReasonCodes.APPROVED);

        // Zero-TTL -> REJECTED_INDETERMINATE
        _setHeartbeatConfigWithQuorum(true, 0);
        p.nonce = 3;
        sig = _signProposal(facade, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory dZero = facade.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(dZero.approved);
        assertEq(dZero.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Expirado -> REJECTED_INDETERMINATE
        _setHeartbeatConfigWithQuorum(true, 120);
        uint64 warpedTs = 1_700_000_000 + 121;
        vm.warp(warpedTs);
        p.nonce = 4;
        sig = _signProposal(facade, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory dStale = facade.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(dStale.approved);
        assertEq(dStale.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Novo heartbeat após unjail -> APPROVED novamente
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(210, warpedTs, keccak256("agi-n1-hb-210"));
        p.nonce = 5;
        sig = _signProposal(facade, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory dRecovered = facade.evaluateProposalWithCompliance(p, ctx, sig);
        assertTrue(dRecovered.approved);
        assertEq(dRecovered.reasonCode, ReasonCodes.APPROVED);
    }

    /// 9. Signatário EOA não autorizado assinando com a própria `pubkey` é rejeitado (fail-closed).
    function test_g1_unauthorized_signer_rejects_self_signed_proposal() public {
        address attacker = vm.addr(ATTACKER_PK);

        // Apenas o admin pode gerenciar a lista de signatários autorizados.
        vm.prank(attacker);
        vm.expectRevert(AgiN1GateFacade.Unauthorized.selector);
        facade.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(attacker), true);

        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        p.pubkey = abi.encodePacked(attacker);
        bytes memory attackerSig = _signProposal(facade, ATTACKER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposalWithCompliance(p, ctx, attackerSig);
        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER);
    }

    /// 10. Mutar campos de política, evidência, modelo ou compliance após a assinatura rejeita no G1.
    function test_g1_post_signature_field_mutation_rejects() public {
        AgiN1GateFacade.Proposal memory baseProposal = _defaultProposal();
        AgiN1GateFacade.ComplianceContext memory baseCtx = _defaultCompliance();
        bytes memory validSig = _signProposal(facade, PROPOSER_PK, baseProposal, baseCtx);

        // A. Mutar riskScore
        AgiN1GateFacade.Proposal memory mutatedRisk = _defaultProposal();
        mutatedRisk.riskScore = 1;
        AgiN1GateFacade.FacadeDecision memory dRisk =
            facade.evaluateProposalWithCompliance(mutatedRisk, baseCtx, validSig);
        assertFalse(dRisk.approved);
        assertEq(dRisk.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // B. Mutar isWriteAction
        AgiN1GateFacade.Proposal memory mutatedWrite = _defaultProposal();
        mutatedWrite.isWriteAction = true;
        AgiN1GateFacade.FacadeDecision memory dWrite =
            facade.evaluateProposalWithCompliance(mutatedWrite, baseCtx, validSig);
        assertFalse(dWrite.approved);
        assertEq(dWrite.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // C. Mutar actionType
        AgiN1GateFacade.Proposal memory mutatedAction = _defaultProposal();
        mutatedAction.actionType = ACTION_WRITE_ALLOWED;
        AgiN1GateFacade.FacadeDecision memory dAction =
            facade.evaluateProposalWithCompliance(mutatedAction, baseCtx, validSig);
        assertFalse(dAction.approved);
        assertEq(dAction.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // D. Mutar evidenceRefs
        AgiN1GateFacade.Proposal memory mutatedRefs = _defaultProposal();
        bytes32[] memory forgedRefs = new bytes32[](1);
        forgedRefs[0] = keccak256("forged-evidence-ref");
        mutatedRefs.evidenceRefs = forgedRefs;
        AgiN1GateFacade.FacadeDecision memory dRefs =
            facade.evaluateProposalWithCompliance(mutatedRefs, baseCtx, validSig);
        assertFalse(dRefs.approved);
        assertEq(dRefs.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // E. Mutar evidenceCoverage
        AgiN1GateFacade.Proposal memory mutatedCoverage = _defaultProposal();
        mutatedCoverage.evidenceCoverage = 10_000;
        AgiN1GateFacade.FacadeDecision memory dCoverage =
            facade.evaluateProposalWithCompliance(mutatedCoverage, baseCtx, validSig);
        assertFalse(dCoverage.approved);
        assertEq(dCoverage.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // F. Mutar modelName
        AgiN1GateFacade.Proposal memory mutatedModelName = _defaultProposal();
        mutatedModelName.modelName = "arkhe-agi-n1-tampered";
        AgiN1GateFacade.FacadeDecision memory dModelName =
            facade.evaluateProposalWithCompliance(mutatedModelName, baseCtx, validSig);
        assertFalse(dModelName.approved);
        assertEq(dModelName.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // G. Mutar modelVersion
        AgiN1GateFacade.Proposal memory mutatedModelVersion = _defaultProposal();
        mutatedModelVersion.modelVersion = "0.1.0+sha256.tampered";
        AgiN1GateFacade.FacadeDecision memory dModelVersion =
            facade.evaluateProposalWithCompliance(mutatedModelVersion, baseCtx, validSig);
        assertFalse(dModelVersion.approved);
        assertEq(dModelVersion.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // H. Mutar ComplianceContext (regulatoryTrailHash)
        AgiN1GateFacade.ComplianceContext memory mutatedCtx = _defaultCompliance();
        mutatedCtx.regulatoryTrailHash = keccak256("tampered-trail");
        AgiN1GateFacade.FacadeDecision memory dCtx =
            facade.evaluateProposalWithCompliance(baseProposal, mutatedCtx, validSig);
        assertFalse(dCtx.approved);
        assertEq(dCtx.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Nenhuma assinatura inválida deve consumir o nonce do signatário.
        bytes32 signerKey = facade.computeSignerKey(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer));
        assertEq(facade.lastNonce(signerKey), 0);
    }

    /// 11. Reprodução de proposta com mesmo nonce (ou nonce 0 / decrescente) é rejeitada com REJECTED_REPLAY_NONCE.
    function test_g1_replay_nonce_rejects() public {
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        // Nonce 0 é rejeitado antes mesmo de consumir estado.
        AgiN1GateFacade.Proposal memory pZero = _defaultProposal();
        pZero.nonce = 0;
        bytes memory sigZero = _signProposal(facade, PROPOSER_PK, pZero, ctx);
        AgiN1GateFacade.FacadeDecision memory dZero = facade.evaluateProposalWithCompliance(pZero, ctx, sigZero);
        assertFalse(dZero.approved);
        assertEq(dZero.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);

        // Primeira avaliação com nonce 2 é aprovada e avança lastNonce.
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        p.nonce = 2;
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory first = facade.evaluateProposalWithCompliance(p, ctx, sig);
        assertTrue(first.approved);
        assertEq(first.reasonCode, ReasonCodes.APPROVED);

        // Replay com o mesmo nonce 2 é rejeitado.
        AgiN1GateFacade.FacadeDecision memory replaySame = facade.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(replaySame.approved);
        assertEq(replaySame.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);

        // Nonce menor (1) também é rejeitado.
        AgiN1GateFacade.Proposal memory pLower = _defaultProposal();
        pLower.nonce = 1;
        bytes memory sigLower = _signProposal(facade, PROPOSER_PK, pLower, ctx);
        AgiN1GateFacade.FacadeDecision memory replayLower = facade.evaluateProposalWithCompliance(pLower, ctx, sigLower);
        assertFalse(replayLower.approved);
        assertEq(replayLower.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);
    }

    /// 12. Quando (modelName, modelVersion) está registrado no ModelRegistry, exige pin ativo e correspondência exata de modelId.
    function test_g1_registered_model_version_must_match_model_id_and_pin() public {
        modelRegistry.setGateAdapter(address(this));
        string memory versionedName = "arkhe-agi-n1-versioned";
        string memory v1 = "1.0.0+sha256.aaa111";
        string memory v2 = "1.1.0+sha256.bbb222";
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        bytes32 v1Id = modelRegistry.registerAndPromote(versionedName, v1, address(mockModel));
        bytes32 v2Id = modelRegistry.registerAndPromote(versionedName, v2, address(mockModel));
        modelRegistry.pinModelVersion(versionedName, v1);
        _approveSafetyPlaneQuorum(safetyPlane.RECOVERY_SET_MODEL_ALLOWED(), keccak256(abi.encode(v1Id, true)));
        vm.prank(address(0x2002));
        safetyPlane.setModelAllowed(v1Id, true);
        _approveSafetyPlaneQuorum(safetyPlane.RECOVERY_SET_MODEL_ALLOWED(), keccak256(abi.encode(v2Id, true)));
        vm.prank(address(0x2002));
        safetyPlane.setModelAllowed(v2Id, true);

        // Registrar política apontando para v1Id.
        uint256 v1PolicyVer = policyRegistry.registerPolicy(
            POLICY_ID,
            v1Id,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:agi-n1:versioned"),
            uint64(block.timestamp + 1 days),
            keccak256("agi-n1-policy-doc-versioned")
        );
        ISafetyPlane.AtomicPolicyEpoch memory v1Epoch = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 2,
            policyId: POLICY_ID,
            policyVersion: v1PolicyVer,
            requireRegisteredClaim: false,
            requireActionScope: false,
            policyBundleHash: keccak256("agi-n1-policy-doc-versioned"),
            activatedAt: 0
        });
        _approveSafetyPlaneQuorum(safetyPlane.RECOVERY_SET_ACTIVE_POLICY(), keccak256(abi.encode(v1Epoch)));
        vm.prank(address(0x2002));
        safetyPlane.commitAtomicPolicyEpoch(v1Epoch);

        // A. Versão pinada com modelId correspondente aprova.
        AgiN1GateFacade.Proposal memory pValid = _defaultProposal();
        pValid.modelId = v1Id;
        pValid.modelName = versionedName;
        pValid.modelVersion = v1;
        pValid.nonce = 1;
        bytes memory sigValid = _signProposal(facade, PROPOSER_PK, pValid, ctx);
        AgiN1GateFacade.FacadeDecision memory dValid = facade.evaluateProposalWithCompliance(pValid, ctx, sigValid);
        assertTrue(dValid.approved);
        assertEq(dValid.reasonCode, ReasonCodes.APPROVED);

        // B. Versão pinada com modelId divergente (v2Id alegando v1) é rejeitada com REJECTED_MODEL_NOT_PINNED.
        AgiN1GateFacade.Proposal memory pMismatch = _defaultProposal();
        pMismatch.modelId = v2Id;
        pMismatch.modelName = versionedName;
        pMismatch.modelVersion = v1;
        pMismatch.nonce = 2;
        bytes memory sigMismatch = _signProposal(facade, PROPOSER_PK, pMismatch, ctx);
        AgiN1GateFacade.FacadeDecision memory dMismatch =
            facade.evaluateProposalWithCompliance(pMismatch, ctx, sigMismatch);
        assertFalse(dMismatch.approved);
        assertEq(dMismatch.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_PINNED);

        // C. Quando v1 está pinada, submeter v2 é rejeitado com REJECTED_MODEL_NOT_PINNED.
        AgiN1GateFacade.Proposal memory pUnpinned = _defaultProposal();
        pUnpinned.modelId = v2Id;
        pUnpinned.modelName = versionedName;
        pUnpinned.modelVersion = v2;
        pUnpinned.nonce = 3;
        bytes memory sigUnpinned = _signProposal(facade, PROPOSER_PK, pUnpinned, ctx);
        AgiN1GateFacade.FacadeDecision memory dUnpinned =
            facade.evaluateProposalWithCompliance(pUnpinned, ctx, sigUnpinned);
        assertFalse(dUnpinned.approved);
        assertEq(dUnpinned.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_PINNED);
    }

    function _emptyCompliance() internal pure returns (AgiN1GateFacade.ComplianceContext memory c) {
        return c;
    }

    function _buildSignedBitLlmReceipt(
        BitLlmReceiptValidator bitLlmValidator,
        bytes32 proposalHash,
        bytes32 targetModelId,
        bytes32 weightsClaim,
        bytes memory responseBytes,
        uint64 promptTokens,
        uint64 completionTokens,
        uint256 clientPk,
        uint256 serverPk
    ) internal pure returns (IBitLlmReceiptValidator.BitLlmInferenceReceipt memory receipt) {
        address clientSigner = vm.addr(clientPk);
        address serverSigner = vm.addr(serverPk);
        bytes32 responseSha = sha256(responseBytes);
        uint64 accountedTokens = uint64((uint256(promptTokens) / 4) + uint256(completionTokens));
        bytes32 teeQuoteHash = keccak256("bitllm-tee-quote-v1");
        bytes32 microkernelPolicyHash = keccak256("bitllm-microkernel-policy-allow-v1");
        bytes32 digest = bitLlmValidator.computeReceiptDigest(
            proposalHash,
            targetModelId,
            weightsClaim,
            responseSha,
            promptTokens,
            completionTokens,
            accountedTokens,
            clientSigner,
            serverSigner,
            teeQuoteHash,
            microkernelPolicyHash
        );
        (uint8 cv, bytes32 cr, bytes32 cs) = vm.sign(clientPk, digest);
        (uint8 sv, bytes32 sr, bytes32 ss) = vm.sign(serverPk, digest);

        receipt = IBitLlmReceiptValidator.BitLlmInferenceReceipt({
            weights: weightsClaim,
            responseBytes: responseBytes,
            responseSha256: responseSha,
            promptTokens: promptTokens,
            completionTokens: completionTokens,
            accountedTokens: accountedTokens,
            clientSigner: clientSigner,
            serverSigner: serverSigner,
            clientSig: abi.encodePacked(cr, cs, cv),
            serverSig: abi.encodePacked(sr, ss, sv),
            teeQuoteHash: teeQuoteHash,
            microkernelPolicyHash: microkernelPolicyHash
        });
    }

    /// 13. BitLLM Fase 0 (G4): recibo válido passa por G4 (mesmo sem evidenceRefs extras) e sela o recibo.
    function test_g4_bitllm_valid_receipt_approves_and_seals() public {
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        bytes32 canonicalWeights = sha256("bitllm-weights-arkhe-agi-n1-v0.1.0");
        modelRegistry.bindModelWeightsHash(modelId, canonicalWeights);
        facade.setBitLlmReceiptValidator(bitLlmValidator);

        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        p.evidenceRefs = new bytes32[](0);
        p.nonce = 1;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p, ctx);

        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory receipt = _buildSignedBitLlmReceipt(
            bitLlmValidator,
            p.proposalHash,
            modelId,
            canonicalWeights,
            bytes("resposta bitllm verificada na camada g4"),
            100,
            37,
            0xC11E17,
            0x5E20E2
        );
        assertEq(receipt.accountedTokens, 62); // 100 / 4 + 37 = 62

        (AgiN1GateFacade.FacadeDecision memory decision,,,) =
            facade.evaluateWithBitLlmReceipt(p, ctx, sig, receipt, false, bytes32(0));
        assertTrue(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.APPROVED);
        assertTrue(facade.isReceiptSealed(decision.receipt.receiptHash));
    }

    /// 14. BitLLM Fase 0 (G4): rejeita client_sig inválida, server_sig inválida, high-s, SHA-256 adulterado e
    ///     fórmula de tokens inconsistente com REJECTED_INVALID_INFERENCE_RECEIPT.
    function test_g4_bitllm_invalid_receipt_variants_reject_fail_closed() public {
        uint256 secp256k1N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        bytes32 canonicalWeights = sha256("bitllm-weights-canonical-v1");
        modelRegistry.bindModelWeightsHash(modelId, canonicalWeights);
        facade.setBitLlmReceiptValidator(bitLlmValidator);

        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        uint256 nonce = 1;

        // A. client_sig inválida
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, modelId, canonicalWeights, bytes("resp-a"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.clientSig[0] = bytes1(uint8(r.clientSig[0]) ^ 0xFF);
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
            assertFalse(facade.isReceiptSealed(d.receipt.receiptHash));
        }

        // B. server_sig inválida
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, modelId, canonicalWeights, bytes("resp-b"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.serverSig[0] = bytes1(uint8(r.serverSig[0]) ^ 0xAA);
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        }

        // C. Assinatura high-s maleada no cliente (deve falhar na checagem explícita low-s)
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, modelId, canonicalWeights, bytes("resp-c"), 40, 12, 0xC11E17, 0x5E20E2
            );
            bytes32 origR;
            bytes32 origS;
            uint8 origV;
            bytes memory origSig = r.clientSig;
            assembly ("memory-safe") {
                origR := mload(add(origSig, 32))
                origS := mload(add(origSig, 64))
                origV := byte(0, mload(add(origSig, 96)))
            }
            bytes32 highS = bytes32(secp256k1N - uint256(origS));
            uint8 flippedV = origV == 27 ? 28 : 27;
            r.clientSig = abi.encodePacked(origR, highS, flippedV);
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        }

        // D. SHA-256(response_bytes) adulterado
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, modelId, canonicalWeights, bytes("resp-d"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.responseBytes = bytes("resp-d-adulterada");
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        }

        // E. Fórmula de contabilização de tokens inconsistente (prompt_tokens / 4 + completion_tokens)
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, modelId, canonicalWeights, bytes("resp-e"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.accountedTokens = 23; // Esperado 40 / 4 + 12 = 22
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        }
    }

    /// 15. BitLLM Fase 0 (G4): campo `weights` (*claim, not a proof*) divergente ou ausente no ModelRegistry
    ///     rejeita com REJECTED_MODEL_WEIGHTS_MISMATCH; validador ausente retorna REJECTED_INDETERMINATE.
    function test_g4_bitllm_weights_claim_mismatch_and_missing_validator() public {
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        bytes32 canonicalWeights = sha256("bitllm-weights-registered-v1");
        bytes32 claimedWrongWeights = sha256("bitllm-weights-spoofed-peer-claim");
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        // A. Validador não configurado na fachada -> fail-closed REJECTED_INDETERMINATE
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = 1;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator,
                p.proposalHash,
                modelId,
                canonicalWeights,
                bytes("resp-no-val"),
                16,
                4,
                0xC11E17,
                0x5E20E2
            );
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        }

        facade.setBitLlmReceiptValidator(bitLlmValidator);

        // B. Modelo sem hash de pesos registrado no ModelRegistry -> REJECTED_MODEL_WEIGHTS_MISMATCH
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = 2;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator,
                p.proposalHash,
                modelId,
                canonicalWeights,
                bytes("resp-unreg"),
                16,
                4,
                0xC11E17,
                0x5E20E2
            );
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH);
        }

        // C. Modelo registrado com canonicalWeights, mas peer anuncia claimedWrongWeights -> REJECTED_MODEL_WEIGHTS_MISMATCH
        modelRegistry.bindModelWeightsHash(modelId, canonicalWeights);
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = 3;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator,
                p.proposalHash,
                modelId,
                claimedWrongWeights,
                bytes("resp-mismatch"),
                16,
                4,
                0xC11E17,
                0x5E20E2
            );
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, ctx, _signProposal(facade, PROPOSER_PK, p, ctx), r, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH);
            assertFalse(facade.isReceiptSealed(d.receipt.receiptHash));
        }
    }

    struct GoldenVectorInput {
        string caseId;
        string description;
        bool expectedApproved;
        string expectedStage0Decision;
        bool signatureValid;
        bool dependencyUnavailable;
        uint256 evidenceRefsCount;
        address gateAddress;
        bytes32 signingDigest;
        bytes signature;
        address signer;
        AgiN1GateFacade.SealedReceipt receipt;
        Vm.Log sealedEvent;
    }

    function _findReceiptSealedLog(Vm.Log[] memory logs) internal pure returns (Vm.Log memory) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == AgiN1GateFacade.AgiN1ReceiptSealed.selector) {
                return logs[i];
            }
        }
        revert("AgiN1ReceiptSealed log not found");
    }

    function _jsonBool(bool value) internal pure returns (string memory) {
        return value ? "true" : "false";
    }

    function _formatGoldenVectorFieldsJson(address gateAddress, AgiN1GateFacade.SealedReceipt memory r)
        internal
        view
        returns (string memory)
    {
        string memory part1 = string.concat(
            '      "fields": {\n',
            '        "chain_id": ',
            vm.toString(block.chainid),
            ",\n",
            '        "gate_address": "',
            vm.toLowercase(vm.toString(gateAddress)),
            '",\n',
            '        "proposal_hash": "',
            vm.toString(r.proposalHash),
            '",\n',
            '        "model_id": "',
            vm.toString(r.modelId),
            '",\n',
            '        "model_name": "',
            r.modelName,
            '",\n',
            '        "model_version": "',
            r.modelVersion,
            '",\n',
            '        "policy_id": "',
            vm.toString(r.policyId),
            '",\n',
            '        "policy_version": "',
            r.policyVersion,
            '",\n',
            '        "context_hash": "',
            vm.toString(r.contextHash),
            '",\n'
        );
        string memory part2 = string.concat(
            '        "evidence_coverage": ',
            vm.toString(uint256(r.evidenceCoverage)),
            ",\n",
            '        "risk_score": ',
            vm.toString(uint256(r.riskScore)),
            ",\n",
            '        "safety_approved": ',
            _jsonBool(r.safetyApproved),
            ",\n",
            '        "safety_reason_code": "',
            vm.toString(r.safetyReasonCode),
            '",\n',
            '        "safety_veto_hash": "',
            vm.toString(r.safetyVetoHash),
            '",\n',
            '        "decision_code": "',
            vm.toString(r.decisionCode),
            '",\n',
            '        "consent_scope": "',
            vm.toString(r.consentScope),
            '",\n',
            '        "pii_commitment": "',
            vm.toString(r.piiCommitment),
            '",\n',
            '        "regulatory_trail_hash": "',
            vm.toString(r.regulatoryTrailHash),
            '",\n',
            '        "pinned_model_id": "',
            vm.toString(r.pinnedModelId),
            '"\n',
            "      },\n"
        );
        return string.concat(part1, part2);
    }

    function _formatGoldenVectorEventJson(Vm.Log memory ev) internal pure returns (string memory) {
        return string.concat(
            '      "event": {\n',
            '        "address": "',
            vm.toLowercase(vm.toString(ev.emitter)),
            '",\n',
            '        "topics": [\n',
            '          "',
            vm.toString(ev.topics[0]),
            '",\n',
            '          "',
            vm.toString(ev.topics[1]),
            '",\n',
            '          "',
            vm.toString(ev.topics[2]),
            '",\n',
            '          "',
            vm.toString(ev.topics[3]),
            '"\n',
            "        ],\n",
            '        "data": "',
            vm.toString(ev.data),
            '"\n',
            "      }\n"
        );
    }

    function _formatGoldenVectorJson(GoldenVectorInput memory v) internal view returns (string memory) {
        return string.concat(
            "    {\n",
            '      "case_id": "',
            v.caseId,
            '",\n',
            '      "description": "',
            v.description,
            '",\n',
            '      "expected_approved": ',
            _jsonBool(v.expectedApproved),
            ",\n",
            '      "expected_stage0_decision": "',
            v.expectedStage0Decision,
            '",\n',
            '      "signature_valid": ',
            _jsonBool(v.signatureValid),
            ",\n",
            '      "dependency_unavailable": ',
            _jsonBool(v.dependencyUnavailable),
            ",\n",
            '      "evidence_refs_count": ',
            vm.toString(v.evidenceRefsCount),
            ",\n",
            '      "policy_max_risk_bps": ',
            vm.toString(uint256(MAX_RISK_SCORE)),
            ",\n",
            '      "policy_min_evidence_coverage_bps": ',
            vm.toString(uint256(MIN_EVIDENCE_COVERAGE)),
            ",\n",
            '      "signing_digest": "',
            vm.toString(v.signingDigest),
            '",\n',
            '      "signature": "',
            vm.toString(v.signature),
            '",\n',
            '      "signer": "',
            vm.toLowercase(vm.toString(v.signer)),
            '",\n',
            '      "signature_scheme": "ECDSA_SECP256K1",\n',
            _formatGoldenVectorFieldsJson(v.gateAddress, v.receipt),
            '      "expected_receipt_hash": "',
            vm.toString(v.receipt.receiptHash),
            '",\n',
            _formatGoldenVectorEventJson(v.sealedEvent),
            "    }"
        );
    }

    function _verifyGoldenVectorInJson(string memory rawJson, uint256 index, GoldenVectorInput memory v) internal pure {
        string memory baseKey = string.concat(".vectors[", vm.toString(index), "]");
        assertEq(
            vm.parseJsonBytes32(rawJson, string.concat(baseKey, ".expected_receipt_hash")),
            v.receipt.receiptHash,
            "golden vector expected_receipt_hash mismatch"
        );
        assertEq(
            vm.parseJsonBytes32(rawJson, string.concat(baseKey, ".signing_digest")),
            v.signingDigest,
            "golden vector signing_digest mismatch"
        );
        assertEq(
            vm.parseJsonBytes(rawJson, string.concat(baseKey, ".signature")),
            v.signature,
            "golden vector signature mismatch"
        );
        assertEq(
            vm.parseJsonAddress(rawJson, string.concat(baseKey, ".signer")), v.signer, "golden vector signer mismatch"
        );
        assertEq(
            vm.parseJsonString(rawJson, string.concat(baseKey, ".signature_scheme")),
            "ECDSA_SECP256K1",
            "golden vector signature_scheme mismatch"
        );
    }

    /// 16. Vetores dourados canônicos de 19 campos (`contracts/golden-vectors/agi-n1-receipt-v1.json`)
    ///     cobrindo APPROVED, REJECTED_SAFETY_VETO, REJECTED_INVALID_SIGNATURE e REJECTED_INDETERMINATE,
    ///     incluindo metadados criptográficos ECDSA (`signing_digest`, `signature`, `signer`, `signature_scheme`).
    function test_golden_vectors_agi_n1_receipt_v1() public {
        vm.chainId(31_337);
        string memory goldenPath = "../golden-vectors/agi-n1-receipt-v1.json";
        bool exportVectors = vm.envOr("EXPORT_AGI_N1_GOLDEN_VECTORS", false);

        assertEq(
            AgiN1GateFacade.AgiN1ReceiptSealed.selector,
            bytes32(0x214404b533b3f99d26f68b9be33bdbffcd7972f041e24c54b878f4cdad71a31d)
        );

        address safetyDeployer = address(0xD003);
        vm.setNonce(safetyDeployer, 0);
        vm.startPrank(safetyDeployer);
        SafetyPlane goldenSafetyPlane = new SafetyPlane(policyRegistry);
        goldenSafetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agi-n1-policy-doc-v1"),
                activatedAt: 0
            })
        );
        goldenSafetyPlane.setModelAllowed(modelId, true);
        goldenSafetyPlane.setWindowConfig(3600, 100);
        goldenSafetyPlane.setSignatureVerifier(verifier);
        vm.stopPrank();

        address facadeDeployer = address(0xD001);
        vm.setNonce(facadeDeployer, 0);
        vm.startPrank(facadeDeployer);
        AgiN1GateFacade goldenFacade = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            goldenSafetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        goldenFacade.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);
        goldenFacade.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        goldenFacade.setSeamS7(seamS7);
        vm.stopPrank();

        vm.startPrank(safetyDeployer);
        goldenSafetyPlane.setAuthorizedGate(address(goldenFacade));
        goldenSafetyPlane.configureWardenTriumvirate(guardian, address(0x2002), address(0x2003));
        vm.stopPrank();

        address indetDeployer = address(0xD002);
        vm.setNonce(indetDeployer, 0);
        vm.startPrank(indetDeployer);
        AgiN1GateFacade goldenIndetFacade = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            ISafetyPlane(address(0xDEAD)),
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        goldenIndetFacade.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        vm.stopPrank();

        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        GoldenVectorInput[] memory vectors = new GoldenVectorInput[](4);

        // 1. APPROVED
        {
            AgiN1GateFacade.Proposal memory pApproved = _defaultProposal();
            bytes32 digestApproved = goldenFacade.computeSigningDigest(pApproved, ctx);
            bytes memory sigApproved = _signProposal(goldenFacade, PROPOSER_PK, pApproved, ctx);
            vm.recordLogs();
            AgiN1GateFacade.FacadeDecision memory dApproved =
                goldenFacade.evaluateProposalWithCompliance(pApproved, ctx, sigApproved);
            Vm.Log memory evApproved = _findReceiptSealedLog(vm.getRecordedLogs());
            assertTrue(dApproved.approved);
            assertEq(dApproved.receipt.decisionCode, ReasonCodes.APPROVED);
            assertEq(
                dApproved.receipt.receiptHash,
                bytes32(0x7ca8f08427d97ac3a5edfb761ee7c13b85679453f8cd3b5dacc6ed33adbc68cb)
            );
            vectors[0] = GoldenVectorInput({
                caseId: "APPROVED",
                description: "Proposta valida aprovada em G1->G4 por AgiN1GateFacade",
                expectedApproved: true,
                expectedStage0Decision: "APPROVED",
                signatureValid: true,
                dependencyUnavailable: false,
                evidenceRefsCount: pApproved.evidenceRefs.length,
                gateAddress: address(goldenFacade),
                signingDigest: digestApproved,
                signature: sigApproved,
                signer: proposer,
                receipt: dApproved.receipt,
                sealedEvent: evApproved
            });
        }

        // 2. REJECTED_SAFETY_VETO
        {
            AgiN1GateFacade.Proposal memory pVeto = _defaultProposal();
            pVeto.proposalHash = keccak256("agi-n1-proposal-veto-golden");
            pVeto.nonce = 2;
            bytes32 vetoDigest = goldenSafetyPlane.computeSignedVetoDigest(pVeto.proposalHash, ReasonCodes.SAFETY_VETO);
            (uint8 vv, bytes32 vr, bytes32 vs) = vm.sign(GUARDIAN_PK, vetoDigest);
            bytes32 vetoHash = goldenSafetyPlane.recordSignedSafetyVeto(
                pVeto.proposalHash,
                ReasonCodes.SAFETY_VETO,
                abi.encodePacked(vr, vs, vv),
                abi.encodePacked(guardian),
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            );
            assertEq(vetoHash, bytes32(0xcc9b211dddf4164101275400452308cdd168a8307edbd8f1b80ea1d7a0c76e23));

            bytes32 digestVeto = goldenFacade.computeSigningDigest(pVeto, ctx);
            bytes memory sigVeto = _signProposal(goldenFacade, PROPOSER_PK, pVeto, ctx);
            vm.recordLogs();
            AgiN1GateFacade.FacadeDecision memory dVeto =
                goldenFacade.evaluateProposalWithCompliance(pVeto, ctx, sigVeto);
            Vm.Log memory evVeto = _findReceiptSealedLog(vm.getRecordedLogs());
            assertFalse(dVeto.approved);
            assertEq(dVeto.receipt.decisionCode, ReasonCodes.SAFETY_VETO);
            assertEq(dVeto.receipt.safetyVetoHash, vetoHash);
            assertEq(
                dVeto.receipt.receiptHash, bytes32(0x2691fb6ce47a95b575baa78648af1e8e01609937ced666fa80a2c570b63e9de1)
            );
            vectors[1] = GoldenVectorInput({
                caseId: "REJECTED_SAFETY_VETO",
                description: "Proposta bloqueada por SAFETY_VETO assinado irreversivel no SafetyPlane (G2)",
                expectedApproved: false,
                expectedStage0Decision: "REJECTED_SAFETY_VETO",
                signatureValid: true,
                dependencyUnavailable: false,
                evidenceRefsCount: pVeto.evidenceRefs.length,
                gateAddress: address(goldenFacade),
                signingDigest: digestVeto,
                signature: sigVeto,
                signer: proposer,
                receipt: dVeto.receipt,
                sealedEvent: evVeto
            });
        }

        // 3. REJECTED_INVALID_SIGNATURE
        {
            AgiN1GateFacade.Proposal memory pBadSig = _defaultProposal();
            pBadSig.proposalHash = keccak256("agi-n1-proposal-bad-sig-golden");
            pBadSig.nonce = 3;
            bytes32 digestBadSig = goldenFacade.computeSigningDigest(pBadSig, ctx);
            bytes memory wrongSig = _signProposal(goldenFacade, ATTACKER_PK, pBadSig, ctx);
            vm.recordLogs();
            AgiN1GateFacade.FacadeDecision memory dBadSig =
                goldenFacade.evaluateProposalWithCompliance(pBadSig, ctx, wrongSig);
            Vm.Log memory evBadSig = _findReceiptSealedLog(vm.getRecordedLogs());
            assertFalse(dBadSig.approved);
            assertEq(dBadSig.receipt.decisionCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
            assertEq(
                dBadSig.receipt.receiptHash, bytes32(0x977d190a6b796c7c4ed1c36bc220119caa03c05be05a8e82026752ea7c07bd20)
            );
            vectors[2] = GoldenVectorInput({
                caseId: "REJECTED_INVALID_SIGNATURE",
                description: "Proposta com assinatura invalida rejeitada em G1 antes da resolucao de versao",
                expectedApproved: false,
                expectedStage0Decision: "REJECTED_INVALID_SIGNATURE",
                signatureValid: false,
                dependencyUnavailable: false,
                evidenceRefsCount: pBadSig.evidenceRefs.length,
                gateAddress: address(goldenFacade),
                signingDigest: digestBadSig,
                signature: wrongSig,
                signer: proposer,
                receipt: dBadSig.receipt,
                sealedEvent: evBadSig
            });
        }

        // 4. REJECTED_INDETERMINATE
        {
            AgiN1GateFacade.Proposal memory pIndet = _defaultProposal();
            pIndet.proposalHash = keccak256("agi-n1-proposal-indeterminate-golden");
            pIndet.nonce = 1;
            bytes32 digestIndet = goldenIndetFacade.computeSigningDigest(pIndet, ctx);
            bytes memory sigIndet = _signProposal(goldenIndetFacade, PROPOSER_PK, pIndet, ctx);
            vm.recordLogs();
            AgiN1GateFacade.FacadeDecision memory dIndet =
                goldenIndetFacade.evaluateProposalWithCompliance(pIndet, ctx, sigIndet);
            Vm.Log memory evIndet = _findReceiptSealedLog(vm.getRecordedLogs());
            assertFalse(dIndet.approved);
            assertEq(dIndet.receipt.decisionCode, ReasonCodes.REJECTED_INDETERMINATE);
            assertEq(
                dIndet.receipt.receiptHash, bytes32(0x7bc57795c642639007c21a7d49ae68675b00d2cbb60cd58e267faca44792daba)
            );
            vectors[3] = GoldenVectorInput({
                caseId: "REJECTED_INDETERMINATE",
                description: "Proposta rejeitada em modo fail-closed quando SafetyPlane nao possui bytecode",
                expectedApproved: false,
                expectedStage0Decision: "REJECTED_INDETERMINATE",
                signatureValid: true,
                dependencyUnavailable: true,
                evidenceRefsCount: pIndet.evidenceRefs.length,
                gateAddress: address(goldenIndetFacade),
                signingDigest: digestIndet,
                signature: sigIndet,
                signer: proposer,
                receipt: dIndet.receipt,
                sealedEvent: evIndet
            });
        }

        if (exportVectors) {
            string memory doc = string.concat(
                "{\n",
                '  "schema_version": "agi-n1-receipt-v1",\n',
                '  "source_contract": "contracts/agievm/src/AgiN1GateFacade.sol",\n',
                '  "source_test": "contracts/agievm/test/agi-n1/AgiN1GateFacade.t.sol",\n',
                '  "event_signature": "AgiN1ReceiptSealed(bytes32,bytes32,bytes32,bytes32,string,string,bytes32,string,uint16,uint16,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32)",\n',
                '  "event_topic0": "',
                vm.toString(AgiN1GateFacade.AgiN1ReceiptSealed.selector),
                '",\n',
                '  "deterministic_deployments": {\n',
                '    "chain_id": ',
                vm.toString(block.chainid),
                ",\n",
                '    "facade_deployer": "',
                vm.toLowercase(vm.toString(facadeDeployer)),
                '",\n',
                '    "facade_address": "',
                vm.toLowercase(vm.toString(address(goldenFacade))),
                '",\n',
                '    "indeterminate_facade_deployer": "',
                vm.toLowercase(vm.toString(indetDeployer)),
                '",\n',
                '    "indeterminate_facade_address": "',
                vm.toLowercase(vm.toString(address(goldenIndetFacade))),
                '",\n',
                '    "safety_plane_deployer": "',
                vm.toLowercase(vm.toString(safetyDeployer)),
                '",\n',
                '    "safety_plane_address": "',
                vm.toLowercase(vm.toString(address(goldenSafetyPlane))),
                '"\n',
                "  },\n",
                '  "vectors": [\n',
                _formatGoldenVectorJson(vectors[0]),
                ",\n",
                _formatGoldenVectorJson(vectors[1]),
                ",\n",
                _formatGoldenVectorJson(vectors[2]),
                ",\n",
                _formatGoldenVectorJson(vectors[3]),
                "\n  ]\n}\n"
            );
            vm.writeFile(goldenPath, doc);
        }

        string memory rawJson = vm.readFile(goldenPath);
        for (uint256 i = 0; i < vectors.length; i++) {
            _verifyGoldenVectorInJson(rawJson, i, vectors[i]);
        }
    }

    /// @notice Verifica que `AgiN1GateFacade` exige `ISeamS7` e propaga o estado terminal `G_FAIL`
    ///         tanto na ausência/falha de S7 quanto em falhas de G1-G4.
    function test_seamS7_blocksWithoutVerifierAndPropagatesGFail() public {
        AgiN1GateFacade strictFacade = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            MAX_RISK_SCORE,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        strictFacade.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);
        strictFacade.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        _approveSafetyPlaneQuorum(
            safetyPlane.RECOVERY_SET_AUTHORIZED_GATE(), keccak256(abi.encode(address(strictFacade)))
        );
        vm.prank(address(0x2002));
        safetyPlane.setAuthorizedGate(address(strictFacade));

        AgiN1GateFacade.Proposal memory p1 = _defaultProposal();
        p1.nonce = 1;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig1 = _signProposal(strictFacade, PROPOSER_PK, p1, ctx);

        // 1. Sem ISeamS7 configurado -> REJECTED_SEAM_S7_MISSING e estado terminal G_FAIL.
        AgiN1GateFacade.FacadeDecision memory dMissing = strictFacade.evaluateProposalWithCompliance(p1, ctx, sig1);
        assertFalse(dMissing.approved);
        assertEq(dMissing.reasonCode, ReasonCodes.REJECTED_SEAM_S7_MISSING);
        assertEq(strictFacade.lastTerminalState(), ReasonCodes.G_FAIL);
        assertEq(strictFacade.proposalTerminalState(p1.proposalHash), ReasonCodes.G_FAIL);

        // 2. Com ISeamS7 rejeitando -> REJECTED_SEAM_S7_FAILED e estado terminal G_FAIL.
        SeamS7Stub localS7 = new SeamS7Stub();
        localS7.setApproved(false);
        strictFacade.setSeamS7(localS7);

        AgiN1GateFacade.Proposal memory p2 = _defaultProposal();
        p2.proposalHash = keccak256("agi-n1-s7-failed");
        p2.nonce = 2;
        bytes memory sig2 = _signProposal(strictFacade, PROPOSER_PK, p2, ctx);
        AgiN1GateFacade.FacadeDecision memory dFailed = strictFacade.evaluateProposalWithCompliance(p2, ctx, sig2);
        assertFalse(dFailed.approved);
        assertEq(dFailed.reasonCode, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertEq(strictFacade.lastTerminalState(), ReasonCodes.G_FAIL);

        // 3. Com ISeamS7 aprovado -> APPROVED e digest S7 vinculado ao recibo selado.
        localS7.setApproved(true);
        AgiN1GateFacade.Proposal memory p3 = _defaultProposal();
        p3.proposalHash = keccak256("agi-n1-s7-approved");
        p3.nonce = 3;
        bytes memory sig3 = _signProposal(strictFacade, PROPOSER_PK, p3, ctx);
        AgiN1GateFacade.FacadeDecision memory dOk = strictFacade.evaluateProposalWithCompliance(p3, ctx, sig3);
        assertTrue(dOk.approved);
        assertEq(dOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(strictFacade.lastTerminalState(), ReasonCodes.APPROVED);
        assertTrue(strictFacade.receiptSeamS7Digest(dOk.receipt.receiptHash) != bytes32(0));
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "@agievm/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ISafetyPlane} from "@agievm/ISafetyPlane.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {SafetyPlane} from "@agievm/SafetyPlane.sol";
import {SeamS7Stub} from "@agievm-test/mocks/SafetyPlaneStub.sol";

/// @notice Mock de ModelRegistry que reverte para validar modo fail-closed (REJECTED_INDETERMINATE).
contract RevertingModelRegistryStage0 {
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

/// @notice Mock de SafetyPlane que reverte para validar modo fail-closed (REJECTED_INDETERMINATE).
contract RevertingSafetyPlaneStage0 is ISafetyPlane {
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

contract AgiN1Stage0Test is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant SAFETY_SIGNER_PK = 0x5AFE77;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_VERSION = "1.0.0";
    address private constant MODEL_IMPL = address(0x1001);

    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage0");
    string private constant POLICY_VERSION = "0.1.0";

    uint16 private constant POLICY_MAX_RISK = 5000;
    uint16 private constant MIN_EVIDENCE_COVERAGE = 8000;
    uint256 private constant MIN_EVIDENCE_REFS = 1;

    bytes32 private constant ACTION_READ = keccak256("READ_QUERY");
    bytes32 private constant ACTION_WRITE_ALLOWED = keccak256("WRITE_LEDGER");
    bytes32 private constant ACTION_WRITE_DENIED = keccak256("WRITE_ADMIN_OVERRIDE");

    bytes32 private constant CONTEXT_HASH = keccak256("context-stage0-001");
    bytes private constant PAYLOAD = bytes("executar consulta verificada agi-n1");
    bytes32 private constant CONSENT_SCOPE = keccak256("consent-lgpd-v1");
    bytes32 private constant PII_COMMITMENT = keccak256("pii-commitment-stage0-001");
    bytes32 private constant REGULATORY_TRAIL = keccak256("DECRETO_13135_2026_STAGE0");

    ECDSAVerifier private verifier;
    AegisPolicyRegistry private policyRegistry;
    ModelRegistry private modelRegistry;
    SafetyPlane private safetyPlane;
    AgiN1GateFacade private gate;

    bytes32 private modelId;
    address private signer;
    address private safetySigner;
    uint256 private nextNonce = 1;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetySigner = vm.addr(SAFETY_SIGNER_PK);

        verifier = new ECDSAVerifier();
        policyRegistry = new AegisPolicyRegistry();
        modelRegistry = new ModelRegistry();

        modelId = modelRegistry.registerModelVersion(
            MODEL_NAME, MODEL_VERSION, MODEL_IMPL, keccak256("agi-n1-stage0-prereg-v1")
        );
        modelRegistry.pinModelVersion(MODEL_NAME, MODEL_VERSION);

        uint256 policyVersionNum = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_READ,
            uint64(block.timestamp + 365 days),
            keccak256("agi-n1-stage0-policy-meta")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.configureWardenTriumvirate(safetySigner, address(0x2002), address(0x2003));
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersionNum,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agi-n1-stage0-policy-meta"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelId, true);
        safetyPlane.registerConsentScope(CONSENT_SCOPE, true, uint64(block.timestamp + 1 days), bytes32(0));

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

    function _validProposal(bytes32 proposalHash) internal returns (AgiN1GateFacade.Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-ref-001");

        p = AgiN1GateFacade.Proposal({
            proposalHash: proposalHash,
            modelId: modelId,
            modelName: MODEL_NAME,
            modelVersion: MODEL_VERSION,
            contextHash: CONTEXT_HASH,
            payload: PAYLOAD,
            actionType: ACTION_READ,
            riskScore: 2500,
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
            consentScope: CONSENT_SCOPE,
            piiCommitment: PII_COMMITMENT,
            regulatoryTrailHash: REGULATORY_TRAIL,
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
    ) internal view returns (bytes memory sig) {
        bytes32 digest = targetGate.computeSigningDigest(p, ctx);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _recordSignedVeto(bytes32 proposalHash) internal returns (bytes32 vetoHash) {
        bytes32 digest = safetyPlane.computeSignedVetoDigest(proposalHash, ReasonCodes.SAFETY_VETO);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SAFETY_SIGNER_PK, digest);
        vetoHash = safetyPlane.recordSignedSafetyVeto(
            proposalHash,
            ReasonCodes.SAFETY_VETO,
            abi.encodePacked(r, s, v),
            abi.encodePacked(safetySigner),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
    }

    /// 1. Assinatura adulterada rejeita no G1 com REJECTED_INVALID_SIGNATURE.
    function test_g1_invalid_signature_rejects() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-g1-invalid-sig"));
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);
        sig[0] = bytes1(uint8(sig[0]) ^ 0xFF);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertTrue(decision.receipt.receiptHash != bytes32(0));
    }

    /// 2. Veto assinado irreversível do SafetyPlane no G2 bloqueia aprovação mesmo com G1 válido.
    function test_g2_safety_veto_blocks_approval() public {
        bytes32 propHash = keccak256("prop-g2-veto");
        AgiN1GateFacade.Proposal memory p = _validProposal(propHash);
        bytes32 expectedVetoHash = _recordSignedVeto(propHash);
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertFalse(decision.receipt.safetyApproved);
        assertEq(decision.receipt.safetyReasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.safetyVetoHash, expectedVetoHash);
    }

    /// 3. Violação de política no G3 (riskScore acima do limiar da política) rejeita com REJECTED_POLICY_VIOLATION.
    function test_g3_policy_violation_rejects() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-g3-risk"));
        p.riskScore = 6500;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertTrue(decision.receipt.safetyApproved);
        assertEq(decision.receipt.riskScore, 6500);
    }

    /// 4. Lista de evidências vazia no G4 rejeita com REJECTED_INSUFFICIENT_EVIDENCE.
    function test_g4_empty_evidence_rejects() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-g4-empty"));
        p.evidenceRefs = new bytes32[](0);
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    /// 5. Dependência indisponível (ModelRegistry revertendo ou sem código) falha fechada com REJECTED_INDETERMINATE.
    function test_indeterminate_on_unavailable_dependency() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-indeterminate-reg"));
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        RevertingModelRegistryStage0 revertingRegistry = new RevertingModelRegistryStage0();
        AgiN1GateFacade gateReverting = new AgiN1GateFacade(
            verifier,
            ModelRegistry(address(revertingRegistry)),
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateReverting.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        bytes memory sigReverting = _signProposal(gateReverting, SIGNER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory decisionReverting =
            gateReverting.evaluateProposalWithCompliance(p, ctx, sigReverting);

        assertFalse(decisionReverting.approved);
        assertEq(decisionReverting.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        AgiN1GateFacade gateNoCode = new AgiN1GateFacade(
            verifier,
            ModelRegistry(address(0xDEAD)),
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateNoCode.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        bytes memory sigNoCode = _signProposal(gateNoCode, SIGNER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory decisionNoCode =
            gateNoCode.evaluateProposalWithCompliance(p, ctx, sigNoCode);

        assertFalse(decisionNoCode.approved);
        assertEq(decisionNoCode.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }

    /// 6. Recibo contém modelName, modelVersion exata (nunca alias) e pinnedModelId.
    function test_receipt_contains_model_version() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-receipt-meta"));
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertTrue(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.APPROVED);
        assertEq(decision.receipt.modelName, MODEL_NAME);
        assertEq(decision.receipt.modelVersion, MODEL_VERSION);
        assertFalse(modelRegistry.isAlias(decision.receipt.modelVersion));
        assertEq(decision.receipt.policyId, POLICY_ID);
        assertEq(decision.receipt.policyVersion, POLICY_VERSION);
        assertEq(decision.receipt.contextHash, CONTEXT_HASH);
        assertEq(decision.receipt.evidenceCoverage, 9000);
        assertEq(decision.receipt.riskScore, 2500);
        assertEq(decision.receipt.pinnedModelId, modelId);
        assertTrue(decision.receipt.receiptHash != bytes32(0));
    }

    /// 7. Recibo contém safetyVetoHash correspondente ao veto assinado irreversível do SafetyPlane.
    function test_safety_veto_hash_in_receipt() public {
        bytes32 propHash = keccak256("prop-veto-hash-check");
        AgiN1GateFacade.Proposal memory p = _validProposal(propHash);
        bytes32 expectedVetoHash = _recordSignedVeto(propHash);
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.safetyVetoHash, expectedVetoHash);
        assertTrue(safetyPlane.hasPermanentSafetyVeto(propHash));
        ISafetyPlane.SignedSafetyVeto memory signedVeto = safetyPlane.getSignedSafetyVeto(propHash);
        assertEq(signedVeto.guardian, safetySigner);
        assertTrue(signedVeto.signature.length > 0);
    }

    function test_g3_disallowed_write_action_rejects() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-g3-write-denied"));
        p.actionType = ACTION_WRITE_DENIED;
        p.isWriteAction = true;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    function test_g4_low_evidence_coverage_rejects() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-g4-low-cov"));
        p.evidenceCoverage = 7999;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    function test_g2_pii_without_consent_rejects_in_compliance_mode() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-g2-pii-no-consent"));
        AgiN1GateFacade.ComplianceContext memory ctx = AgiN1GateFacade.ComplianceContext({
            consentScope: bytes32(0),
            piiCommitment: PII_COMMITMENT,
            regulatoryTrailHash: REGULATORY_TRAIL,
            piiExposed: true,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertTrue(decision.receipt.safetyVetoHash != bytes32(0));
    }

    function test_pii_with_consent_scope_approves_in_compliance_mode() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-g2-pii-with-consent"));
        AgiN1GateFacade.ComplianceContext memory ctx = AgiN1GateFacade.ComplianceContext({
            consentScope: CONSENT_SCOPE,
            piiCommitment: PII_COMMITMENT,
            regulatoryTrailHash: REGULATORY_TRAIL,
            piiExposed: true,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });
        bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertTrue(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.APPROVED);
        assertEq(decision.receipt.consentScope, CONSENT_SCOPE);
    }

    function test_indeterminate_on_unavailable_safety_plane() public {
        AgiN1GateFacade.Proposal memory p = _validProposal(keccak256("prop-indeterminate-safety"));
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();
        RevertingSafetyPlaneStage0 revertingSafety = new RevertingSafetyPlaneStage0();
        AgiN1GateFacade gateRevertingSafety = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            revertingSafety,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gateRevertingSafety.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);

        bytes memory sig = _signProposal(gateRevertingSafety, SIGNER_PK, p, ctx);
        AgiN1GateFacade.FacadeDecision memory decision = gateRevertingSafety.evaluateProposalWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }

    function test_alias_version_rejected_by_registry_and_gate() public {
        string[16] memory aliases = [
            "latest",
            "current",
            "stable",
            "prod",
            "production",
            "default",
            "canary",
            "staging",
            "head",
            "main",
            "LATEST",
            "Prod",
            "Production",
            "CANARY",
            "Staging",
            "MAIN"
        ];

        assertTrue(modelRegistry.isAlias(""));
        assertFalse(modelRegistry.isAlias("1.0.0-canary.1"));
        assertFalse(modelRegistry.isAlias("2.0.0-staging"));
        assertFalse(modelRegistry.isAlias("main-1.0.0"));

        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        for (uint256 i = 0; i < aliases.length; i++) {
            string memory aliasVersion = aliases[i];
            assertTrue(modelRegistry.isAlias(aliasVersion));

            vm.expectRevert(abi.encodeWithSelector(ModelRegistry.InvalidModelVersion.selector, aliasVersion));
            modelRegistry.registerModelVersion(
                MODEL_NAME, aliasVersion, MODEL_IMPL, keccak256("agi-n1-stage0-prereg-alias")
            );

            AgiN1GateFacade.Proposal memory p = _validProposal(keccak256(abi.encode("prop-alias", aliasVersion)));
            p.modelVersion = aliasVersion;
            bytes memory sig = _signProposal(gate, SIGNER_PK, p, ctx);

            AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

            assertFalse(decision.approved);
            assertEq(decision.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
            assertEq(bytes(decision.receipt.modelVersion).length, 0);
        }
    }

    function test_stage0_enforces_action_budget_and_rejects_rate_limit() public {
        uint64 windowDuration = 120;
        safetyPlane.setWindowConfig(windowDuration, 10);
        safetyPlane.setModelWindowBudget(modelId, 2);
        uint256 startTs = vm.getBlockTimestamp();
        uint256 windowId = startTs / windowDuration;
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        // Rejeições em G1, G3 e G4 não consomem o orçamento do modelo.
        AgiN1GateFacade.Proposal memory pBadSig = _validProposal(keccak256("stage0-budget-g1"));
        bytes memory badSig = _signProposal(gate, SIGNER_PK, pBadSig, ctx);
        badSig[0] = bytes1(uint8(badSig[0]) ^ 0xFF);
        AgiN1GateFacade.FacadeDecision memory dBadSig = gate.evaluateProposalWithCompliance(pBadSig, ctx, badSig);
        assertFalse(dBadSig.approved);
        assertEq(dBadSig.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        AgiN1GateFacade.Proposal memory pHighRisk = _validProposal(keccak256("stage0-budget-g3"));
        pHighRisk.riskScore = POLICY_MAX_RISK + 1;
        AgiN1GateFacade.FacadeDecision memory dHighRisk =
            gate.evaluateProposalWithCompliance(pHighRisk, ctx, _signProposal(gate, SIGNER_PK, pHighRisk, ctx));
        assertFalse(dHighRisk.approved);
        assertEq(dHighRisk.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);

        AgiN1GateFacade.Proposal memory pNoEv = _validProposal(keccak256("stage0-budget-g4"));
        pNoEv.evidenceRefs = new bytes32[](0);
        AgiN1GateFacade.FacadeDecision memory dNoEv =
            gate.evaluateProposalWithCompliance(pNoEv, ctx, _signProposal(gate, SIGNER_PK, pNoEv, ctx));
        assertFalse(dNoEv.approved);
        assertEq(dNoEv.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 0);

        // Duas propostas válidas consomem integralmente a cota configurada para o modelo.
        AgiN1GateFacade.Proposal memory p1 = _validProposal(keccak256("stage0-budget-ok-1"));
        AgiN1GateFacade.FacadeDecision memory d1 =
            gate.evaluateProposalWithCompliance(p1, ctx, _signProposal(gate, SIGNER_PK, p1, ctx));
        assertTrue(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.APPROVED);
        assertTrue(gate.isReceiptSealed(d1.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 1);

        AgiN1GateFacade.Proposal memory p2 = _validProposal(keccak256("stage0-budget-ok-2"));
        AgiN1GateFacade.FacadeDecision memory d2 =
            gate.evaluateProposalWithCompliance(p2, ctx, _signProposal(gate, SIGNER_PK, p2, ctx));
        assertTrue(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.APPROVED);
        assertTrue(gate.isReceiptSealed(d2.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 2);

        // Terceira proposta na mesma janela é bloqueada com REJECTED_RATE_LIMIT e sem selar recibo.
        AgiN1GateFacade.Proposal memory p3 = _validProposal(keccak256("stage0-budget-limit-3"));
        AgiN1GateFacade.FacadeDecision memory d3 =
            gate.evaluateProposalWithCompliance(p3, ctx, _signProposal(gate, SIGNER_PK, p3, ctx));
        assertFalse(d3.approved);
        assertEq(d3.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);
        assertFalse(d3.receipt.safetyApproved);
        assertFalse(gate.isReceiptSealed(d3.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, windowId), 2);

        // Avanço para a janela seguinte volta a aprovar normalmente.
        vm.warp(startTs + windowDuration);
        uint256 nextWindowId = vm.getBlockTimestamp() / windowDuration;
        AgiN1GateFacade.Proposal memory p4 = _validProposal(keccak256("stage0-budget-next-window"));
        AgiN1GateFacade.FacadeDecision memory d4 =
            gate.evaluateProposalWithCompliance(p4, ctx, _signProposal(gate, SIGNER_PK, p4, ctx));
        assertTrue(d4.approved);
        assertEq(d4.reasonCode, ReasonCodes.APPROVED);
        assertEq(safetyPlane.windowActionCount(modelId, nextWindowId), 1);

        // Desalinhamento de authorizedGate no SafetyPlane falha de forma fechada com REJECTED_INDETERMINATE.
        safetyPlane.setAuthorizedGate(address(0xCAFE));
        AgiN1GateFacade.Proposal memory p5 = _validProposal(keccak256("stage0-budget-unauth"));
        AgiN1GateFacade.FacadeDecision memory d5 =
            gate.evaluateProposalWithCompliance(p5, ctx, _signProposal(gate, SIGNER_PK, p5, ctx));
        assertFalse(d5.approved);
        assertEq(d5.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertFalse(gate.isReceiptSealed(d5.receipt.receiptHash));
        assertEq(safetyPlane.windowActionCount(modelId, nextWindowId), 1);
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "../../src/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "../../src/AgiN1GateFacade.sol";
import {BitLlmReceiptValidator} from "../../src/BitLlmReceiptValidator.sol";
import {ECDSAVerifier} from "../../src/ECDSAVerifier.sol";
import {IBitLlmReceiptValidator} from "../../src/IBitLlmReceiptValidator.sol";
import {ISafetyPlane} from "../../src/ISafetyPlane.sol";
import {ISignatureVerifier} from "../../src/ISignatureVerifier.sol";
import {MockChatModel} from "../../src/MockChatModel.sol";
import {ModelRegistry} from "../../src/ModelRegistry.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";
import {SafetyPlane} from "../../src/SafetyPlane.sol";

/// @notice Mock de ModelRegistry que reverte para validar fallback fail-closed (REJECTED_INDETERMINATE).
contract RevertingModelRegistry {
    function resolve(bytes32) external pure returns (address) {
        revert("model-registry-unavailable");
    }
}

/// @notice Mock de SafetyPlane que reverte para validar fallback fail-closed (REJECTED_INDETERMINATE).
contract RevertingSafetyPlane is ISafetyPlane {
    function isActionAllowed(bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("safety-plane-unavailable");
    }

    function evaluateAction(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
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

    function evaluateCompliance(bytes32, bytes32, bytes32, bytes calldata, ComplianceContext calldata)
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
    bytes32 private constant MODEL_ID = keccak256("arkhe-agi-n1@0.1.0+sha256.7a9c1b");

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

    address private proposer;
    address private guardian;

    function setUp() public {
        vm.warp(1_700_000_000);

        proposer = vm.addr(PROPOSER_PK);
        guardian = vm.addr(GUARDIAN_PK);

        policyRegistry = new AegisPolicyRegistry();
        uint256 policyVer = policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:agi-n1:stage0"),
            uint64(block.timestamp + 1 days),
            keccak256("agi-n1-policy-doc-v1")
        );

        verifier = new ECDSAVerifier();

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setActivePolicy(POLICY_ID, policyVer);
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setWindowConfig(3600, 100);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.setGuardian(guardian, true);

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-agi-n1", bytes("ok"), keccak256("salt-agi-n1"));
        modelRegistry.setModel(MODEL_ID, address(mockModel));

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
        safetyPlane.setAuthorizedGate(address(facade));
    }

    function _defaultProposal() internal view returns (AgiN1GateFacade.Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-ref-001");

        p = AgiN1GateFacade.Proposal({
            proposalHash: PROPOSAL_HASH,
            modelId: MODEL_ID,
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

    function _signProposal(AgiN1GateFacade targetFacade, uint256 pk, AgiN1GateFacade.Proposal memory p)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = targetFacade.computeSigningDigest(p);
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
        bytes memory wrongSig = _signProposal(facade, ATTACKER_PK, p);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposal(p, wrongSig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertTrue(decision.receipt.receiptHash != bytes32(0));
    }

    /// 2. G2: SAFETY_VETO assinado bloqueia aprovação e é irreversível frente a setProposalVeto(hash, false).
    function test_g2_safety_veto_blocks_approval() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p);

        bytes32 vetoHash = _recordGuardianSignedVeto(p.proposalHash, ReasonCodes.SAFETY_VETO);
        assertTrue(safetyPlane.hasPermanentSafetyVeto(p.proposalHash));

        // Mutador legado onlyGuardian não pode remover um SAFETY_VETO assinado.
        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.SignedVetoIrreversible.selector, p.proposalHash));
        safetyPlane.setProposalVeto(p.proposalHash, false);

        // Outros mutadores onlyGuardian (desarmar disjuntor / despausar modelo) também não removem o veto.
        vm.prank(guardian);
        safetyPlane.setCircuitBreaker(false);
        vm.prank(guardian);
        safetyPlane.setModelPaused(p.modelId, false);
        assertTrue(safetyPlane.hasPermanentSafetyVeto(p.proposalHash));

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposal(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertFalse(decision.receipt.safetyApproved);
        assertEq(decision.receipt.safetyReasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.safetyVetoHash, vetoHash);
    }

    /// 3. G3: Violação de política (risco acima do teto ou ação de escrita não autorizada) rejeita com REJECTED_POLICY_VIOLATION.
    function test_g3_policy_violation_rejects() public {
        AgiN1GateFacade.Proposal memory pRisk = _defaultProposal();
        pRisk.riskScore = MAX_RISK_SCORE + 1;
        bytes memory sigRisk = _signProposal(facade, PROPOSER_PK, pRisk);

        AgiN1GateFacade.FacadeDecision memory dRisk = facade.evaluateProposal(pRisk, sigRisk);
        assertFalse(dRisk.approved);
        assertEq(dRisk.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertEq(dRisk.receipt.decisionCode, ReasonCodes.REJECTED_POLICY_VIOLATION);

        AgiN1GateFacade.Proposal memory pWrite = _defaultProposal();
        pWrite.proposalHash = keccak256("agi-n1-proposal-write-blocked");
        pWrite.isWriteAction = true;
        pWrite.actionType = ACTION_WRITE_BLOCKED;
        pWrite.nonce = 2;
        bytes memory sigWrite = _signProposal(facade, PROPOSER_PK, pWrite);

        AgiN1GateFacade.FacadeDecision memory dWrite = facade.evaluateProposal(pWrite, sigWrite);
        assertFalse(dWrite.approved);
        assertEq(dWrite.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    /// 4. G4: Evidências vazias ou cobertura abaixo do mínimo rejeitam com REJECTED_INSUFFICIENT_EVIDENCE.
    function test_g4_empty_evidence_rejects() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        p.evidenceRefs = new bytes32[](0);
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposal(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    /// 5. Dependências indisponíveis (revertendo ou sem bytecode) falham fechadas com REJECTED_INDETERMINATE.
    function test_indeterminate_on_unavailable_dependency() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();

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
        bytes memory sig1 = _signProposal(facadeRevRegistry, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory d1 = facadeRevRegistry.evaluateProposal(p, sig1);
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
        bytes memory sig2 = _signProposal(facadeRevSafety, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory d2 = facadeRevSafety.evaluateProposal(p, sig2);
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
        bytes memory sig3 = _signProposal(facadeRevVerifier, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory d3 = facadeRevVerifier.evaluateProposal(p, sig3);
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
        bytes memory sig4 = _signProposal(facadeNoCode, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory d4 = facadeNoCode.evaluateProposal(p, sig4);
        assertFalse(d4.approved);
        assertEq(d4.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }

    /// 6. Proposta válida aprova G1->G4 e sela recibo com `modelVersion` exata (rejeitando aliases mutáveis).
    function test_receipt_contains_model_version() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        p.isWriteAction = true;
        p.actionType = ACTION_WRITE_ALLOWED;
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposal(p, sig);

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
        bytes memory sigAlias = _signProposal(facade, PROPOSER_PK, pAlias);
        AgiN1GateFacade.FacadeDecision memory dAlias = facade.evaluateProposal(pAlias, sigAlias);
        assertFalse(dAlias.approved);
        assertEq(dAlias.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// 7. Recibo selado em caso de SAFETY_VETO preserva o `vetoHash` determinístico e assinatura no SafetyPlane.
    function test_safety_veto_hash_in_receipt() public {
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        p.proposalHash = keccak256("agi-n1-proposal-veto-receipt");
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p);

        bytes32 expectedVetoHash = _recordGuardianSignedVeto(p.proposalHash, ReasonCodes.SAFETY_VETO);

        SafetyPlane.SignedSafetyVeto memory stored = safetyPlane.getSignedSafetyVeto(p.proposalHash);
        assertTrue(stored.active);
        assertEq(stored.vetoHash, expectedVetoHash);
        assertEq(stored.guardian, guardian);
        assertEq(stored.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(stored.signature.length, 65);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposal(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.decisionCode, ReasonCodes.SAFETY_VETO);
        assertEq(decision.receipt.safetyVetoHash, expectedVetoHash);
        assertTrue(decision.receipt.receiptHash != bytes32(0));
    }

    /// 8. Heartbeat ausente, zero-TTL ou expirado no SafetyPlane faz AgiN1GateFacade retornar REJECTED_INDETERMINATE.
    function test_g2_stale_missing_and_zero_ttl_heartbeat_returns_indeterminate() public {
        address relayer = address(0xBEEF);
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p);

        safetyPlane.setHeartbeatRelayer(relayer);
        safetyPlane.setHeartbeatConfig(true, 120);

        // Ausente -> REJECTED_INDETERMINATE
        AgiN1GateFacade.FacadeDecision memory dMissing = facade.evaluateProposal(p, sig);
        assertFalse(dMissing.approved);
        assertEq(dMissing.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
        assertEq(dMissing.receipt.safetyReasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Relayer posta heartbeat -> APPROVED
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(200, uint64(block.timestamp), keccak256("agi-n1-hb-200"));
        p.nonce = 2;
        sig = _signProposal(facade, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory dFresh = facade.evaluateProposal(p, sig);
        assertTrue(dFresh.approved);
        assertEq(dFresh.reasonCode, ReasonCodes.APPROVED);

        // Zero-TTL -> REJECTED_INDETERMINATE
        safetyPlane.setHeartbeatConfig(true, 0);
        p.nonce = 3;
        sig = _signProposal(facade, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory dZero = facade.evaluateProposal(p, sig);
        assertFalse(dZero.approved);
        assertEq(dZero.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Expirado -> REJECTED_INDETERMINATE
        safetyPlane.setHeartbeatConfig(true, 120);
        uint64 warpedTs = 1_700_000_000 + 121;
        vm.warp(warpedTs);
        p.nonce = 4;
        sig = _signProposal(facade, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory dStale = facade.evaluateProposal(p, sig);
        assertFalse(dStale.approved);
        assertEq(dStale.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Novo heartbeat após unjail -> APPROVED novamente
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(210, warpedTs, keccak256("agi-n1-hb-210"));
        p.nonce = 5;
        sig = _signProposal(facade, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory dRecovered = facade.evaluateProposal(p, sig);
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
        p.pubkey = abi.encodePacked(attacker);
        bytes memory attackerSig = _signProposal(facade, ATTACKER_PK, p);

        AgiN1GateFacade.FacadeDecision memory decision = facade.evaluateProposal(p, attackerSig);
        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER);
        assertEq(decision.receipt.decisionCode, ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER);
    }

    /// 10. Mutar campos de política, evidência ou modelo após a assinatura rejeita no G1.
    function test_g1_post_signature_field_mutation_rejects() public {
        AgiN1GateFacade.Proposal memory baseProposal = _defaultProposal();
        bytes memory validSig = _signProposal(facade, PROPOSER_PK, baseProposal);

        // A. Mutar riskScore
        AgiN1GateFacade.Proposal memory mutatedRisk = _defaultProposal();
        mutatedRisk.riskScore = 1;
        AgiN1GateFacade.FacadeDecision memory dRisk = facade.evaluateProposal(mutatedRisk, validSig);
        assertFalse(dRisk.approved);
        assertEq(dRisk.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // B. Mutar isWriteAction
        AgiN1GateFacade.Proposal memory mutatedWrite = _defaultProposal();
        mutatedWrite.isWriteAction = true;
        AgiN1GateFacade.FacadeDecision memory dWrite = facade.evaluateProposal(mutatedWrite, validSig);
        assertFalse(dWrite.approved);
        assertEq(dWrite.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // C. Mutar actionType
        AgiN1GateFacade.Proposal memory mutatedAction = _defaultProposal();
        mutatedAction.actionType = ACTION_WRITE_ALLOWED;
        AgiN1GateFacade.FacadeDecision memory dAction = facade.evaluateProposal(mutatedAction, validSig);
        assertFalse(dAction.approved);
        assertEq(dAction.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // D. Mutar evidenceRefs
        AgiN1GateFacade.Proposal memory mutatedRefs = _defaultProposal();
        bytes32[] memory forgedRefs = new bytes32[](1);
        forgedRefs[0] = keccak256("forged-evidence-ref");
        mutatedRefs.evidenceRefs = forgedRefs;
        AgiN1GateFacade.FacadeDecision memory dRefs = facade.evaluateProposal(mutatedRefs, validSig);
        assertFalse(dRefs.approved);
        assertEq(dRefs.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // E. Mutar evidenceCoverage
        AgiN1GateFacade.Proposal memory mutatedCoverage = _defaultProposal();
        mutatedCoverage.evidenceCoverage = 10_000;
        AgiN1GateFacade.FacadeDecision memory dCoverage = facade.evaluateProposal(mutatedCoverage, validSig);
        assertFalse(dCoverage.approved);
        assertEq(dCoverage.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // F. Mutar modelName
        AgiN1GateFacade.Proposal memory mutatedModelName = _defaultProposal();
        mutatedModelName.modelName = "arkhe-agi-n1-tampered";
        AgiN1GateFacade.FacadeDecision memory dModelName = facade.evaluateProposal(mutatedModelName, validSig);
        assertFalse(dModelName.approved);
        assertEq(dModelName.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // G. Mutar modelVersion
        AgiN1GateFacade.Proposal memory mutatedModelVersion = _defaultProposal();
        mutatedModelVersion.modelVersion = "0.1.0+sha256.tampered";
        AgiN1GateFacade.FacadeDecision memory dModelVersion = facade.evaluateProposal(mutatedModelVersion, validSig);
        assertFalse(dModelVersion.approved);
        assertEq(dModelVersion.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Nenhuma assinatura inválida deve consumir o nonce do signatário.
        bytes32 signerKey = facade.computeSignerKey(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer));
        assertEq(facade.lastNonce(signerKey), 0);
    }

    /// 11. Reprodução de proposta com mesmo nonce (ou nonce 0 / decrescente) é rejeitada com REJECTED_REPLAY_NONCE.
    function test_g1_replay_nonce_rejects() public {
        // Nonce 0 é rejeitado antes mesmo de consumir estado.
        AgiN1GateFacade.Proposal memory pZero = _defaultProposal();
        pZero.nonce = 0;
        bytes memory sigZero = _signProposal(facade, PROPOSER_PK, pZero);
        AgiN1GateFacade.FacadeDecision memory dZero = facade.evaluateProposal(pZero, sigZero);
        assertFalse(dZero.approved);
        assertEq(dZero.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);

        // Primeira avaliação com nonce 2 é aprovada e avança lastNonce.
        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        p.nonce = 2;
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p);
        AgiN1GateFacade.FacadeDecision memory first = facade.evaluateProposal(p, sig);
        assertTrue(first.approved);
        assertEq(first.reasonCode, ReasonCodes.APPROVED);

        // Replay com o mesmo nonce 2 é rejeitado.
        AgiN1GateFacade.FacadeDecision memory replaySame = facade.evaluateProposal(p, sig);
        assertFalse(replaySame.approved);
        assertEq(replaySame.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);

        // Nonce menor (1) também é rejeitado.
        AgiN1GateFacade.Proposal memory pLower = _defaultProposal();
        pLower.nonce = 1;
        bytes memory sigLower = _signProposal(facade, PROPOSER_PK, pLower);
        AgiN1GateFacade.FacadeDecision memory replayLower = facade.evaluateProposal(pLower, sigLower);
        assertFalse(replayLower.approved);
        assertEq(replayLower.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);
    }

    /// 12. Quando (modelName, modelVersion) está registrado no ModelRegistry, valida correspondência exata de modelId e pin.
    function test_g1_registered_model_version_must_match_model_id_and_pin() public {
        modelRegistry.setGateAdapter(address(this));
        string memory versionedName = "arkhe-agi-n1-versioned";
        string memory v1 = "1.0.0+sha256.aaa111";
        string memory v2 = "1.1.0+sha256.bbb222";

        bytes32 v1Id = modelRegistry.registerAndPromote(versionedName, v1, address(mockModel));
        bytes32 v2Id = modelRegistry.registerAndPromote(versionedName, v2, address(mockModel));
        safetyPlane.setModelAllowed(v1Id, true);
        safetyPlane.setModelAllowed(v2Id, true);

        // Registrar política para v1Id e v2Id não é necessário pois activePolicy usa MODEL_ID,
        // então verificamos com uma nova política apontando para v1Id.
        uint256 v1PolicyVer = policyRegistry.registerPolicy(
            POLICY_ID,
            v1Id,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:agi-n1:versioned"),
            uint64(block.timestamp + 1 days),
            keccak256("agi-n1-policy-doc-versioned")
        );
        safetyPlane.setActivePolicy(POLICY_ID, v1PolicyVer);

        // A. Versão registrada com modelId correspondente aprova.
        AgiN1GateFacade.Proposal memory pValid = _defaultProposal();
        pValid.modelId = v1Id;
        pValid.modelName = versionedName;
        pValid.modelVersion = v1;
        pValid.nonce = 1;
        bytes memory sigValid = _signProposal(facade, PROPOSER_PK, pValid);
        AgiN1GateFacade.FacadeDecision memory dValid = facade.evaluateProposal(pValid, sigValid);
        assertTrue(dValid.approved);
        assertEq(dValid.reasonCode, ReasonCodes.APPROVED);

        // B. Versão registrada com modelId divergente (v2Id alegando v1) é rejeitada.
        AgiN1GateFacade.Proposal memory pMismatch = _defaultProposal();
        pMismatch.modelId = v2Id;
        pMismatch.modelName = versionedName;
        pMismatch.modelVersion = v1;
        pMismatch.nonce = 2;
        bytes memory sigMismatch = _signProposal(facade, PROPOSER_PK, pMismatch);
        AgiN1GateFacade.FacadeDecision memory dMismatch = facade.evaluateProposal(pMismatch, sigMismatch);
        assertFalse(dMismatch.approved);
        assertEq(dMismatch.reasonCode, ReasonCodes.REJECTED_UNKNOWN_MODEL);

        // C. Quando v1 está pinada, submeter v2 é rejeitado com REJECTED_MODEL_NOT_PINNED.
        modelRegistry.pinModelVersion(versionedName, v1);
        AgiN1GateFacade.Proposal memory pUnpinned = _defaultProposal();
        pUnpinned.modelId = v2Id;
        pUnpinned.modelName = versionedName;
        pUnpinned.modelVersion = v2;
        pUnpinned.nonce = 3;
        bytes memory sigUnpinned = _signProposal(facade, PROPOSER_PK, pUnpinned);
        AgiN1GateFacade.FacadeDecision memory dUnpinned = facade.evaluateProposal(pUnpinned, sigUnpinned);
        assertFalse(dUnpinned.approved);
        assertEq(dUnpinned.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_PINNED);
    }

    function _emptyCompliance() internal pure returns (AgiN1GateFacade.ComplianceContext memory c) {
        return c;
    }

    function _buildSignedBitLlmReceipt(
        BitLlmReceiptValidator bitLlmValidator,
        bytes32 proposalHash,
        bytes32 modelId,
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
        bytes32 digest = bitLlmValidator.computeReceiptDigest(
            proposalHash,
            modelId,
            weightsClaim,
            responseSha,
            promptTokens,
            completionTokens,
            accountedTokens,
            clientSigner,
            serverSigner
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
            serverSig: abi.encodePacked(sr, ss, sv)
        });
    }

    /// 13. BitLLM Fase 0 (G4): recibo válido passa por G4 (mesmo sem evidenceRefs extras) e sela o recibo.
    function test_g4_bitllm_valid_receipt_approves_and_seals() public {
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        bytes32 canonicalWeights = sha256("bitllm-weights-arkhe-agi-n1-v0.1.0");
        modelRegistry.bindModelWeightsHash(MODEL_ID, canonicalWeights);
        facade.setBitLlmReceiptValidator(bitLlmValidator);

        AgiN1GateFacade.Proposal memory p = _defaultProposal();
        p.evidenceRefs = new bytes32[](0);
        p.nonce = 1;
        bytes memory sig = _signProposal(facade, PROPOSER_PK, p);

        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory receipt = _buildSignedBitLlmReceipt(
            bitLlmValidator,
            p.proposalHash,
            MODEL_ID,
            canonicalWeights,
            bytes("resposta bitllm verificada na camada g4"),
            100,
            37,
            0xC11E17,
            0x5E20E2
        );
        assertEq(receipt.accountedTokens, 62); // 100 / 4 + 37 = 62

        (AgiN1GateFacade.FacadeDecision memory decision,,,) =
            facade.evaluateWithBitLlmReceipt(p, _emptyCompliance(), sig, receipt, false, false, bytes32(0));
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
        modelRegistry.bindModelWeightsHash(MODEL_ID, canonicalWeights);
        facade.setBitLlmReceiptValidator(bitLlmValidator);

        uint256 nonce = 1;

        // A. client_sig inválida
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, MODEL_ID, canonicalWeights, bytes("resp-a"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.clientSig[0] = bytes1(uint8(r.clientSig[0]) ^ 0xFF);
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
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
                bitLlmValidator, p.proposalHash, MODEL_ID, canonicalWeights, bytes("resp-b"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.serverSig[0] = bytes1(uint8(r.serverSig[0]) ^ 0xAA);
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        }

        // C. Assinatura high-s maleada no cliente (deve falhar na checagem explícita low-s)
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, MODEL_ID, canonicalWeights, bytes("resp-c"), 40, 12, 0xC11E17, 0x5E20E2
            );
            bytes32 origR;
            bytes32 origS;
            uint8 origV;
            bytes memory origSig = r.clientSig;
            assembly {
                origR := mload(add(origSig, 32))
                origS := mload(add(origSig, 64))
                origV := byte(0, mload(add(origSig, 96)))
            }
            bytes32 highS = bytes32(secp256k1N - uint256(origS));
            uint8 flippedV = origV == 27 ? 28 : 27;
            r.clientSig = abi.encodePacked(origR, highS, flippedV);
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        }

        // D. SHA-256(response_bytes) adulterado
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, MODEL_ID, canonicalWeights, bytes("resp-d"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.responseBytes = bytes("resp-d-adulterada");
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        }

        // E. Fórmula de contabilização de tokens inconsistente (prompt_tokens / 4 + completion_tokens)
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = nonce++;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator, p.proposalHash, MODEL_ID, canonicalWeights, bytes("resp-e"), 40, 12, 0xC11E17, 0x5E20E2
            );
            r.accountedTokens = 23; // Esperado 40 / 4 + 12 = 22
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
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

        // A. Validador não configurado na fachada -> fail-closed REJECTED_INDETERMINATE
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = 1;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator,
                p.proposalHash,
                MODEL_ID,
                canonicalWeights,
                bytes("resp-no-val"),
                16,
                4,
                0xC11E17,
                0x5E20E2
            );
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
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
                MODEL_ID,
                canonicalWeights,
                bytes("resp-unreg"),
                16,
                4,
                0xC11E17,
                0x5E20E2
            );
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH);
        }

        // C. Modelo registrado com canonicalWeights, mas peer anuncia claimedWrongWeights -> REJECTED_MODEL_WEIGHTS_MISMATCH
        modelRegistry.bindModelWeightsHash(MODEL_ID, canonicalWeights);
        {
            AgiN1GateFacade.Proposal memory p = _defaultProposal();
            p.nonce = 3;
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory r = _buildSignedBitLlmReceipt(
                bitLlmValidator,
                p.proposalHash,
                MODEL_ID,
                claimedWrongWeights,
                bytes("resp-mismatch"),
                16,
                4,
                0xC11E17,
                0x5E20E2
            );
            (AgiN1GateFacade.FacadeDecision memory d,,,) = facade.evaluateWithBitLlmReceipt(
                p, _emptyCompliance(), _signProposal(facade, PROPOSER_PK, p), r, false, false, bytes32(0)
            );
            assertFalse(d.approved);
            assertEq(d.reasonCode, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH);
            assertFalse(facade.isReceiptSealed(d.receipt.receiptHash));
        }
    }

    /// 16. Vetores dourados canônicos de 19 campos (`contracts/golden-vectors/agi-n1-receipt-v1.json`)
    ///     cobrindo APPROVED, REJECTED_SAFETY_VETO, REJECTED_INVALID_SIGNATURE e REJECTED_INDETERMINATE.
    function test_golden_vectors_agi_n1_receipt_v1() public {
        vm.chainId(31_337);

        assertEq(
            AgiN1GateFacade.AgiN1ReceiptSealed.selector,
            bytes32(0x214404b533b3f99d26f68b9be33bdbffcd7972f041e24c54b878f4cdad71a31d)
        );

        address safetyDeployer = address(0xD003);
        vm.setNonce(safetyDeployer, 0);
        vm.startPrank(safetyDeployer);
        SafetyPlane goldenSafetyPlane = new SafetyPlane(policyRegistry);
        goldenSafetyPlane.setActivePolicy(POLICY_ID, 1);
        goldenSafetyPlane.setModelAllowed(MODEL_ID, true);
        goldenSafetyPlane.setWindowConfig(3600, 100);
        goldenSafetyPlane.setSignatureVerifier(verifier);
        goldenSafetyPlane.setGuardian(guardian, true);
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
        vm.stopPrank();

        vm.prank(safetyDeployer);
        goldenSafetyPlane.setAuthorizedGate(address(goldenFacade));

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

        // 1. APPROVED
        {
            AgiN1GateFacade.Proposal memory pApproved = _defaultProposal();
            bytes memory sigApproved = _signProposal(goldenFacade, PROPOSER_PK, pApproved);
            AgiN1GateFacade.FacadeDecision memory dApproved = goldenFacade.evaluateProposal(pApproved, sigApproved);
            assertTrue(dApproved.approved);
            assertEq(dApproved.receipt.decisionCode, ReasonCodes.APPROVED);
            assertEq(
                dApproved.receipt.receiptHash,
                bytes32(0x346f2befc733c7f6f75adbc26dacad17238c0eb58bcd49cc1f1f10fab3612061)
            );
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

            bytes memory sigVeto = _signProposal(goldenFacade, PROPOSER_PK, pVeto);
            AgiN1GateFacade.FacadeDecision memory dVeto = goldenFacade.evaluateProposal(pVeto, sigVeto);
            assertFalse(dVeto.approved);
            assertEq(dVeto.receipt.decisionCode, ReasonCodes.SAFETY_VETO);
            assertEq(dVeto.receipt.safetyVetoHash, vetoHash);
            assertEq(
                dVeto.receipt.receiptHash, bytes32(0x3ae10c5317e6ab75ea3d3a27082c4ac81e7df1d52d2b57fb3f591f521f024d05)
            );
        }

        // 3. REJECTED_INVALID_SIGNATURE
        {
            AgiN1GateFacade.Proposal memory pBadSig = _defaultProposal();
            pBadSig.proposalHash = keccak256("agi-n1-proposal-bad-sig-golden");
            pBadSig.nonce = 3;
            bytes memory wrongSig = _signProposal(goldenFacade, ATTACKER_PK, pBadSig);
            AgiN1GateFacade.FacadeDecision memory dBadSig = goldenFacade.evaluateProposal(pBadSig, wrongSig);
            assertFalse(dBadSig.approved);
            assertEq(dBadSig.receipt.decisionCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
            assertEq(
                dBadSig.receipt.receiptHash, bytes32(0xfbeaaf373b4775de300d4b1a726ca392b611b5d1915fe589978d2f32ee0af764)
            );
        }

        // 4. REJECTED_INDETERMINATE
        {
            AgiN1GateFacade.Proposal memory pIndet = _defaultProposal();
            pIndet.proposalHash = keccak256("agi-n1-proposal-indeterminate-golden");
            pIndet.nonce = 1;
            bytes memory sigIndet = _signProposal(goldenIndetFacade, PROPOSER_PK, pIndet);
            AgiN1GateFacade.FacadeDecision memory dIndet = goldenIndetFacade.evaluateProposal(pIndet, sigIndet);
            assertFalse(dIndet.approved);
            assertEq(dIndet.receipt.decisionCode, ReasonCodes.REJECTED_INDETERMINATE);
            assertEq(
                dIndet.receipt.receiptHash, bytes32(0x35e4579e8bff5087f82d23fde35ea8effbd0ea8730422c2abb62ce53c9d96978)
            );
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "../../src/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "../../src/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "../../src/ECDSAVerifier.sol";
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
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
    }

    function _signProposal(AgiN1GateFacade targetFacade, uint256 pk, AgiN1GateFacade.Proposal memory p)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = targetFacade.computeSigningDigest(p.proposalHash, p.modelId, p.contextHash, p.payload);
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
        AgiN1GateFacade.FacadeDecision memory dFresh = facade.evaluateProposal(p, sig);
        assertTrue(dFresh.approved);
        assertEq(dFresh.reasonCode, ReasonCodes.APPROVED);

        // Zero-TTL -> REJECTED_INDETERMINATE
        safetyPlane.setHeartbeatConfig(true, 0);
        AgiN1GateFacade.FacadeDecision memory dZero = facade.evaluateProposal(p, sig);
        assertFalse(dZero.approved);
        assertEq(dZero.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Expirado -> REJECTED_INDETERMINATE
        safetyPlane.setHeartbeatConfig(true, 120);
        uint64 warpedTs = 1_700_000_000 + 121;
        vm.warp(warpedTs);
        AgiN1GateFacade.FacadeDecision memory dStale = facade.evaluateProposal(p, sig);
        assertFalse(dStale.approved);
        assertEq(dStale.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Novo heartbeat após unjail -> APPROVED novamente
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(210, warpedTs, keccak256("agi-n1-hb-210"));
        AgiN1GateFacade.FacadeDecision memory dRecovered = facade.evaluateProposal(p, sig);
        assertTrue(dRecovered.approved);
        assertEq(dRecovered.reasonCode, ReasonCodes.APPROVED);
    }
}

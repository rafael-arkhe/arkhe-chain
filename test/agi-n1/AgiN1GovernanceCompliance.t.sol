// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "@agievm/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {BitLlmReceiptValidator} from "@agievm/BitLlmReceiptValidator.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {IBitLlmReceiptValidator} from "@agievm/IBitLlmReceiptValidator.sol";
import {IWormGraphN1Anchor} from "@agievm/IWormGraphN1Anchor.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {ISafetyPlane} from "@agievm/ISafetyPlane.sol";
import {SafetyPlane} from "@agievm/SafetyPlane.sol";
import {WormGraphReceiptAnchor} from "@agievm/WormGraphReceiptAnchor.sol";
import {SeamS7Stub} from "@agievm-test/mocks/SafetyPlaneStub.sol";
import {HumanDecisionRecord} from "@agi-n1/AgiN1Types.sol";
import {WormGraphN1Anchor} from "@agi-n1/WormGraphN1Anchor.sol";

/// @title AgiN1GovernanceComplianceTest
/// @notice Suíte Foundry para governança N1 (pin/promote/resolve no ModelRegistry), guarda de PII fail-closed,
///         consent_scope, conformidade M6 (LGPD + Decreto 13.135/2026) no SafetyPlane/AgiN1GateFacade e
///         ancoragem WormGraph N1 + HumanDecision.
contract AgiN1GovernanceComplianceTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant SAFETY_SIGNER_PK = 0x5AFE77;
    uint256 private constant ATTENDANT_PK = 0xB0B001;

    string private constant MODEL_NAME = "arkhe-copilot-n1";
    string private constant MODEL_V1 = "1.1.0";
    string private constant MODEL_V2 = "1.2.0";
    address private constant MODEL_V1_ADDR = address(0x2001);
    address private constant MODEL_V2_ADDR = address(0x2002);

    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-m6");
    string private constant POLICY_VERSION = "1.0.0-m6";

    bytes32 private constant ACTION_DRAFT = keccak256("DRAFT_ASSIST");
    bytes32 private constant CONTEXT_HASH = keccak256("context-n1-compliance-001");
    bytes private constant PAYLOAD = bytes("sugestao sanitizada de atendimento sob supervisao humana");
    bytes32 private constant CONSENT_SCOPE_ACTIVE = keccak256("consent-lgpd-atendimento-v1");
    bytes32 private constant CONSENT_SCOPE_PROHIBITED = keccak256("consent-pii-proibido-v1");
    bytes32 private constant PII_COMMITMENT = keccak256("salted-blake3-sanitized-pii-001");
    bytes32 private constant DECREE_13135_TRAIL = keccak256("LGPD_13709_2018::DECRETO_13135_2026::DPO_REVIEW_2026_01");
    bytes32 private constant HUMAN_DECISION_APPROVED = keccak256("APPROVED_BY_HUMAN");
    bytes32 private constant FINAL_ACTION_HASH = keccak256("final-action-executed-by-human-001");

    ECDSAVerifier private verifier;
    AegisPolicyRegistry private policyRegistry;
    ModelRegistry private modelRegistry;
    SafetyPlane private safetyPlane;
    AgiN1GateFacade private gate;
    SeamS7Stub private seamS7;
    WormGraphReceiptAnchor private baseAnchor;
    WormGraphN1Anchor private n1Anchor;

    bytes32 private modelV1Id;
    bytes32 private modelV2Id;
    address private signer;
    address private safetySigner;
    address private attendant;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetySigner = vm.addr(SAFETY_SIGNER_PK);
        attendant = vm.addr(ATTENDANT_PK);

        verifier = new ECDSAVerifier();
        policyRegistry = new AegisPolicyRegistry();
        modelRegistry = new ModelRegistry();

        modelRegistry.setRequirePinBeforePromote(true);
        modelV1Id = modelRegistry.registerModelVersion(
            MODEL_NAME, MODEL_V1, MODEL_V1_ADDR, keccak256("agi-n1-governance-prereg-v1")
        );
        modelV2Id = modelRegistry.registerModelVersion(
            MODEL_NAME, MODEL_V2, MODEL_V2_ADDR, keccak256("agi-n1-governance-prereg-v2")
        );
        modelRegistry.setGateAdapter(address(0x6A7E));
        modelRegistry.pinModelVersion(MODEL_NAME, MODEL_V1);
        vm.prank(address(0x6A7E));
        modelRegistry.promote(MODEL_NAME, MODEL_V1);

        uint256 policyVersionNum = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_DRAFT,
            uint64(block.timestamp + 365 days),
            keccak256("agi-n1-m6-policy")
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
                policyBundleHash: keccak256("agi-n1-m6-policy"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelV1Id, true);
        safetyPlane.setModelAllowed(modelV2Id, true);
        safetyPlane.setStrictConsentRegistry(true);
        safetyPlane.registerConsentScope(CONSENT_SCOPE_ACTIVE, true, uint64(block.timestamp + 1 days), bytes32(0));
        safetyPlane.registerConsentScope(CONSENT_SCOPE_PROHIBITED, true, uint64(block.timestamp + 1 days), bytes32(0));
        safetyPlane.setProhibitedPiiScope(CONSENT_SCOPE_PROHIBITED, true);
        safetyPlane.setAuthorizedAttendant(attendant, true);

        gate = new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, POLICY_ID, POLICY_VERSION, 5000, 8000, 1);
        seamS7 = new SeamS7Stub();
        gate.setSeamS7(seamS7);
        safetyPlane.setAuthorizedGate(address(gate));
        gate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);

        baseAnchor = new WormGraphReceiptAnchor(address(0));
        n1Anchor = new WormGraphN1Anchor(baseAnchor, verifier, safetyPlane, gate);
        baseAnchor.setActionGate(address(n1Anchor));
        gate.setWormGraphN1Anchor(n1Anchor);
    }

    uint256 private nextNonce = 1;

    function _baseProposal(bytes32 proposalHash) internal returns (AgiN1GateFacade.Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-doc-m6-001");
        p = AgiN1GateFacade.Proposal({
            proposalHash: proposalHash,
            modelId: modelV1Id,
            modelName: MODEL_NAME,
            modelVersion: MODEL_V1,
            contextHash: CONTEXT_HASH,
            payload: PAYLOAD,
            actionType: ACTION_DRAFT,
            riskScore: 2000,
            isWriteAction: false,
            evidenceRefs: refs,
            evidenceCoverage: 9200,
            pubkey: abi.encodePacked(signer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            nonce: nextNonce++
        });
    }

    function _validCompliance() internal pure returns (AgiN1GateFacade.ComplianceContext memory) {
        return AgiN1GateFacade.ComplianceContext({
            consentScope: CONSENT_SCOPE_ACTIVE,
            piiCommitment: PII_COMMITMENT,
            regulatoryTrailHash: DECREE_13135_TRAIL,
            piiExposed: true,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });
    }

    function _signProposal(AgiN1GateFacade.Proposal memory p, AgiN1GateFacade.ComplianceContext memory ctx)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = gate.computeSigningDigest(p, ctx);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signHumanDecision(bytes32 receiptHash, bytes32 decisionKind, bytes32 finalActionHash, uint32 handleTimeMs)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest =
            n1Anchor.computeHumanDecisionDigest(receiptHash, attendant, decisionKind, finalActionHash, handleTimeMs);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ATTENDANT_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    /// 1. Ciclo de vida pin -> promote -> resolve impede promoção sem pin e bloqueia versão divergente.
    function test_model_registry_pin_promote_resolve_lifecycle() public {
        vm.prank(address(0x6A7E));
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelVersionNotPinned.selector, MODEL_NAME, MODEL_V2));
        modelRegistry.promote(MODEL_NAME, MODEL_V2);

        // Enquanto v1 está fixada, resolveVersion(v2) retorna endereço zero (fail-closed contra drift).
        (address v2Addr,,) = modelRegistry.resolveVersion(MODEL_NAME, MODEL_V2);
        assertEq(v2Addr, address(0));

        // resolveVersion(v1) retorna endereço exato da versão fixada.
        (address v1Addr, string memory exactV1, bool pinnedV1) = modelRegistry.resolveVersion(MODEL_NAME, MODEL_V1);
        assertEq(v1Addr, MODEL_V1_ADDR);
        assertEq(exactV1, MODEL_V1);
        assertTrue(pinnedV1);
        assertTrue(modelRegistry.isPinned(MODEL_NAME, MODEL_V1));
        assertEq(modelRegistry.pinnedVersion(MODEL_NAME), MODEL_V1);

        // Fixar v2 e promover atualiza o pin de forma atômica.
        modelRegistry.pinModelVersion(MODEL_NAME, MODEL_V2);
        vm.prank(address(0x6A7E));
        modelRegistry.promote(MODEL_NAME, MODEL_V2);
        assertFalse(modelRegistry.isPinned(MODEL_NAME, MODEL_V1));
        assertTrue(modelRegistry.isPinned(MODEL_NAME, MODEL_V2));
        (address v2AddrAfter, string memory exactV2, bool pinnedV2) = modelRegistry.resolveVersion(MODEL_NAME, MODEL_V2);
        assertEq(v2AddrAfter, MODEL_V2_ADDR);
        assertEq(exactV2, MODEL_V2);
        assertTrue(pinnedV2);
    }

    /// 2. Recibo único N1 carrega vínculo imutável a consentScope, piiCommitment, Decreto 13.135/2026 e pinnedModelId.
    function test_unified_n1_receipt_binds_consent_pii_decree_and_pinned_model() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-unified-001"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);

        assertTrue(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.APPROVED);
        assertEq(decision.receipt.consentScope, CONSENT_SCOPE_ACTIVE);
        assertEq(decision.receipt.piiCommitment, PII_COMMITMENT);
        assertEq(decision.receipt.regulatoryTrailHash, DECREE_13135_TRAIL);
        assertEq(decision.receipt.pinnedModelId, modelV1Id);
    }

    /// 3. PII proibido dispara rejeição M6 fail-closed e nunca pode gerar HumanDecision.
    function test_prohibited_pii_triggers_safety_veto_and_blocks_human_decision() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-prohibited-pii"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        ctx.consentScope = CONSENT_SCOPE_PROHIBITED;
        bytes memory sig = _signProposal(p, ctx);

        (AgiN1GateFacade.FacadeDecision memory decision, uint64 propSeq, bytes32 parentHash, bytes32 propMmrRoot) =
            gate.evaluateAndAnchorWithCompliance(p, ctx, sig, keccak256("chat-seed-vetoed"));

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertFalse(decision.receipt.safetyApproved);
        assertEq(propSeq, 0);
        assertEq(parentHash, bytes32(0));
        assertEq(propMmrRoot, bytes32(0));
        assertEq(baseAnchor.sequence(), 0);

        vm.prank(address(gate));
        vm.expectRevert(WormGraphN1Anchor.ReceiptNotApproved.selector);
        n1Anchor.anchorProposalReceipt(decision.receipt, keccak256("chat-seed-vetoed"));

        bytes memory humanSig =
            _signHumanDecision(decision.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 42_000);
        vm.expectRevert(
            abi.encodeWithSelector(WormGraphN1Anchor.ProposalNotAnchored.selector, decision.receipt.receiptHash)
        );
        n1Anchor.recordHumanDecision(
            decision.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 42_000, humanSig
        );
        assertFalse(n1Anchor.hasHumanDecision(decision.receipt.receiptHash));
    }

    /// 4. Consentimento revogado dispara rejeição fail-closed e impede geração de HumanDecision.
    function test_revoked_consent_triggers_safety_veto_and_blocks_human_decision() public {
        safetyPlane.revokeConsentScope(CONSENT_SCOPE_ACTIVE);
        assertFalse(safetyPlane.isConsentScopeActive(CONSENT_SCOPE_ACTIVE));

        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-revoked-consent"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p, ctx);

        (AgiN1GateFacade.FacadeDecision memory decision, uint64 propSeq, bytes32 parentHash, bytes32 propMmrRoot) =
            gate.evaluateAndAnchorWithCompliance(p, ctx, sig, keccak256("chat-seed-revoked"));

        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(propSeq, 0);
        assertEq(parentHash, bytes32(0));
        assertEq(propMmrRoot, bytes32(0));
        assertEq(baseAnchor.sequence(), 0);

        vm.prank(address(gate));
        vm.expectRevert(WormGraphN1Anchor.ReceiptNotApproved.selector);
        n1Anchor.anchorProposalReceipt(decision.receipt, keccak256("chat-seed-revoked"));
    }

    /// 5. PII não sanitizado ou falta de supervisão humana (Decreto 13.135/2026) dispara veto M6.
    function test_unsanitized_pii_or_missing_decree_13135_oversight_vetoes() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-unsanitized"));

        AgiN1GateFacade.ComplianceContext memory unsanitized = _validCompliance();
        unsanitized.piiSanitized = false;
        unsanitized.lgpdAnonymizationOpinion = true; // Nunca dispensa sanitização.
        bytes memory sig = _signProposal(p, unsanitized);
        AgiN1GateFacade.FacadeDecision memory d1 = gate.evaluateProposalWithCompliance(p, unsanitized, sig);
        assertFalse(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);

        AgiN1GateFacade.Proposal memory pNoOversight = _baseProposal(keccak256("m6-prop-no-oversight"));
        AgiN1GateFacade.ComplianceContext memory noOversight = _validCompliance();
        noOversight.decree13135HumanOversight = false;
        AgiN1GateFacade.FacadeDecision memory d2 =
            gate.evaluateProposalWithCompliance(pNoOversight, noOversight, _signProposal(pNoOversight, noOversight));
        assertFalse(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
    }

    /// 6. Consentimento expirado falha fechado com REJECTED_COMPLIANCE_VIOLATION.
    function test_expired_consent_scope_vetoes() public {
        vm.warp(vm.getBlockTimestamp() + 2 days);
        assertFalse(safetyPlane.isConsentScopeActive(CONSENT_SCOPE_ACTIVE));

        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-expired-consent"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
    }

    /// 7. Ancoragem completa WormGraph N1 (exclusivamente via AgiN1GateFacade) + registro de HumanDecision.
    function test_wormgraph_n1_anchor_and_human_decision_flow() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-anchor-ok"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p, ctx);

        (AgiN1GateFacade.FacadeDecision memory decision, uint64 propSeq, bytes32 parentHash, bytes32 propMmrRoot) =
            gate.evaluateAndAnchorWithCompliance(p, ctx, sig, keccak256("chat-seed-ok-001"));
        assertTrue(decision.approved);
        assertEq(propSeq, 1);
        assertEq(parentHash, bytes32(0));
        assertTrue(propMmrRoot != bytes32(0));

        WormGraphN1Anchor.N1AnchoredProposal memory anchored =
            n1Anchor.getAnchoredProposal(decision.receipt.receiptHash);
        assertTrue(anchored.anchored);
        assertEq(anchored.consentScope, CONSENT_SCOPE_ACTIVE);
        assertEq(anchored.piiCommitment, PII_COMMITMENT);
        assertEq(anchored.regulatoryTrailHash, DECREE_13135_TRAIL);
        assertEq(anchored.modelVersion, MODEL_V1);

        bytes memory humanSig =
            _signHumanDecision(decision.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 54_000);
        HumanDecisionRecord memory hd = n1Anchor.recordHumanDecision(
            decision.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 54_000, humanSig
        );

        assertTrue(n1Anchor.hasHumanDecision(decision.receipt.receiptHash));
        assertEq(hd.receipt_hash, decision.receipt.receiptHash);
        assertEq(hd.attendant, attendant);
        assertEq(hd.handle_time_ms, 54_000);
        assertEq(hd.sequence, 2);
        assertTrue(hd.mmr_root != propMmrRoot);
    }

    /// 8. Apenas o AgiN1GateFacade autorizado (`onlyGate`) pode ancorar recibos no WormGraphN1Anchor.
    function test_only_gate_can_anchor_proposal_receipt() public {
        // Construtor rejeita gateFacade == address(0).
        vm.expectRevert(WormGraphN1Anchor.ZeroAddress.selector);
        new WormGraphN1Anchor(baseAnchor, verifier, safetyPlane, AgiN1GateFacade(address(0)));

        // Vínculo administrativo único no AgiN1GateFacade: rejeita reconfiguração e chamador não-admin.
        vm.expectRevert(AgiN1GateFacade.WormGraphN1AnchorAlreadySet.selector);
        gate.setWormGraphN1Anchor(n1Anchor);

        address attacker = address(0xBAD001);
        vm.prank(attacker);
        vm.expectRevert(AgiN1GateFacade.Unauthorized.selector);
        gate.setWormGraphN1Anchor(n1Anchor);

        // Fachada sem anchor configurado rejeita zero address e evaluateAndAnchorWithCompliance.
        AgiN1GateFacade freshGate =
            new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, POLICY_ID, POLICY_VERSION, 5000, 8000, 1);
        vm.expectRevert(AgiN1GateFacade.ZeroAddress.selector);
        freshGate.setWormGraphN1Anchor(IWormGraphN1Anchor(address(0)));

        AgiN1GateFacade.Proposal memory pUnbound = _baseProposal(keccak256("m6-prop-unbound"));
        AgiN1GateFacade.ComplianceContext memory ctxUnbound = _validCompliance();
        bytes memory sigUnbound = _signProposal(pUnbound, ctxUnbound);
        vm.expectRevert(AgiN1GateFacade.WormGraphN1AnchorNotSet.selector);
        freshGate.evaluateAndAnchorWithCompliance(pUnbound, ctxUnbound, sigUnbound, keccak256("chat-seed-unbound"));

        // Recibo forjado arbitrário com decisionCode == APPROVED e safetyApproved == true.
        AgiN1GateFacade.SealedReceipt memory forged = AgiN1GateFacade.SealedReceipt({
            proposalHash: keccak256("forged-proposal"),
            modelId: modelV1Id,
            modelName: MODEL_NAME,
            modelVersion: MODEL_V1,
            policyId: POLICY_ID,
            policyVersion: POLICY_VERSION,
            contextHash: CONTEXT_HASH,
            evidenceCoverage: 10_000,
            riskScore: 0,
            safetyApproved: true,
            safetyReasonCode: ReasonCodes.APPROVED,
            safetyVetoHash: bytes32(0),
            decisionCode: ReasonCodes.APPROVED,
            receiptHash: keccak256("forged-receipt-hash"),
            consentScope: CONSENT_SCOPE_ACTIVE,
            piiCommitment: PII_COMMITMENT,
            regulatoryTrailHash: DECREE_13135_TRAIL,
            pinnedModelId: modelV1Id
        });

        // Chamada externa direta pelo admin (address(this)) reverte com Unauthorized().
        vm.expectRevert(WormGraphN1Anchor.Unauthorized.selector);
        n1Anchor.anchorProposalReceipt(forged, keccak256("chat-seed-forged-admin"));

        // Chamada externa direta por atacante reverte com Unauthorized().
        vm.prank(attacker);
        vm.expectRevert(WormGraphN1Anchor.Unauthorized.selector);
        n1Anchor.anchorProposalReceipt(forged, keccak256("chat-seed-forged-attacker"));

        // Nenhuma folha foi gravada no WormGraphReceiptAnchor nem registrada no WormGraphN1Anchor.
        assertEq(baseAnchor.sequence(), 0);
        assertEq(baseAnchor.mmrRoot(), bytes32(0));
        assertFalse(n1Anchor.getAnchoredProposal(forged.receiptHash).anchored);
    }

    /// 9. Recibo forjado fora do gate, recibo rejeitado e metadados adulterados são bloqueados fail-closed.
    function test_forged_receipt_without_gate_is_rejected_by_wormgraph_n1_anchor() public {
        bytes32 forgedHash = keccak256("forged-receipt-without-gate");
        AgiN1GateFacade.SealedReceipt memory forged = AgiN1GateFacade.SealedReceipt({
            proposalHash: keccak256("forged-proposal"),
            modelId: modelV1Id,
            modelName: MODEL_NAME,
            modelVersion: MODEL_V1,
            policyId: POLICY_ID,
            policyVersion: POLICY_VERSION,
            contextHash: CONTEXT_HASH,
            evidenceCoverage: 9200,
            riskScore: 1000,
            safetyApproved: true,
            safetyReasonCode: ReasonCodes.APPROVED,
            safetyVetoHash: bytes32(0),
            decisionCode: ReasonCodes.APPROVED,
            receiptHash: forgedHash,
            consentScope: CONSENT_SCOPE_ACTIVE,
            piiCommitment: PII_COMMITMENT,
            regulatoryTrailHash: DECREE_13135_TRAIL,
            pinnedModelId: modelV1Id
        });

        // Mesmo invocando como gateFacade, recibo não selado on-chain reverte com ReceiptNotSealedByGate.
        assertFalse(gate.isReceiptSealed(forgedHash));
        vm.prank(address(gate));
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.ReceiptNotSealedByGate.selector, forgedHash));
        n1Anchor.anchorProposalReceipt(forged, keccak256("chat-seed-forged"));
        assertFalse(n1Anchor.getAnchoredProposal(forgedHash).anchored);

        bytes memory forgedHumanSig = _signHumanDecision(forgedHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 12_000);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.ProposalNotAnchored.selector, forgedHash));
        n1Anchor.recordHumanDecision(
            forgedHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 12_000, forgedHumanSig
        );

        // Recibo rejeitado pelo gate nunca entra em isReceiptSealed.
        AgiN1GateFacade.Proposal memory pRejected = _baseProposal(keccak256("m6-prop-rejected-not-sealed"));
        AgiN1GateFacade.ComplianceContext memory ctxRejected = _validCompliance();
        ctxRejected.consentScope = CONSENT_SCOPE_PROHIBITED;
        AgiN1GateFacade.FacadeDecision memory dRejected =
            gate.evaluateProposalWithCompliance(pRejected, ctxRejected, _signProposal(pRejected, ctxRejected));
        assertFalse(dRejected.approved);
        assertFalse(gate.isReceiptSealed(dRejected.receipt.receiptHash));

        // Recibo aprovado pelo gate mas com metadados adulterados em calldata reverte com ReceiptMetadataMismatch.
        AgiN1GateFacade.Proposal memory pValid = _baseProposal(keccak256("m6-prop-tampered-calldata"));
        AgiN1GateFacade.ComplianceContext memory ctxValid = _validCompliance();
        AgiN1GateFacade.FacadeDecision memory dValid =
            gate.evaluateProposalWithCompliance(pValid, ctxValid, _signProposal(pValid, ctxValid));
        assertTrue(dValid.approved);
        assertTrue(gate.isReceiptSealed(dValid.receipt.receiptHash));

        AgiN1GateFacade.SealedReceipt memory tampered = dValid.receipt;
        tampered.piiCommitment = keccak256("tampered-pii-commitment");
        vm.prank(address(gate));
        vm.expectRevert(
            abi.encodeWithSelector(WormGraphN1Anchor.ReceiptMetadataMismatch.selector, dValid.receipt.receiptHash)
        );
        n1Anchor.anchorProposalReceipt(tampered, keccak256("chat-seed-tampered"));
        assertFalse(n1Anchor.getAnchoredProposal(dValid.receipt.receiptHash).anchored);
    }

    /// 10. Bloqueia consentScope == bytes32(0) sob strictConsentRegistry e prohibitedPiiScopes na ancoragem e em HumanDecision,
    ///     além de garantir reversão atômica quando a ancoragem falha.
    function test_zero_consent_scope_and_prohibited_pii_scope_blocked_on_anchor_and_human_decision() public {
        // 10.1. Ancoragem bloqueia consentScope == bytes32(0) quando strictConsentRegistry é ativado após selagem.
        safetyPlane.setStrictConsentRegistry(false);
        AgiN1GateFacade.Proposal memory pZeroAnchor = _baseProposal(keccak256("m6-prop-zero-scope-anchor"));
        AgiN1GateFacade.ComplianceContext memory ctxZero = _validCompliance();
        ctxZero.consentScope = bytes32(0);
        ctxZero.piiExposed = false;
        AgiN1GateFacade.FacadeDecision memory dZeroAnchor =
            gate.evaluateProposalWithCompliance(pZeroAnchor, ctxZero, _signProposal(pZeroAnchor, ctxZero));
        assertTrue(dZeroAnchor.approved);
        assertEq(dZeroAnchor.receipt.consentScope, bytes32(0));

        safetyPlane.setStrictConsentRegistry(true);
        vm.prank(address(gate));
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.ConsentScopeRevokedOrInactive.selector, bytes32(0)));
        n1Anchor.anchorProposalReceipt(dZeroAnchor.receipt, keccak256("chat-seed-zero-anchor"));
        assertEq(baseAnchor.sequence(), 0);
        assertFalse(n1Anchor.getAnchoredProposal(dZeroAnchor.receipt.receiptHash).anchored);

        // 10.2. Ancoragem bloqueia escopo marcado em prohibitedPiiScopes mesmo registrado como ativo.
        AgiN1GateFacade.Proposal memory pProhibAnchor = _baseProposal(keccak256("m6-prop-prohibited-anchor"));
        AgiN1GateFacade.ComplianceContext memory ctxProhib = _validCompliance();
        AgiN1GateFacade.FacadeDecision memory dProhibAnchor =
            gate.evaluateProposalWithCompliance(pProhibAnchor, ctxProhib, _signProposal(pProhibAnchor, ctxProhib));
        assertTrue(dProhibAnchor.approved);

        safetyPlane.setProhibitedPiiScope(CONSENT_SCOPE_ACTIVE, true);
        assertTrue(safetyPlane.isConsentScopeActive(CONSENT_SCOPE_ACTIVE));
        vm.prank(address(gate));
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.ProhibitedPiiScope.selector, CONSENT_SCOPE_ACTIVE));
        n1Anchor.anchorProposalReceipt(dProhibAnchor.receipt, keccak256("chat-seed-prohibited-anchor"));
        assertEq(baseAnchor.sequence(), 0);
        assertFalse(n1Anchor.getAnchoredProposal(dProhibAnchor.receipt.receiptHash).anchored);
        safetyPlane.setProhibitedPiiScope(CONSENT_SCOPE_ACTIVE, false);

        // 10.3. recordHumanDecision bloqueia consentScope == bytes32(0) quando strictConsentRegistry é ativado posteriormente.
        safetyPlane.setStrictConsentRegistry(false);
        AgiN1GateFacade.Proposal memory pZero = _baseProposal(keccak256("m6-prop-zero-consent-non-strict"));
        (AgiN1GateFacade.FacadeDecision memory dZero, uint64 seqZero,,) = gate.evaluateAndAnchorWithCompliance(
            pZero, ctxZero, _signProposal(pZero, ctxZero), keccak256("chat-seed-zero-ok")
        );
        assertTrue(dZero.approved);
        assertEq(seqZero, 1);

        safetyPlane.setStrictConsentRegistry(true);
        bytes memory zeroHumanSig =
            _signHumanDecision(dZero.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 12_000);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.ConsentScopeRevokedOrInactive.selector, bytes32(0)));
        n1Anchor.recordHumanDecision(
            dZero.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 12_000, zeroHumanSig
        );
        assertFalse(n1Anchor.hasHumanDecision(dZero.receipt.receiptHash));

        // 10.4. recordHumanDecision bloqueia escopo adicionado a prohibitedPiiScopes após a ancoragem.
        AgiN1GateFacade.Proposal memory pActive = _baseProposal(keccak256("m6-prop-later-prohibited"));
        AgiN1GateFacade.ComplianceContext memory ctxActive = _validCompliance();
        (AgiN1GateFacade.FacadeDecision memory dActive, uint64 seqActive,,) = gate.evaluateAndAnchorWithCompliance(
            pActive, ctxActive, _signProposal(pActive, ctxActive), keccak256("chat-seed-later-prohibited")
        );
        assertTrue(dActive.approved);
        assertEq(seqActive, 2);

        safetyPlane.setProhibitedPiiScope(CONSENT_SCOPE_ACTIVE, true);
        bytes memory activeHumanSig =
            _signHumanDecision(dActive.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 15_000);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.ProhibitedPiiScope.selector, CONSENT_SCOPE_ACTIVE));
        n1Anchor.recordHumanDecision(
            dActive.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 15_000, activeHumanSig
        );
        assertFalse(n1Anchor.hasHumanDecision(dActive.receipt.receiptHash));

        // 10.5. Falha na ancoragem durante evaluateAndAnchorWithCompliance reverte atomicamente nonce, selo e MMR.
        safetyPlane.setProhibitedPiiScope(CONSENT_SCOPE_ACTIVE, false);
        WormGraphReceiptAnchor unlinkedBaseAnchor = new WormGraphReceiptAnchor(address(0));
        AgiN1GateFacade atomicGate =
            new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, POLICY_ID, POLICY_VERSION, 5000, 8000, 1);
        safetyPlane.setAuthorizedGate(address(atomicGate));
        atomicGate.setSeamS7(seamS7);
        atomicGate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        WormGraphN1Anchor unlinkedN1Anchor =
            new WormGraphN1Anchor(unlinkedBaseAnchor, verifier, safetyPlane, atomicGate);
        atomicGate.setWormGraphN1Anchor(unlinkedN1Anchor);
        // Propositalmente não vinculamos unlinkedBaseAnchor.setActionGate(address(unlinkedN1Anchor)), forçando reversão.

        AgiN1GateFacade.Proposal memory pAtomic = _baseProposal(keccak256("m6-prop-atomic-revert"));
        bytes32 atomicDigest = atomicGate.computeSigningDigest(pAtomic, ctxActive);
        (uint8 vAtomic, bytes32 rAtomic, bytes32 sAtomic) = vm.sign(SIGNER_PK, atomicDigest);
        bytes memory sigAtomic = abi.encodePacked(rAtomic, sAtomic, vAtomic);
        bytes32 signerKey = atomicGate.computeSignerKey(pAtomic.signatureScheme, pAtomic.pubkey);
        uint256 nonceBefore = atomicGate.lastNonce(signerKey);

        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        atomicGate.evaluateAndAnchorWithCompliance(pAtomic, ctxActive, sigAtomic, keccak256("chat-seed-atomic-fail"));

        assertEq(atomicGate.lastNonce(signerKey), nonceBefore);
        assertEq(unlinkedBaseAnchor.sequence(), 0);
        assertEq(unlinkedBaseAnchor.mmrRoot(), bytes32(0));
    }

    /// 11. Qualquer mutação em qualquer um dos 7 campos de ComplianceContext após a assinatura falha em G1
    ///     com REJECTED_INVALID_SIGNATURE e não consome lastNonce.
    function test_g1_compliance_context_mutation_rejects_signature() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-compliance-mutation"));
        AgiN1GateFacade.ComplianceContext memory baseCtx = _validCompliance();
        bytes memory sig = _signProposal(p, baseCtx);
        bytes32 signerKey = gate.computeSignerKey(p.signatureScheme, p.pubkey);
        uint256 nonceBefore = gate.lastNonce(signerKey);

        // 1. Mutar consentScope
        AgiN1GateFacade.ComplianceContext memory mConsent = _validCompliance();
        mConsent.consentScope = keccak256("consent-adulterado");
        AgiN1GateFacade.FacadeDecision memory d1 = gate.evaluateProposalWithCompliance(p, mConsent, sig);
        assertFalse(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 2. Mutar piiCommitment
        AgiN1GateFacade.ComplianceContext memory mPiiCommit = _validCompliance();
        mPiiCommit.piiCommitment = keccak256("pii-commitment-adulterado");
        AgiN1GateFacade.FacadeDecision memory d2 = gate.evaluateProposalWithCompliance(p, mPiiCommit, sig);
        assertFalse(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 3. Mutar regulatoryTrailHash
        AgiN1GateFacade.ComplianceContext memory mTrail = _validCompliance();
        mTrail.regulatoryTrailHash = keccak256("trilha-adulterada");
        AgiN1GateFacade.FacadeDecision memory d3 = gate.evaluateProposalWithCompliance(p, mTrail, sig);
        assertFalse(d3.approved);
        assertEq(d3.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 4. Mutar piiExposed
        AgiN1GateFacade.ComplianceContext memory mExposed = _validCompliance();
        mExposed.piiExposed = !baseCtx.piiExposed;
        AgiN1GateFacade.FacadeDecision memory d4 = gate.evaluateProposalWithCompliance(p, mExposed, sig);
        assertFalse(d4.approved);
        assertEq(d4.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 5. Mutar piiSanitized
        AgiN1GateFacade.ComplianceContext memory mSanitized = _validCompliance();
        mSanitized.piiSanitized = !baseCtx.piiSanitized;
        AgiN1GateFacade.FacadeDecision memory d5 = gate.evaluateProposalWithCompliance(p, mSanitized, sig);
        assertFalse(d5.approved);
        assertEq(d5.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 6. Mutar decree13135HumanOversight
        AgiN1GateFacade.ComplianceContext memory mOversight = _validCompliance();
        mOversight.decree13135HumanOversight = !baseCtx.decree13135HumanOversight;
        AgiN1GateFacade.FacadeDecision memory d6 = gate.evaluateProposalWithCompliance(p, mOversight, sig);
        assertFalse(d6.approved);
        assertEq(d6.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 7. Mutar lgpdAnonymizationOpinion
        AgiN1GateFacade.ComplianceContext memory mOpinion = _validCompliance();
        mOpinion.lgpdAnonymizationOpinion = !baseCtx.lgpdAnonymizationOpinion;
        AgiN1GateFacade.FacadeDecision memory d7 = gate.evaluateProposalWithCompliance(p, mOpinion, sig);
        assertFalse(d7.approved);
        assertEq(d7.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Nenhuma mutação consumiu lastNonce; a combinação original assinada ainda aprova.
        assertEq(gate.lastNonce(signerKey), nonceBefore);
        AgiN1GateFacade.FacadeDecision memory dOk = gate.evaluateProposalWithCompliance(p, baseCtx, sig);
        assertTrue(dOk.approved);
        assertEq(dOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), p.nonce);
    }

    /// 12. Atendente não autorizado ou revogado no SafetyPlane é bloqueado fail-closed em WormGraphN1Anchor
    ///     com UnauthorizedAttendant(attendant) em todas as âncoras conectadas ao mesmo SafetyPlane.
    function test_revoked_safetyplane_attendant_blocked_in_wormgraph_anchor() public {
        AgiN1GateFacade.Proposal memory p1 = _baseProposal(keccak256("m6-prop-attendant-acl-1"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        (AgiN1GateFacade.FacadeDecision memory d1,,,) = gate.evaluateAndAnchorWithCompliance(
            p1, ctx, _signProposal(p1, ctx), keccak256("chat-seed-attendant-acl-1")
        );
        assertTrue(d1.approved);

        // A. Atendente nunca autorizado no SafetyPlane reverte com UnauthorizedAttendant mesmo com assinatura válida.
        uint256 roguePk = 0xBAD555;
        address rogueAttendant = vm.addr(roguePk);
        assertFalse(safetyPlane.isAuthorizedAttendant(rogueAttendant));
        bytes32 rogueDigest = n1Anchor.computeHumanDecisionDigest(
            d1.receipt.receiptHash, rogueAttendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 10_000
        );
        (uint8 rv, bytes32 rr, bytes32 rs) = vm.sign(roguePk, rogueDigest);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.UnauthorizedAttendant.selector, rogueAttendant));
        n1Anchor.recordHumanDecision(
            d1.receipt.receiptHash,
            rogueAttendant,
            HUMAN_DECISION_APPROVED,
            FINAL_ACTION_HASH,
            10_000,
            abi.encodePacked(rr, rs, rv)
        );
        assertFalse(n1Anchor.hasHumanDecision(d1.receipt.receiptHash));

        // B. Segunda instância de WormGraphN1Anchor conectada ao mesmo SafetyPlane também ancora uma proposta.
        WormGraphReceiptAnchor secondBaseAnchor = new WormGraphReceiptAnchor(address(0));
        AgiN1GateFacade secondGate =
            new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, POLICY_ID, POLICY_VERSION, 5000, 8000, 1);
        safetyPlane.setAuthorizedGate(address(secondGate));
        secondGate.setSeamS7(seamS7);
        secondGate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        WormGraphN1Anchor secondN1Anchor = new WormGraphN1Anchor(secondBaseAnchor, verifier, safetyPlane, secondGate);
        secondBaseAnchor.setActionGate(address(secondN1Anchor));
        secondGate.setWormGraphN1Anchor(secondN1Anchor);

        AgiN1GateFacade.Proposal memory p2 = _baseProposal(keccak256("m6-prop-attendant-acl-2"));
        bytes32 d2Digest = secondGate.computeSigningDigest(p2, ctx);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(SIGNER_PK, d2Digest);
        (AgiN1GateFacade.FacadeDecision memory d2,,,) = secondGate.evaluateAndAnchorWithCompliance(
            p2, ctx, abi.encodePacked(r2, s2, v2), keccak256("chat-seed-attendant-acl-2")
        );
        assertTrue(d2.approved);

        // C. Guardião revoga o atendente no SafetyPlane -> bloqueio imediato nas duas âncoras.
        assertTrue(safetyPlane.isAuthorizedAttendant(attendant));
        vm.prank(safetySigner);
        safetyPlane.revokeAuthorizedAttendant(attendant);
        assertFalse(safetyPlane.isAuthorizedAttendant(attendant));

        bytes memory sigAnchor1 =
            _signHumanDecision(d1.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 11_000);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.UnauthorizedAttendant.selector, attendant));
        n1Anchor.recordHumanDecision(
            d1.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 11_000, sigAnchor1
        );
        assertFalse(n1Anchor.hasHumanDecision(d1.receipt.receiptHash));

        bytes32 digestAnchor2 = secondN1Anchor.computeHumanDecisionDigest(
            d2.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 12_000
        );
        (uint8 av2, bytes32 ar2, bytes32 as2) = vm.sign(ATTENDANT_PK, digestAnchor2);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.UnauthorizedAttendant.selector, attendant));
        secondN1Anchor.recordHumanDecision(
            d2.receipt.receiptHash,
            attendant,
            HUMAN_DECISION_APPROVED,
            FINAL_ACTION_HASH,
            12_000,
            abi.encodePacked(ar2, as2, av2)
        );
        assertFalse(secondN1Anchor.hasHumanDecision(d2.receipt.receiptHash));
    }

    /// 13. Apenas admin gerencia `authorizedAttendants` no SafetyPlane, rejeitando endereço zero,
    ///     preservando decisões já ancoradas e aplicando revogação imediata.
    function test_set_authorized_attendant_admin_controls_and_revocation() public {
        address nonAdmin = address(0xBAD003);
        address candidate = address(0xCAFE01);

        // Chamador não-admin é rejeitado com Unauthorized().
        vm.prank(nonAdmin);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.setAuthorizedAttendant(candidate, true);
        assertFalse(safetyPlane.isAuthorizedAttendant(candidate));

        // Endereço zero é rejeitado com ZeroAddress().
        vm.expectRevert(SafetyPlane.ZeroAddress.selector);
        safetyPlane.setAuthorizedAttendant(address(0), true);

        // Ancora primeira proposta e registra decisão enquanto o atendente está autorizado.
        AgiN1GateFacade.Proposal memory p1 = _baseProposal(keccak256("m6-prop-before-revoke"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        (AgiN1GateFacade.FacadeDecision memory d1,,,) =
            gate.evaluateAndAnchorWithCompliance(p1, ctx, _signProposal(p1, ctx), keccak256("chat-seed-before-revoke"));
        bytes memory sig1 =
            _signHumanDecision(d1.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 30_000);
        HumanDecisionRecord memory hd1 = n1Anchor.recordHumanDecision(
            d1.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 30_000, sig1
        );
        assertTrue(n1Anchor.hasHumanDecision(d1.receipt.receiptHash));

        // Revogação pelo admin emite AuthorizedAttendantUpdated e atualiza o mapeamento central.
        vm.expectEmit(true, false, false, true, address(safetyPlane));
        emit SafetyPlane.AuthorizedAttendantUpdated(attendant, false);
        safetyPlane.setAuthorizedAttendant(attendant, false);
        assertFalse(safetyPlane.isAuthorizedAttendant(attendant));

        // Decisão já ancorada permanece preservada após a revogação.
        assertTrue(n1Anchor.hasHumanDecision(d1.receipt.receiptHash));
        assertEq(n1Anchor.getHumanDecision(d1.receipt.receiptHash).decision_hash, hd1.decision_hash);

        // Novas chamadas do atendente revogado são bloqueadas imediatamente com UnauthorizedAttendant.
        AgiN1GateFacade.Proposal memory p2 = _baseProposal(keccak256("m6-prop-after-revoke"));
        (AgiN1GateFacade.FacadeDecision memory d2,,,) =
            gate.evaluateAndAnchorWithCompliance(p2, ctx, _signProposal(p2, ctx), keccak256("chat-seed-after-revoke"));
        bytes memory sig2 =
            _signHumanDecision(d2.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 35_000);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.UnauthorizedAttendant.selector, attendant));
        n1Anchor.recordHumanDecision(
            d2.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 35_000, sig2
        );
        assertFalse(n1Anchor.hasHumanDecision(d2.receipt.receiptHash));
    }

    function _buildBitLlmReceipt(
        BitLlmReceiptValidator bitLlmValidator,
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 weightsClaim,
        bytes memory responseBytes,
        uint64 promptTokens,
        uint64 completionTokens
    ) internal pure returns (IBitLlmReceiptValidator.BitLlmInferenceReceipt memory receipt) {
        return _buildBitLlmReceiptWithAttestation(
            bitLlmValidator,
            proposalHash,
            modelId,
            weightsClaim,
            responseBytes,
            promptTokens,
            completionTokens,
            keccak256("bitllm-tee-quote-v1"),
            keccak256("bitllm-microkernel-policy-allow-v1")
        );
    }

    function _buildBitLlmReceiptWithAttestation(
        BitLlmReceiptValidator bitLlmValidator,
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 weightsClaim,
        bytes memory responseBytes,
        uint64 promptTokens,
        uint64 completionTokens,
        bytes32 teeQuoteHash,
        bytes32 microkernelPolicyHash
    ) internal pure returns (IBitLlmReceiptValidator.BitLlmInferenceReceipt memory receipt) {
        uint256 clientPk = 0xC11E17;
        uint256 serverPk = 0x5E20E2;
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

    /// 13. BitLLM Fase 0 E2E: recibo válido passa por G4 e ancora no WormGraphN1Anchor + HumanDecision;
    ///     recibo inválido, `weights` divergente ou atestação TEE / política de microkernel ausente rejeita fail-closed sem ancorar.
    function test_bitllm_phase0_g4_receipt_anchors_in_wormgraph_n1_and_blocks_invalid_or_weights_mismatch() public {
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        bytes32 canonicalWeights = sha256("bitllm-agi-n1-v1.1.0-weights");
        modelRegistry.bindModelWeightsHash(modelV1Id, canonicalWeights);
        gate.setBitLlmReceiptValidator(bitLlmValidator);

        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();

        // A. Recibo BitLLM válido passa por G1..G4 e ancora atomicamente no WormGraphN1Anchor.
        AgiN1GateFacade.Proposal memory pValid = _baseProposal(keccak256("bitllm-n1-prop-valid"));
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory validReceipt = _buildBitLlmReceipt(
            bitLlmValidator, pValid.proposalHash, modelV1Id, canonicalWeights, bytes("inferencia bitllm n1 ok"), 64, 18
        );
        (AgiN1GateFacade.FacadeDecision memory dValid, uint64 seq, bytes32 parentHash, bytes32 mmrRoot) = gate.evaluateWithBitLlmReceipt(
            pValid, ctx, _signProposal(pValid, ctx), validReceipt, true, keccak256("bitllm-chat-seed-1")
        );
        assertTrue(dValid.approved);
        assertEq(dValid.reasonCode, ReasonCodes.APPROVED);
        assertEq(seq, 1);
        assertEq(parentHash, bytes32(0));
        assertTrue(mmrRoot != bytes32(0));
        assertTrue(n1Anchor.getAnchoredProposal(dValid.receipt.receiptHash).anchored);
        assertEq(baseAnchor.sequence(), 1);

        // Decisão humana subsequente ancora normalmente sobre o episódio BitLLM aprovado.
        bytes memory humanSig =
            _signHumanDecision(dValid.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 4_200);
        HumanDecisionRecord memory humanRec = n1Anchor.recordHumanDecision(
            dValid.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 4_200, humanSig
        );
        assertEq(humanRec.sequence, 2);
        assertEq(baseAnchor.sequence(), 2);

        // B. Recibo BitLLM com SHA-256 adulterado rejeita com REJECTED_INVALID_INFERENCE_RECEIPT e não ancora.
        AgiN1GateFacade.Proposal memory pTampered = _baseProposal(keccak256("bitllm-n1-prop-tampered"));
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory tamperedReceipt = _buildBitLlmReceipt(
            bitLlmValidator, pTampered.proposalHash, modelV1Id, canonicalWeights, bytes("inferencia original"), 64, 18
        );
        tamperedReceipt.responseBytes = bytes("inferencia adulterada");
        (AgiN1GateFacade.FacadeDecision memory dTampered, uint64 seqTampered,,) = gate.evaluateWithBitLlmReceipt(
            pTampered, ctx, _signProposal(pTampered, ctx), tamperedReceipt, true, keccak256("bitllm-chat-seed-2")
        );
        assertFalse(dTampered.approved);
        assertEq(dTampered.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        assertEq(seqTampered, 0);
        assertEq(baseAnchor.sequence(), 2);
        assertFalse(n1Anchor.getAnchoredProposal(dTampered.receipt.receiptHash).anchored);

        // C. Recibo BitLLM com `weights` (*claim, not a proof*) divergente rejeita com REJECTED_MODEL_WEIGHTS_MISMATCH.
        AgiN1GateFacade.Proposal memory pMismatch = _baseProposal(keccak256("bitllm-n1-prop-weights-mismatch"));
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory mismatchReceipt = _buildBitLlmReceipt(
            bitLlmValidator,
            pMismatch.proposalHash,
            modelV1Id,
            sha256("bitllm-peer-claimed-wrong-weights"),
            bytes("inferencia pesos divergentes"),
            64,
            18
        );
        (AgiN1GateFacade.FacadeDecision memory dMismatch, uint64 seqMismatch,,) = gate.evaluateWithBitLlmReceipt(
            pMismatch, ctx, _signProposal(pMismatch, ctx), mismatchReceipt, true, keccak256("bitllm-chat-seed-3")
        );
        assertFalse(dMismatch.approved);
        assertEq(dMismatch.reasonCode, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH);
        assertEq(seqMismatch, 0);
        assertEq(baseAnchor.sequence(), 2);
        assertFalse(n1Anchor.getAnchoredProposal(dMismatch.receipt.receiptHash).anchored);

        // D. Recibo BitLLM sem `teeQuoteHash` (bytes32(0)) rejeita fail-closed com REJECTED_MISSING_TEE_ATTESTATION.
        {
            AgiN1GateFacade.Proposal memory pMissingTee = _baseProposal(keccak256("bitllm-n1-prop-missing-tee"));
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory missingTeeReceipt = _buildBitLlmReceiptWithAttestation(
                bitLlmValidator,
                pMissingTee.proposalHash,
                modelV1Id,
                canonicalWeights,
                bytes("inferencia sem quote tee"),
                64,
                18,
                bytes32(0),
                keccak256("bitllm-microkernel-policy-allow-v1")
            );
            (AgiN1GateFacade.FacadeDecision memory dMissingTee, uint64 seqMissingTee,,) = gate.evaluateWithBitLlmReceipt(
                pMissingTee,
                ctx,
                _signProposal(pMissingTee, ctx),
                missingTeeReceipt,
                true,
                keccak256("bitllm-chat-seed-4")
            );
            assertFalse(dMissingTee.approved);
            assertEq(dMissingTee.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
            assertEq(seqMissingTee, 0);
            assertEq(baseAnchor.sequence(), 2);
            assertFalse(n1Anchor.getAnchoredProposal(dMissingTee.receipt.receiptHash).anchored);
        }

        // E. Recibo BitLLM sem `microkernelPolicyHash` (bytes32(0)) rejeita fail-closed com REJECTED_POLICY_VIOLATION.
        {
            AgiN1GateFacade.Proposal memory pMissingPolicy = _baseProposal(keccak256("bitllm-n1-prop-missing-policy"));
            IBitLlmReceiptValidator.BitLlmInferenceReceipt memory missingPolicyReceipt = _buildBitLlmReceiptWithAttestation(
                bitLlmValidator,
                pMissingPolicy.proposalHash,
                modelV1Id,
                canonicalWeights,
                bytes("inferencia sem politica microkernel"),
                64,
                18,
                keccak256("bitllm-tee-quote-v1"),
                bytes32(0)
            );
            (AgiN1GateFacade.FacadeDecision memory dMissingPolicy, uint64 seqMissingPolicy,,) = gate.evaluateWithBitLlmReceipt(
                pMissingPolicy,
                ctx,
                _signProposal(pMissingPolicy, ctx),
                missingPolicyReceipt,
                true,
                keccak256("bitllm-chat-seed-5")
            );
            assertFalse(dMissingPolicy.approved);
            assertEq(dMissingPolicy.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
            assertEq(seqMissingPolicy, 0);
            assertEq(baseAnchor.sequence(), 2);
            assertFalse(n1Anchor.getAnchoredProposal(dMissingPolicy.receipt.receiptHash).anchored);
        }
    }
}

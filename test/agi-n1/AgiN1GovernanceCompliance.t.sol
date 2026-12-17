// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "@agievm/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {IWormGraphN1Anchor} from "@agievm/IWormGraphN1Anchor.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {SafetyPlane} from "@agievm/SafetyPlane.sol";
import {WormGraphReceiptAnchor} from "@agievm/WormGraphReceiptAnchor.sol";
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
        modelV1Id = modelRegistry.registerModelVersion(MODEL_NAME, MODEL_V1, MODEL_V1_ADDR);
        modelV2Id = modelRegistry.registerModelVersion(MODEL_NAME, MODEL_V2, MODEL_V2_ADDR);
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
        safetyPlane.setGuardian(safetySigner, true);
        safetyPlane.setActivePolicy(POLICY_ID, policyVersionNum);
        safetyPlane.setModelAllowed(modelV1Id, true);
        safetyPlane.setModelAllowed(modelV2Id, true);
        safetyPlane.setStrictConsentRegistry(true);
        safetyPlane.registerConsentScope(CONSENT_SCOPE_ACTIVE, true, uint64(block.timestamp + 1 days), bytes32(0));
        safetyPlane.registerConsentScope(CONSENT_SCOPE_PROHIBITED, true, uint64(block.timestamp + 1 days), bytes32(0));
        safetyPlane.setProhibitedPiiScope(CONSENT_SCOPE_PROHIBITED, true);

        gate = new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, POLICY_ID, POLICY_VERSION, 5000, 8000, 1);
        safetyPlane.setAuthorizedGate(address(gate));
        gate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);

        baseAnchor = new WormGraphReceiptAnchor(address(0));
        n1Anchor = new WormGraphN1Anchor(baseAnchor, verifier, safetyPlane, gate);
        n1Anchor.setAuthorizedAttendant(attendant, true);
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

    function _signComplianceProposal(AgiN1GateFacade.Proposal memory p, AgiN1GateFacade.ComplianceContext memory ctx)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = gate.computeComplianceSigningDigest(p, ctx);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signHumanDecisionWithPk(
        uint256 pk,
        bytes32 receiptHash,
        address signerAttendant,
        bytes32 decisionKind,
        bytes32 finalActionHash,
        uint32 handleTimeMs
    ) internal view returns (bytes memory) {
        bytes32 digest = n1Anchor.computeHumanDecisionDigest(
            receiptHash, signerAttendant, decisionKind, finalActionHash, handleTimeMs
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signHumanDecision(bytes32 receiptHash, bytes32 decisionKind, bytes32 finalActionHash, uint32 handleTimeMs)
        internal
        view
        returns (bytes memory)
    {
        return
            _signHumanDecisionWithPk(ATTENDANT_PK, receiptHash, attendant, decisionKind, finalActionHash, handleTimeMs);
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
        bytes memory sig = _signComplianceProposal(p, ctx);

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
        bytes memory sig = _signComplianceProposal(p, ctx);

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
        bytes memory sig = _signComplianceProposal(p, ctx);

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
        bytes memory sig = _signComplianceProposal(p, unsanitized);
        AgiN1GateFacade.FacadeDecision memory d1 = gate.evaluateProposalWithCompliance(p, unsanitized, sig);
        assertFalse(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);

        AgiN1GateFacade.Proposal memory pNoOversight = _baseProposal(keccak256("m6-prop-no-oversight"));
        AgiN1GateFacade.ComplianceContext memory noOversight = _validCompliance();
        noOversight.decree13135HumanOversight = false;
        AgiN1GateFacade.FacadeDecision memory d2 = gate.evaluateProposalWithCompliance(
            pNoOversight, noOversight, _signComplianceProposal(pNoOversight, noOversight)
        );
        assertFalse(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
    }

    /// 6. Consentimento expirado falha fechado com REJECTED_COMPLIANCE_VIOLATION.
    function test_expired_consent_scope_vetoes() public {
        vm.warp(vm.getBlockTimestamp() + 2 days);
        assertFalse(safetyPlane.isConsentScopeActive(CONSENT_SCOPE_ACTIVE));

        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-expired-consent"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signComplianceProposal(p, ctx);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
    }

    /// 7. Ancoragem completa WormGraph N1 (exclusivamente via AgiN1GateFacade) + registro de HumanDecision.
    function test_wormgraph_n1_anchor_and_human_decision_flow() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-anchor-ok"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signComplianceProposal(p, ctx);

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
        bytes memory sigUnbound = _signComplianceProposal(pUnbound, ctxUnbound);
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
        AgiN1GateFacade.FacadeDecision memory dRejected = gate.evaluateProposalWithCompliance(
            pRejected, ctxRejected, _signComplianceProposal(pRejected, ctxRejected)
        );
        assertFalse(dRejected.approved);
        assertFalse(gate.isReceiptSealed(dRejected.receipt.receiptHash));

        // Recibo aprovado pelo gate mas com metadados adulterados em calldata reverte com ReceiptMetadataMismatch.
        AgiN1GateFacade.Proposal memory pValid = _baseProposal(keccak256("m6-prop-tampered-calldata"));
        AgiN1GateFacade.ComplianceContext memory ctxValid = _validCompliance();
        AgiN1GateFacade.FacadeDecision memory dValid =
            gate.evaluateProposalWithCompliance(pValid, ctxValid, _signComplianceProposal(pValid, ctxValid));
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
            gate.evaluateProposalWithCompliance(pZeroAnchor, ctxZero, _signComplianceProposal(pZeroAnchor, ctxZero));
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
        AgiN1GateFacade.ComplianceContext memory ctxProhibAnchor = _validCompliance();
        AgiN1GateFacade.FacadeDecision memory dProhibAnchor = gate.evaluateProposalWithCompliance(
            pProhibAnchor, ctxProhibAnchor, _signComplianceProposal(pProhibAnchor, ctxProhibAnchor)
        );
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
            pZero, ctxZero, _signComplianceProposal(pZero, ctxZero), keccak256("chat-seed-zero-ok")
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
            pActive, ctxActive, _signComplianceProposal(pActive, ctxActive), keccak256("chat-seed-later-prohibited")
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
        atomicGate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);
        WormGraphN1Anchor unlinkedN1Anchor =
            new WormGraphN1Anchor(unlinkedBaseAnchor, verifier, safetyPlane, atomicGate);
        atomicGate.setWormGraphN1Anchor(unlinkedN1Anchor);
        // Propositalmente não vinculamos unlinkedBaseAnchor.setActionGate(address(unlinkedN1Anchor)), forçando reversão.

        AgiN1GateFacade.Proposal memory pAtomic = _baseProposal(keccak256("m6-prop-atomic-revert"));
        bytes32 atomicDigest = atomicGate.computeComplianceSigningDigest(pAtomic, ctxActive);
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

    /// 11. Qualquer mutação pós-assinatura nos 7 campos de `ComplianceContext` falha em G1 sem consumir nonce.
    function test_g1_compliance_context_mutation_rejects_signature() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-compliance-mutation"));
        AgiN1GateFacade.ComplianceContext memory baseCtx = _validCompliance();
        bytes memory validSig = _signComplianceProposal(p, baseCtx);
        bytes32 signerKey = gate.computeSignerKey(p.signatureScheme, p.pubkey);
        uint256 nonceBefore = gate.lastNonce(signerKey);

        // 1. Mutar consentScope
        AgiN1GateFacade.ComplianceContext memory m1 = _validCompliance();
        m1.consentScope = keccak256("consent-tampered");
        AgiN1GateFacade.FacadeDecision memory d1 = gate.evaluateProposalWithCompliance(p, m1, validSig);
        assertFalse(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 2. Mutar piiCommitment
        AgiN1GateFacade.ComplianceContext memory m2 = _validCompliance();
        m2.piiCommitment = keccak256("pii-commitment-tampered");
        AgiN1GateFacade.FacadeDecision memory d2 = gate.evaluateProposalWithCompliance(p, m2, validSig);
        assertFalse(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 3. Mutar regulatoryTrailHash
        AgiN1GateFacade.ComplianceContext memory m3 = _validCompliance();
        m3.regulatoryTrailHash = keccak256("regulatory-trail-tampered");
        AgiN1GateFacade.FacadeDecision memory d3 = gate.evaluateProposalWithCompliance(p, m3, validSig);
        assertFalse(d3.approved);
        assertEq(d3.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 4. Mutar piiExposed
        AgiN1GateFacade.ComplianceContext memory m4 = _validCompliance();
        m4.piiExposed = !baseCtx.piiExposed;
        AgiN1GateFacade.FacadeDecision memory d4 = gate.evaluateProposalWithCompliance(p, m4, validSig);
        assertFalse(d4.approved);
        assertEq(d4.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 5. Mutar piiSanitized
        AgiN1GateFacade.ComplianceContext memory m5 = _validCompliance();
        m5.piiSanitized = !baseCtx.piiSanitized;
        AgiN1GateFacade.FacadeDecision memory d5 = gate.evaluateProposalWithCompliance(p, m5, validSig);
        assertFalse(d5.approved);
        assertEq(d5.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 6. Mutar decree13135HumanOversight
        AgiN1GateFacade.ComplianceContext memory m6 = _validCompliance();
        m6.decree13135HumanOversight = !baseCtx.decree13135HumanOversight;
        AgiN1GateFacade.FacadeDecision memory d6 = gate.evaluateProposalWithCompliance(p, m6, validSig);
        assertFalse(d6.approved);
        assertEq(d6.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 7. Mutar lgpdAnonymizationOpinion
        AgiN1GateFacade.ComplianceContext memory m7 = _validCompliance();
        m7.lgpdAnonymizationOpinion = !baseCtx.lgpdAnonymizationOpinion;
        AgiN1GateFacade.FacadeDecision memory d7 = gate.evaluateProposalWithCompliance(p, m7, validSig);
        assertFalse(d7.approved);
        assertEq(d7.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Nenhuma tentativa com assinatura inválida deve consumir o nonce do signatário.
        assertEq(gate.lastNonce(signerKey), nonceBefore);

        // Submissão intacta com a assinatura original segue aprovada.
        AgiN1GateFacade.FacadeDecision memory dOk = gate.evaluateProposalWithCompliance(p, baseCtx, validSig);
        assertTrue(dOk.approved);
        assertEq(dOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), p.nonce);
    }

    /// 12. Apenas atendentes explicitamente autorizados em `authorizedAttendants` podem registrar `HumanDecision`.
    function test_unauthorized_attendant_cannot_record_human_decision() public {
        uint256 rogueAttendantPk = 0xBAD002;
        address rogueAttendant = vm.addr(rogueAttendantPk);

        // Apenas o admin pode gerenciar a allowlist de atendentes e endereço zero é rejeitado.
        vm.prank(rogueAttendant);
        vm.expectRevert(WormGraphN1Anchor.Unauthorized.selector);
        n1Anchor.setAuthorizedAttendant(rogueAttendant, true);

        vm.expectRevert(WormGraphN1Anchor.ZeroAddress.selector);
        n1Anchor.setAuthorizedAttendant(address(0), true);

        // Ancora uma proposta válida via gate.
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-attendant-acl"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        (AgiN1GateFacade.FacadeDecision memory decision,,,) = gate.evaluateAndAnchorWithCompliance(
            p, ctx, _signComplianceProposal(p, ctx), keccak256("chat-seed-attendant-acl")
        );
        assertTrue(decision.approved);

        // Atendente não listado em authorizedAttendants reverte mesmo com assinatura ECDSA válida.
        bytes memory rogueSig = _signHumanDecisionWithPk(
            rogueAttendantPk,
            decision.receipt.receiptHash,
            rogueAttendant,
            HUMAN_DECISION_APPROVED,
            FINAL_ACTION_HASH,
            30_000
        );
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.UnauthorizedAttendant.selector, rogueAttendant));
        n1Anchor.recordHumanDecision(
            decision.receipt.receiptHash, rogueAttendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 30_000, rogueSig
        );
        assertFalse(n1Anchor.hasHumanDecision(decision.receipt.receiptHash));

        // Revogar atendente previamente autorizado também bloqueia o registro.
        n1Anchor.setAuthorizedAttendant(attendant, false);
        assertFalse(n1Anchor.authorizedAttendants(attendant));
        bytes memory revokedAttendantSig =
            _signHumanDecision(decision.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 31_000);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.UnauthorizedAttendant.selector, attendant));
        n1Anchor.recordHumanDecision(
            decision.receipt.receiptHash,
            attendant,
            HUMAN_DECISION_APPROVED,
            FINAL_ACTION_HASH,
            31_000,
            revokedAttendantSig
        );
        assertFalse(n1Anchor.hasHumanDecision(decision.receipt.receiptHash));

        // Reautorizar o atendente permite registrar a decisão humana normalmente.
        n1Anchor.setAuthorizedAttendant(attendant, true);
        assertTrue(n1Anchor.authorizedAttendants(attendant));
        HumanDecisionRecord memory hd = n1Anchor.recordHumanDecision(
            decision.receipt.receiptHash,
            attendant,
            HUMAN_DECISION_APPROVED,
            FINAL_ACTION_HASH,
            31_000,
            revokedAttendantSig
        );
        assertTrue(n1Anchor.hasHumanDecision(decision.receipt.receiptHash));
        assertEq(hd.attendant, attendant);
    }
}

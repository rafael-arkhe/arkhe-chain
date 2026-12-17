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

    function _signProposal(AgiN1GateFacade.Proposal memory p) internal view returns (bytes memory) {
        bytes32 digest = gate.computeSigningDigest(p);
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
        bytes memory sig = _signProposal(p);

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
        bytes memory sig = _signProposal(p);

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
        bytes memory sig = _signProposal(p);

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
        bytes memory sig = _signProposal(p);

        AgiN1GateFacade.ComplianceContext memory unsanitized = _validCompliance();
        unsanitized.piiSanitized = false;
        unsanitized.lgpdAnonymizationOpinion = true; // Nunca dispensa sanitização.
        AgiN1GateFacade.FacadeDecision memory d1 = gate.evaluateProposalWithCompliance(p, unsanitized, sig);
        assertFalse(d1.approved);
        assertEq(d1.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);

        AgiN1GateFacade.Proposal memory pNoOversight = _baseProposal(keccak256("m6-prop-no-oversight"));
        AgiN1GateFacade.ComplianceContext memory noOversight = _validCompliance();
        noOversight.decree13135HumanOversight = false;
        AgiN1GateFacade.FacadeDecision memory d2 =
            gate.evaluateProposalWithCompliance(pNoOversight, noOversight, _signProposal(pNoOversight));
        assertFalse(d2.approved);
        assertEq(d2.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
    }

    /// 6. Consentimento expirado falha fechado com REJECTED_COMPLIANCE_VIOLATION.
    function test_expired_consent_scope_vetoes() public {
        vm.warp(vm.getBlockTimestamp() + 2 days);
        assertFalse(safetyPlane.isConsentScopeActive(CONSENT_SCOPE_ACTIVE));

        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-expired-consent"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

        AgiN1GateFacade.FacadeDecision memory decision = gate.evaluateProposalWithCompliance(p, ctx, sig);
        assertFalse(decision.approved);
        assertEq(decision.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
    }

    /// 7. Ancoragem completa WormGraph N1 (exclusivamente via AgiN1GateFacade) + registro de HumanDecision.
    function test_wormgraph_n1_anchor_and_human_decision_flow() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-anchor-ok"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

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
        bytes memory sigUnbound = _signProposal(pUnbound);
        vm.expectRevert(AgiN1GateFacade.WormGraphN1AnchorNotSet.selector);
        freshGate.evaluateAndAnchorWithCompliance(
            pUnbound, _validCompliance(), sigUnbound, keccak256("chat-seed-unbound")
        );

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
            gate.evaluateProposalWithCompliance(pRejected, ctxRejected, _signProposal(pRejected));
        assertFalse(dRejected.approved);
        assertFalse(gate.isReceiptSealed(dRejected.receipt.receiptHash));

        // Recibo aprovado pelo gate mas com metadados adulterados em calldata reverte com ReceiptMetadataMismatch.
        AgiN1GateFacade.Proposal memory pValid = _baseProposal(keccak256("m6-prop-tampered-calldata"));
        AgiN1GateFacade.FacadeDecision memory dValid =
            gate.evaluateProposalWithCompliance(pValid, _validCompliance(), _signProposal(pValid));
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
            gate.evaluateProposalWithCompliance(pZeroAnchor, ctxZero, _signProposal(pZeroAnchor));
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
        AgiN1GateFacade.FacadeDecision memory dProhibAnchor =
            gate.evaluateProposalWithCompliance(pProhibAnchor, _validCompliance(), _signProposal(pProhibAnchor));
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
        (AgiN1GateFacade.FacadeDecision memory dZero, uint64 seqZero,,) =
            gate.evaluateAndAnchorWithCompliance(pZero, ctxZero, _signProposal(pZero), keccak256("chat-seed-zero-ok"));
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
            pActive, ctxActive, _signProposal(pActive), keccak256("chat-seed-later-prohibited")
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
        bytes32 atomicDigest = atomicGate.computeSigningDigest(pAtomic);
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

    /// 11. Atendente não registrado na lista de permissão é rejeitado sem bloquear o atendente legítimo.
    function test_record_human_decision_rejects_unregistered_attendant() public {
        AgiN1GateFacade.Proposal memory p = _baseProposal(keccak256("m6-prop-unregistered-attendant"));
        AgiN1GateFacade.ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

        (AgiN1GateFacade.FacadeDecision memory decision, uint64 propSeq,, bytes32 propMmrRoot) =
            gate.evaluateAndAnchorWithCompliance(p, ctx, sig, keccak256("chat-seed-unregistered-attendant"));
        assertTrue(decision.approved);
        assertEq(propSeq, 1);

        // EOA não privilegiada assina o digest canônico com sua própria chave e tenta forjar a decisão humana.
        uint256 attackerPk = 0xBAD002;
        address attacker = vm.addr(attackerPk);
        assertFalse(n1Anchor.authorizedAttendants(attacker));

        bytes32 forgedFinalAction = keccak256("forged-action-by-unprivileged-eoa");
        bytes32 attackerDigest = n1Anchor.computeHumanDecisionDigest(
            decision.receipt.receiptHash, attacker, HUMAN_DECISION_APPROVED, forgedFinalAction, 10_000
        );
        (uint8 vAtt, bytes32 rAtt, bytes32 sAtt) = vm.sign(attackerPk, attackerDigest);
        bytes memory attackerSig = abi.encodePacked(rAtt, sAtt, vAtt);

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(WormGraphN1Anchor.UnauthorizedAttendant.selector, attacker));
        n1Anchor.recordHumanDecision(
            decision.receipt.receiptHash, attacker, HUMAN_DECISION_APPROVED, forgedFinalAction, 10_000, attackerSig
        );

        // Estado permanece intacto e a proposta não foi bloqueada.
        assertFalse(n1Anchor.hasHumanDecision(decision.receipt.receiptHash));
        assertEq(baseAnchor.sequence(), 1);
        assertEq(baseAnchor.mmrRoot(), propMmrRoot);

        // Atendente legítimo autorizado continua podendo registrar a decisão humana normalmente.
        bytes memory humanSig =
            _signHumanDecision(decision.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 48_000);
        HumanDecisionRecord memory hd = n1Anchor.recordHumanDecision(
            decision.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 48_000, humanSig
        );

        assertTrue(n1Anchor.hasHumanDecision(decision.receipt.receiptHash));
        assertEq(hd.attendant, attendant);
        assertEq(hd.final_action_hash, FINAL_ACTION_HASH);
        assertEq(hd.sequence, 2);
        assertTrue(hd.mmr_root != propMmrRoot);
    }

    /// 12. Apenas admin gerencia `authorizedAttendants`, rejeitando endereço zero e aplicando revogação imediata.
    function test_set_authorized_attendant_admin_controls_and_revocation() public {
        address nonAdmin = address(0xBAD003);
        address candidate = address(0xCAFE01);

        // Chamador não-admin é rejeitado com Unauthorized().
        vm.prank(nonAdmin);
        vm.expectRevert(WormGraphN1Anchor.Unauthorized.selector);
        n1Anchor.setAuthorizedAttendant(candidate, true);
        assertFalse(n1Anchor.authorizedAttendants(candidate));

        // Endereço zero é rejeitado com ZeroAddress().
        vm.expectRevert(WormGraphN1Anchor.ZeroAddress.selector);
        n1Anchor.setAuthorizedAttendant(address(0), true);

        // Ancora primeira proposta e registra decisão enquanto o atendente está autorizado.
        AgiN1GateFacade.Proposal memory p1 = _baseProposal(keccak256("m6-prop-before-revoke"));
        (AgiN1GateFacade.FacadeDecision memory d1,,,) = gate.evaluateAndAnchorWithCompliance(
            p1, _validCompliance(), _signProposal(p1), keccak256("chat-seed-before-revoke")
        );
        bytes memory sig1 =
            _signHumanDecision(d1.receipt.receiptHash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 30_000);
        HumanDecisionRecord memory hd1 = n1Anchor.recordHumanDecision(
            d1.receipt.receiptHash, attendant, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 30_000, sig1
        );
        assertTrue(n1Anchor.hasHumanDecision(d1.receipt.receiptHash));

        // Revogação pelo admin emite AuthorizedAttendantUpdated e atualiza o mapeamento.
        vm.expectEmit(true, false, false, true, address(n1Anchor));
        emit WormGraphN1Anchor.AuthorizedAttendantUpdated(attendant, false);
        n1Anchor.setAuthorizedAttendant(attendant, false);
        assertFalse(n1Anchor.authorizedAttendants(attendant));

        // Decisão já ancorada permanece preservada após a revogação.
        assertTrue(n1Anchor.hasHumanDecision(d1.receipt.receiptHash));
        assertEq(n1Anchor.getHumanDecision(d1.receipt.receiptHash).decision_hash, hd1.decision_hash);

        // Novas chamadas do atendente revogado são bloqueadas imediatamente com UnauthorizedAttendant.
        AgiN1GateFacade.Proposal memory p2 = _baseProposal(keccak256("m6-prop-after-revoke"));
        (AgiN1GateFacade.FacadeDecision memory d2,,,) = gate.evaluateAndAnchorWithCompliance(
            p2, _validCompliance(), _signProposal(p2), keccak256("chat-seed-after-revoke")
        );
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

    /// 13. BitLLM Fase 0 E2E: recibo válido passa por G4 e ancora no WormGraphN1Anchor + HumanDecision;
    ///     recibo inválido ou `weights` divergente do ModelRegistry rejeita fail-closed sem ancorar.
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
            pValid, ctx, _signProposal(pValid), validReceipt, true, true, keccak256("bitllm-chat-seed-1")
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
            pTampered, ctx, _signProposal(pTampered), tamperedReceipt, true, true, keccak256("bitllm-chat-seed-2")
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
            pMismatch, ctx, _signProposal(pMismatch), mismatchReceipt, true, true, keccak256("bitllm-chat-seed-3")
        );
        assertFalse(dMismatch.approved);
        assertEq(dMismatch.reasonCode, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH);
        assertEq(seqMismatch, 0);
        assertEq(baseAnchor.sequence(), 2);
        assertFalse(n1Anchor.getAnchoredProposal(dMismatch.receipt.receiptHash).anchored);
    }
}

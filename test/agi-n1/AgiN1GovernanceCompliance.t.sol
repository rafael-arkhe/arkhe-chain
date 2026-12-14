// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "@agievm/WormGraphReceiptAnchor.sol";
import {AgiN1ActionGate} from "@agi-n1/AgiN1ActionGate.sol";
import {
    AgiN1ReasonCodes,
    ComplianceContext,
    GateDecision,
    HumanDecisionRecord,
    IAgiN1SafetyPlane,
    IAgiN1SafetyPlaneCompliance,
    IModelVersionRegistry,
    Proposal
} from "@agi-n1/AgiN1Types.sol";
import {ModelVersionRegistry} from "@agi-n1/ModelVersionRegistry.sol";
import {AgiN1SafetyPlane} from "@agi-n1/AgiN1SafetyPlane.sol";
import {WormGraphN1Anchor} from "@agi-n1/WormGraphN1Anchor.sol";

/// @title AgiN1GovernanceComplianceTest
/// @notice Suíte Foundry para governança N1 (pin/promote/resolve), guarda de PII fail-closed,
///         consent_scope, conformidade M6 (LGPD + Decreto 13.135/2026) e ancoragem WormGraph N1 + HumanDecision.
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
    bytes32 private constant DECREE_13135_TRAIL =
        keccak256("LGPD_13709_2018::DECRETO_13135_2026::DPO_REVIEW_2026_01");
    bytes32 private constant HUMAN_DECISION_APPROVED = keccak256("APPROVED_BY_HUMAN");
    bytes32 private constant FINAL_ACTION_HASH = keccak256("final-action-executed-by-human-001");

    ECDSAVerifier private verifier;
    ModelRegistry private agievmRegistry;
    ModelVersionRegistry private versionRegistry;
    AgiN1SafetyPlane private safetyPlane;
    AgiN1ActionGate private gate;
    WormGraphReceiptAnchor private baseAnchor;
    WormGraphN1Anchor private n1Anchor;

    address private signer;
    address private safetySigner;
    address private attendant;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetySigner = vm.addr(SAFETY_SIGNER_PK);
        attendant = vm.addr(ATTENDANT_PK);

        verifier = new ECDSAVerifier();
        agievmRegistry = new ModelRegistry();
        versionRegistry = new ModelVersionRegistry(agievmRegistry);
        agievmRegistry.setGateAdapter(address(versionRegistry));

        versionRegistry.setRequirePinBeforePromote(true);
        versionRegistry.setMetacognitiveGate(address(0x6A7E));
        versionRegistry.registerModel(MODEL_NAME, MODEL_V1, MODEL_V1_ADDR);
        versionRegistry.registerModel(MODEL_NAME, MODEL_V2, MODEL_V2_ADDR);
        versionRegistry.pin(MODEL_NAME, MODEL_V1);
        vm.prank(address(0x6A7E));
        versionRegistry.promote(MODEL_NAME, MODEL_V1);

        safetyPlane = new AgiN1SafetyPlane(verifier, safetySigner, 7500);
        safetyPlane.setActionTypeAllowed(ACTION_DRAFT, true);
        safetyPlane.setStrictConsentRegistry(true);
        safetyPlane.grantConsentScope(CONSENT_SCOPE_ACTIVE, uint64(block.timestamp + 1 days));
        safetyPlane.grantConsentScope(CONSENT_SCOPE_PROHIBITED, uint64(block.timestamp + 1 days));
        safetyPlane.setProhibitedPiiScope(CONSENT_SCOPE_PROHIBITED, true);

        gate = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(versionRegistry)),
            IAgiN1SafetyPlane(address(safetyPlane)),
            POLICY_ID,
            POLICY_VERSION,
            5000,
            8000,
            1
        );

        baseAnchor = new WormGraphReceiptAnchor(address(0));
        n1Anchor = new WormGraphN1Anchor(
            baseAnchor, verifier, IAgiN1SafetyPlaneCompliance(address(safetyPlane))
        );
        baseAnchor.setActionGate(address(n1Anchor));
    }

    function _baseProposal() internal view returns (Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-doc-m6-001");
        p = Proposal({
            model_name: MODEL_NAME,
            model_version: MODEL_V1,
            context_hash: CONTEXT_HASH,
            payload: PAYLOAD,
            action_type: ACTION_DRAFT,
            is_write_action: false,
            risk_score: 2000,
            evidence_refs: refs,
            evidence_coverage: 9200,
            pii_exposed: true,
            consent_scope: CONSENT_SCOPE_ACTIVE,
            pubkey: abi.encodePacked(signer),
            signature_scheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
    }

    function _validCompliance() internal pure returns (ComplianceContext memory) {
        return ComplianceContext({
            pii_commitment: PII_COMMITMENT,
            regulatory_trail_hash: DECREE_13135_TRAIL,
            pii_sanitized: true,
            decree_13135_human_oversight: true,
            lgpd_anonymization_opinion: false
        });
    }

    function _signProposal(Proposal memory p) internal view returns (bytes memory) {
        bytes32 digest = gate.computeSigningDigest(p.context_hash, p.payload);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signHumanDecision(
        bytes32 receiptHash,
        bytes32 decisionKind,
        bytes32 finalActionHash,
        uint32 handleTimeMs
    ) internal view returns (bytes memory) {
        bytes32 digest = n1Anchor.computeHumanDecisionDigest(
            receiptHash, attendant, decisionKind, finalActionHash, handleTimeMs
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ATTENDANT_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    /// 1. Ciclo de vida pin -> promote -> resolve impede promoção sem pin e bloqueia versão divergente.
    function test_model_registry_pin_promote_resolve_lifecycle() public {
        // Promover v2 sem pin prévio deve reverter quando requirePinBeforePromote == true.
        vm.prank(address(0x6A7E));
        vm.expectRevert(
            abi.encodeWithSelector(
                ModelVersionRegistry.ModelVersionNotPinned.selector, MODEL_NAME, MODEL_V2
            )
        );
        versionRegistry.promote(MODEL_NAME, MODEL_V2);

        // Enquanto v1 está fixada, resolve(v2) retorna endereço zero (fail-closed contra drift).
        (address v2Addr,,) = versionRegistry.resolve(MODEL_NAME, MODEL_V2);
        assertEq(v2Addr, address(0));

        // resolve(v1) retorna endereço exato da versão fixada e promovida.
        (address v1Addr, string memory exactV1, bool promotedV1) =
            versionRegistry.resolve(MODEL_NAME, MODEL_V1);
        assertEq(v1Addr, MODEL_V1_ADDR);
        assertEq(exactV1, MODEL_V1);
        assertTrue(promotedV1);
        assertTrue(versionRegistry.isPinned(MODEL_NAME, MODEL_V1));
        assertEq(versionRegistry.pinnedVersionOf(MODEL_NAME), MODEL_V1);

        // Fixar v2 e promover atualiza o pin de forma atômica.
        versionRegistry.pin(MODEL_NAME, MODEL_V2);
        vm.prank(address(0x6A7E));
        versionRegistry.promote(MODEL_NAME, MODEL_V2);
        assertFalse(versionRegistry.isPinned(MODEL_NAME, MODEL_V1));
        assertTrue(versionRegistry.isPinned(MODEL_NAME, MODEL_V2));
        (address v2AddrAfter, string memory exactV2, bool promotedV2) =
            versionRegistry.resolve(MODEL_NAME, MODEL_V2);
        assertEq(v2AddrAfter, MODEL_V2_ADDR);
        assertEq(exactV2, MODEL_V2);
        assertTrue(promotedV2);
    }

    /// 2. Recibo único N1 carrega vínculo imutável a consent_scope, pii_commitment, Decreto 13.135/2026 e pinned_model_id.
    function test_unified_n1_receipt_binds_consent_pii_decree_and_pinned_model() public {
        Proposal memory p = _baseProposal();
        ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

        GateDecision memory decision = gate.evaluateWithCompliance(p, ctx, sig);

        assertTrue(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.APPROVED);
        assertEq(decision.receipt.consent_scope, CONSENT_SCOPE_ACTIVE);
        assertEq(decision.receipt.pii_commitment, PII_COMMITMENT);
        assertEq(decision.receipt.regulatory_trail_hash, DECREE_13135_TRAIL);
        assertEq(
            decision.receipt.pinned_model_id, versionRegistry.computeModelId(MODEL_NAME, MODEL_V1)
        );
    }

    /// 3. PII proibido dispara SAFETY_VETO fail-closed e nunca pode gerar HumanDecision.
    function test_prohibited_pii_triggers_safety_veto_and_blocks_human_decision() public {
        Proposal memory p = _baseProposal();
        p.consent_scope = CONSENT_SCOPE_PROHIBITED;
        ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

        GateDecision memory decision = gate.evaluateWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertFalse(decision.receipt.safety_plane_decision.approved);

        // Tentativa de ancorar recibo vetado falha em modo fail-closed.
        vm.expectRevert(WormGraphN1Anchor.ReceiptNotApproved.selector);
        n1Anchor.anchorProposalReceipt(decision.receipt, keccak256("chat-seed-vetoed"));

        // Tentativa de registrar HumanDecision para recibo não ancorado falha.
        bytes memory humanSig =
            _signHumanDecision(decision.receipt.receipt_hash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 42_000);
        vm.expectRevert(
            abi.encodeWithSelector(
                WormGraphN1Anchor.ProposalNotAnchored.selector, decision.receipt.receipt_hash
            )
        );
        n1Anchor.recordHumanDecision(
            decision.receipt.receipt_hash,
            attendant,
            HUMAN_DECISION_APPROVED,
            FINAL_ACTION_HASH,
            42_000,
            humanSig
        );
        assertFalse(n1Anchor.hasHumanDecision(decision.receipt.receipt_hash));
    }

    /// 4. Consentimento revogado dispara SAFETY_VETO e impede geração de HumanDecision.
    function test_revoked_consent_triggers_safety_veto_and_blocks_human_decision() public {
        safetyPlane.revokeConsentScope(CONSENT_SCOPE_ACTIVE);
        assertFalse(safetyPlane.isConsentScopeActive(CONSENT_SCOPE_ACTIVE));

        Proposal memory p = _baseProposal();
        ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

        GateDecision memory decision = gate.evaluateWithCompliance(p, ctx, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);

        vm.expectRevert(WormGraphN1Anchor.ReceiptNotApproved.selector);
        n1Anchor.anchorProposalReceipt(decision.receipt, keccak256("chat-seed-revoked"));
    }

    /// 5. PII não sanitizado ou falta de supervisão humana (Decreto 13.135/2026) dispara SAFETY_VETO.
    function test_unsanitized_pii_or_missing_decree_13135_oversight_vetoes() public {
        Proposal memory p = _baseProposal();
        bytes memory sig = _signProposal(p);

        ComplianceContext memory unsanitized = _validCompliance();
        unsanitized.pii_sanitized = false;
        GateDecision memory d1 = gate.evaluateWithCompliance(p, unsanitized, sig);
        assertFalse(d1.approved);
        assertEq(d1.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);

        ComplianceContext memory noOversight = _validCompliance();
        noOversight.decree_13135_human_oversight = false;
        GateDecision memory d2 = gate.evaluateWithCompliance(p, noOversight, sig);
        assertFalse(d2.approved);
        assertEq(d2.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
    }

    /// 6. Consentimento expirado falha fechado com SAFETY_VETO.
    function test_expired_consent_scope_vetoes() public {
        vm.warp(block.timestamp + 2 days);
        assertFalse(safetyPlane.isConsentScopeActive(CONSENT_SCOPE_ACTIVE));

        Proposal memory p = _baseProposal();
        ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

        GateDecision memory decision = gate.evaluateWithCompliance(p, ctx, sig);
        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
    }

    /// 7. Ancoragem completa WormGraph N1 + registro de HumanDecision assinado por atendente humano.
    function test_wormgraph_n1_anchor_and_human_decision_flow() public {
        Proposal memory p = _baseProposal();
        ComplianceContext memory ctx = _validCompliance();
        bytes memory sig = _signProposal(p);

        GateDecision memory decision = gate.evaluateWithCompliance(p, ctx, sig);
        assertTrue(decision.approved);

        (uint64 propSeq, bytes32 parentHash, bytes32 propMmrRoot) =
            n1Anchor.anchorProposalReceipt(decision.receipt, keccak256("chat-seed-ok-001"));
        assertEq(propSeq, 1);
        assertEq(parentHash, bytes32(0));
        assertTrue(propMmrRoot != bytes32(0));

        WormGraphN1Anchor.N1AnchoredProposal memory anchored =
            n1Anchor.getAnchoredProposal(decision.receipt.receipt_hash);
        assertTrue(anchored.anchored);
        assertEq(anchored.consentScope, CONSENT_SCOPE_ACTIVE);
        assertEq(anchored.piiCommitment, PII_COMMITMENT);
        assertEq(anchored.regulatoryTrailHash, DECREE_13135_TRAIL);
        assertEq(anchored.modelVersion, MODEL_V1);

        // Registro de HumanDecision assinado pelo atendente humano (AHT = 54_000 ms).
        bytes memory humanSig = _signHumanDecision(
            decision.receipt.receipt_hash, HUMAN_DECISION_APPROVED, FINAL_ACTION_HASH, 54_000
        );
        HumanDecisionRecord memory hd = n1Anchor.recordHumanDecision(
            decision.receipt.receipt_hash,
            attendant,
            HUMAN_DECISION_APPROVED,
            FINAL_ACTION_HASH,
            54_000,
            humanSig
        );

        assertTrue(n1Anchor.hasHumanDecision(decision.receipt.receipt_hash));
        assertEq(hd.receipt_hash, decision.receipt.receipt_hash);
        assertEq(hd.attendant, attendant);
        assertEq(hd.handle_time_ms, 54_000);
        assertEq(hd.sequence, 2);
        assertTrue(hd.mmr_root != propMmrRoot);
    }
}

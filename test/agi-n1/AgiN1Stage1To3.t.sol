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
    GateDecision,
    HumanDecisionInput,
    HumanDecisionType,
    IAgiN1SafetyPlane,
    IModelVersionRegistry,
    N1EpisodeRecord,
    Proposal
} from "@agi-n1/AgiN1Types.sol";
import {ModelVersionRegistry} from "@agi-n1/ModelVersionRegistry.sol";
import {N1EpisodeAnchor} from "@agi-n1/N1EpisodeAnchor.sol";
import {AgiN1Stage3SafetyPlane} from "@agi-n1/AgiN1SafetyPlane.sol";

/// @title AgiN1Stage1To3Test
/// @notice Suíte Foundry cobrindo Estágio 1 (N1EpisodeAnchor + MMR + HumanDecision) e
///         Estágio 3 (SafetyPlane com guarda de PII/consent_scope e ModelVersionRegistry pin/promote/resolve).
contract AgiN1Stage1To3Test is Test {
    uint256 private constant AGENT_PK = 0xA11CE;
    uint256 private constant OPERATOR_PK = 0xB0B01;
    uint256 private constant SAFETY_SIGNER_PK = 0x5AFE77;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant V1 = "1.0.0";
    string private constant V1_1 = "1.1.0";
    string private constant V2 = "2.0.0";

    address private constant MODEL_V1_ADDR = address(0x1001);
    address private constant MODEL_V1_1_ADDR = address(0x1002);
    address private constant MODEL_V2_ADDR = address(0x1003);

    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage3");
    string private constant POLICY_VERSION = "3.0.0";
    bytes32 private constant LEGAL_BASIS_LGPD = keccak256("LGPD-ART7-V-EXECUCAO-CONTRATO");

    bytes32 private constant ACTION_N1_SUGGEST = keccak256("N1_TICKET_SUGGESTION");
    bytes32 private constant ACTION_N1_ESCALATE = keccak256("N1_TICKET_ESCALATION");
    bytes32 private constant ACTION_BILLING_REFUND = keccak256("BILLING_REFUND");

    bytes32 private constant CONSENT_N1_STANDARD = keccak256("consent-n1-atendimento-v1");
    bytes32 private constant CONSENT_N1_NO_PII = keccak256("consent-n1-sem-pii-v1");

    ECDSAVerifier private verifier;
    ModelRegistry private agievmRegistry;
    ModelVersionRegistry private versionRegistry;
    WormGraphReceiptAnchor private wormGraph;
    N1EpisodeAnchor private episodeAnchor;
    AgiN1Stage3SafetyPlane private stage3Safety;
    AgiN1ActionGate private stage3Gate;

    address private agentSigner;
    address private operatorSigner;
    address private safetySigner;

    function setUp() public {
        vm.warp(1_760_000_000);

        agentSigner = vm.addr(AGENT_PK);
        operatorSigner = vm.addr(OPERATOR_PK);
        safetySigner = vm.addr(SAFETY_SIGNER_PK);

        verifier = new ECDSAVerifier();
        agievmRegistry = new ModelRegistry();
        versionRegistry = new ModelVersionRegistry(agievmRegistry);
        agievmRegistry.setGateAdapter(address(versionRegistry));
        versionRegistry.setMetacognitiveGate(address(this));
        versionRegistry.registerModel(MODEL_NAME, V1, MODEL_V1_ADDR);
        versionRegistry.pin(MODEL_NAME, V1);
        versionRegistry.promote(MODEL_NAME, V1);

        wormGraph = new WormGraphReceiptAnchor(address(0));
        episodeAnchor = new N1EpisodeAnchor(wormGraph, verifier);
        wormGraph.setActionGate(address(episodeAnchor));

        stage3Safety = new AgiN1Stage3SafetyPlane(verifier, safetySigner, 8000);
        stage3Safety.setActionTypeAllowed(ACTION_N1_SUGGEST, true);
        stage3Safety.setActionTypeAllowed(ACTION_N1_ESCALATE, true);
        stage3Safety.setActionTypeAllowed(ACTION_BILLING_REFUND, true);

        bytes32[] memory standardActions = new bytes32[](2);
        standardActions[0] = ACTION_N1_SUGGEST;
        standardActions[1] = ACTION_N1_ESCALATE;
        stage3Safety.registerConsentScope(
            CONSENT_N1_STANDARD,
            standardActions,
            true,
            uint64(block.timestamp + 3600),
            LEGAL_BASIS_LGPD
        );

        bytes32[] memory noPiiActions = new bytes32[](1);
        noPiiActions[0] = ACTION_N1_SUGGEST;
        stage3Safety.registerConsentScope(
            CONSENT_N1_NO_PII,
            noPiiActions,
            false,
            uint64(block.timestamp + 3600),
            LEGAL_BASIS_LGPD
        );

        stage3Gate = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(versionRegistry)),
            IAgiN1SafetyPlane(address(stage3Safety)),
            POLICY_ID,
            POLICY_VERSION,
            5000,
            8000,
            1
        );
    }

    function _signHumanDecision(
        bytes32 receiptHash,
        bytes32 proposalHash,
        HumanDecisionType decisionType,
        bytes32 operatorIdHash,
        bytes32 rationaleHash,
        bytes32 consentScope,
        uint64 decidedAt,
        uint256 pk
    ) internal view returns (HumanDecisionInput memory input) {
        bytes32 digest = episodeAnchor.computeHumanDecisionDigest(
            receiptHash,
            proposalHash,
            decisionType,
            operatorIdHash,
            rationaleHash,
            consentScope,
            decidedAt
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        input = HumanDecisionInput({
            decision_type: decisionType,
            operator_id_hash: operatorIdHash,
            rationale_hash: rationaleHash,
            decided_at: decidedAt,
            operator_pubkey: abi.encodePacked(vm.addr(pk)),
            signature_scheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            signature: abi.encodePacked(r, s, v)
        });
    }

    function _stage3Proposal(bytes memory payload) internal view returns (Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("episode-mmr-ref-001");

        p = Proposal({
            model_name: MODEL_NAME,
            model_version: V1,
            context_hash: keccak256("context-n1-ticket-42"),
            payload: payload,
            action_type: ACTION_N1_SUGGEST,
            is_write_action: false,
            risk_score: 2000,
            evidence_refs: refs,
            evidence_coverage: 9200,
            pii_exposed: false,
            consent_scope: CONSENT_N1_STANDARD,
            pubkey: abi.encodePacked(agentSigner),
            signature_scheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
    }

    function _signProposal(Proposal memory p) internal view returns (bytes memory) {
        bytes32 digest = stage3Gate.computeSigningDigest(p.context_hash, p.payload);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    // -------------------------------------------------------------------------
    // Estágio 1: Ancoragem MMR de propostas N1 e HumanDecision
    // -------------------------------------------------------------------------

    function test_stage1_anchor_n1_episode_and_human_decision_mmr() public {
        bytes32 modelId = versionRegistry.computeModelId(MODEL_NAME, V1);
        bytes32 receipt1 = keccak256("receipt-n1-001");
        bytes32 proposal1 = keccak256("proposal-n1-001");
        bytes32 chatSeed1 = keccak256("seed-001");
        bytes32 operatorHash = keccak256("operador-n1-hash-01");
        bytes32 rationale1 = keccak256("aprovado-apos-revisao-n1");

        HumanDecisionInput memory decision1 = _signHumanDecision(
            receipt1,
            proposal1,
            HumanDecisionType.APPROVE,
            operatorHash,
            rationale1,
            CONSENT_N1_STANDARD,
            uint64(block.timestamp),
            OPERATOR_PK
        );

        (uint64 seq1, bytes32 parent1, bytes32 mmrRoot1) = episodeAnchor.anchorN1Episode(
            receipt1, proposal1, modelId, chatSeed1, CONSENT_N1_STANDARD, decision1
        );

        assertEq(seq1, 1);
        assertEq(parent1, bytes32(0));
        assertEq(mmrRoot1, receipt1);
        assertTrue(episodeAnchor.isEpisodeFinalized(receipt1));

        (bool finalized1, bytes32 vRoot1, bytes32 vProp1, HumanDecisionType vType1) =
            episodeAnchor.verifyFinalizedEpisode(receipt1);
        assertTrue(finalized1);
        assertEq(vRoot1, mmrRoot1);
        assertEq(vProp1, proposal1);
        assertEq(uint8(vType1), uint8(HumanDecisionType.APPROVE));

        // Segundo episódio encadeado (parentHash == receipt1 e MMR root combinada).
        bytes32 receipt2 = keccak256("receipt-n1-002");
        bytes32 proposal2 = keccak256("proposal-n1-002");
        bytes32 chatSeed2 = keccak256("seed-002");
        bytes32 rationale2 = keccak256("escalonado-para-especialista");

        HumanDecisionInput memory decision2 = _signHumanDecision(
            receipt2,
            proposal2,
            HumanDecisionType.ESCALATE,
            operatorHash,
            rationale2,
            CONSENT_N1_STANDARD,
            uint64(block.timestamp + 10),
            OPERATOR_PK
        );

        (uint64 seq2, bytes32 parent2, bytes32 mmrRoot2) = episodeAnchor.anchorN1Episode(
            receipt2, proposal2, modelId, chatSeed2, CONSENT_N1_STANDARD, decision2
        );

        assertEq(seq2, 2);
        assertEq(parent2, receipt1);
        assertEq(mmrRoot2, keccak256(abi.encodePacked(receipt1, receipt2)));

        N1EpisodeRecord memory rec2 = episodeAnchor.getFinalizedEpisodeByReceipt(receipt2);
        assertTrue(rec2.finalized);
        assertTrue(rec2.human_decision.finalized);
        assertEq(rec2.proposal_hash, proposal2);
        assertEq(uint8(rec2.human_decision.decision_type), uint8(HumanDecisionType.ESCALATE));
        assertEq(rec2.consent_scope, CONSENT_N1_STANDARD);
    }

    function test_stage1_rejects_unfinalized_receipt_and_invalid_human_signature() public {
        bytes32 unfinalizedReceipt = keccak256("receipt-nao-finalizado");

        assertFalse(episodeAnchor.isEpisodeFinalized(unfinalizedReceipt));
        (bool finalized, bytes32 mmrRoot,,) =
            episodeAnchor.verifyFinalizedEpisode(unfinalizedReceipt);
        assertFalse(finalized);
        assertEq(mmrRoot, bytes32(0));

        vm.expectRevert(
            abi.encodeWithSelector(N1EpisodeAnchor.EpisodeNotFinalized.selector, unfinalizedReceipt)
        );
        episodeAnchor.getFinalizedEpisodeByReceipt(unfinalizedReceipt);

        vm.expectRevert(abi.encodeWithSelector(N1EpisodeAnchor.SequenceNotFinalized.selector, 99));
        episodeAnchor.getFinalizedEpisode(99);

        // Assinatura humana adulterada deve reverter fail-closed.
        bytes32 modelId = versionRegistry.computeModelId(MODEL_NAME, V1);
        bytes32 proposalHash = keccak256("proposal-sig-invalida");
        HumanDecisionInput memory tampered = _signHumanDecision(
            unfinalizedReceipt,
            proposalHash,
            HumanDecisionType.APPROVE,
            keccak256("op-01"),
            keccak256("motivo"),
            CONSENT_N1_STANDARD,
            uint64(block.timestamp),
            OPERATOR_PK
        );
        tampered.signature[0] = bytes1(uint8(tampered.signature[0]) ^ 0xFF);

        vm.expectRevert(N1EpisodeAnchor.InvalidHumanDecisionSignature.selector);
        episodeAnchor.anchorN1Episode(
            unfinalizedReceipt,
            proposalHash,
            modelId,
            keccak256("seed"),
            CONSENT_N1_STANDARD,
            tampered
        );
    }

    // -------------------------------------------------------------------------
    // Estágio 3: SafetyPlane com guarda de PII e validação obrigatória de consent_scope
    // -------------------------------------------------------------------------

    function test_stage3_blocks_raw_pii_in_payload_fail_closed() public {
        // Caso A: CPF formatado no payload.
        Proposal memory pCpf =
            _stage3Proposal(bytes("sugestao-n1: titular CPF 123.456.789-01 sem mascaramento"));
        GateDecision memory dCpf = stage3Gate.evaluate(pCpf, _signProposal(pCpf));
        assertFalse(dCpf.approved);
        assertEq(dCpf.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(
            dCpf.receipt.safety_plane_decision.veto_hash,
            stage3Safety.computeVetoHash(pCpf, stage3Safety.VETO_REASON_RAW_PII_IN_PAYLOAD())
        );

        // Caso B: Endereço de e-mail bruto no payload.
        Proposal memory pEmail =
            _stage3Proposal(bytes("encaminhar resposta para cliente@exemplo.com.br"));
        GateDecision memory dEmail = stage3Gate.evaluate(pEmail, _signProposal(pEmail));
        assertFalse(dEmail.approved);
        assertEq(dEmail.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(
            dEmail.receipt.safety_plane_decision.veto_hash,
            stage3Safety.computeVetoHash(pEmail, stage3Safety.VETO_REASON_RAW_PII_IN_PAYLOAD())
        );
    }

    function test_stage3_blocks_missing_expired_revoked_and_incompatible_consent_scope() public {
        bytes memory cleanPayload = bytes("ticket_hash=0x9a8b7c6d;template=redefinicao-acesso");

        // 1. consent_scope ausente.
        Proposal memory pMissing = _stage3Proposal(cleanPayload);
        pMissing.consent_scope = bytes32(0);
        GateDecision memory dMissing = stage3Gate.evaluate(pMissing, _signProposal(pMissing));
        assertFalse(dMissing.approved);
        assertEq(dMissing.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(
            dMissing.receipt.safety_plane_decision.veto_hash,
            stage3Safety.computeVetoHash(pMissing, stage3Safety.VETO_REASON_CONSENT_SCOPE_MISSING())
        );

        // 2. consent_scope incompatível com action_type (BILLING_REFUND fora do escopo padrão).
        Proposal memory pIncompat = _stage3Proposal(cleanPayload);
        pIncompat.action_type = ACTION_BILLING_REFUND;
        GateDecision memory dIncompat = stage3Gate.evaluate(pIncompat, _signProposal(pIncompat));
        assertFalse(dIncompat.approved);
        assertEq(dIncompat.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(
            dIncompat.receipt.safety_plane_decision.veto_hash,
            stage3Safety.computeVetoHash(
                pIncompat, stage3Safety.VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE()
            )
        );

        // 3. pii_exposed == true em política que não permite PII.
        Proposal memory pNoPii = _stage3Proposal(cleanPayload);
        pNoPii.consent_scope = CONSENT_N1_NO_PII;
        pNoPii.pii_exposed = true;
        GateDecision memory dNoPii = stage3Gate.evaluate(pNoPii, _signProposal(pNoPii));
        assertFalse(dNoPii.approved);
        assertEq(dNoPii.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(
            dNoPii.receipt.safety_plane_decision.veto_hash,
            stage3Safety.computeVetoHash(pNoPii, stage3Safety.VETO_REASON_PII_WITHOUT_CONSENT())
        );

        // 4. Proposta válida com consent_scope ativo e payload sanitizado aprova.
        Proposal memory pValid = _stage3Proposal(cleanPayload);
        GateDecision memory dValid = stage3Gate.evaluate(pValid, _signProposal(pValid));
        assertTrue(dValid.approved);
        assertEq(dValid.reason_code, AgiN1ReasonCodes.APPROVED);

        // 5. consent_scope expirado bloqueia fail-closed.
        vm.warp(block.timestamp + 4000);
        GateDecision memory dExpired = stage3Gate.evaluate(pValid, _signProposal(pValid));
        assertFalse(dExpired.approved);
        assertEq(dExpired.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(
            dExpired.receipt.safety_plane_decision.veto_hash,
            stage3Safety.computeVetoHash(pValid, stage3Safety.VETO_REASON_CONSENT_SCOPE_EXPIRED())
        );

        // 6. consent_scope revogado bloqueia fail-closed mesmo antes da expiração.
        vm.warp(block.timestamp - 3000);
        stage3Safety.revokeConsentScope(CONSENT_N1_STANDARD);
        GateDecision memory dRevoked = stage3Gate.evaluate(pValid, _signProposal(pValid));
        assertFalse(dRevoked.approved);
        assertEq(dRevoked.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(
            dRevoked.receipt.safety_plane_decision.veto_hash,
            stage3Safety.computeVetoHash(pValid, stage3Safety.VETO_REASON_CONSENT_SCOPE_INVALID())
        );
    }

    // -------------------------------------------------------------------------
    // Estágio 3: ModelVersionRegistry pin / promote / resolve + replay histórico
    // -------------------------------------------------------------------------

    function test_stage3_model_registry_pin_promote_resolve_preserves_historical_replay() public {
        // V1 já está registrada, pinned e promovida no setUp.
        assertEq(versionRegistry.pinnedVersionOf(MODEL_NAME), V1);
        assertEq(versionRegistry.activeVersionOf(MODEL_NAME), V1);
        assertTrue(versionRegistry.isPinned(MODEL_NAME, V1));

        // Registra e promove V1.1 mantendo V1 pinned.
        versionRegistry.registerModel(MODEL_NAME, V1_1, MODEL_V1_1_ADDR);
        versionRegistry.promote(MODEL_NAME, V1_1);

        assertEq(versionRegistry.pinnedVersionOf(MODEL_NAME), V1);
        assertEq(versionRegistry.activeVersionOf(MODEL_NAME), V1_1);

        (address pinnedAddr, string memory pinnedVer, bool pinnedPromoted) =
            versionRegistry.resolvePinned(MODEL_NAME);
        assertEq(pinnedAddr, MODEL_V1_ADDR);
        assertEq(pinnedVer, V1);
        assertTrue(pinnedPromoted);

        // Registra V2, fixa V1.1 e promove V2.
        versionRegistry.registerModel(MODEL_NAME, V2, MODEL_V2_ADDR);
        versionRegistry.pin(MODEL_NAME, V1_1);
        versionRegistry.promote(MODEL_NAME, V2);

        assertEq(versionRegistry.pinnedVersionOf(MODEL_NAME), V1_1);
        assertEq(versionRegistry.activeVersionOf(MODEL_NAME), V2);

        // Replay histórico: todas as versões anteriores permanecem imutavelmente resolvíveis.
        (address r1, string memory ver1,) = versionRegistry.resolve(MODEL_NAME, V1);
        (address r11, string memory ver11,) = versionRegistry.resolve(MODEL_NAME, V1_1);
        (address r2, string memory ver2,) = versionRegistry.resolve(MODEL_NAME, V2);

        assertEq(r1, MODEL_V1_ADDR);
        assertEq(ver1, V1);
        assertEq(r11, MODEL_V1_1_ADDR);
        assertEq(ver11, V1_1);
        assertEq(r2, MODEL_V2_ADDR);
        assertEq(ver2, V2);

        // Histórico append-only completo.
        assertEq(versionRegistry.versionHistoryCount(MODEL_NAME), 3);
        assertEq(versionRegistry.versionHistoryAt(MODEL_NAME, 0), V1);
        assertEq(versionRegistry.versionHistoryAt(MODEL_NAME, 1), V1_1);
        assertEq(versionRegistry.versionHistoryAt(MODEL_NAME, 2), V2);

        // Aliases mutáveis são rejeitados em pin().
        vm.expectRevert(
            abi.encodeWithSelector(ModelVersionRegistry.InvalidModelVersion.selector, "stable")
        );
        versionRegistry.pin(MODEL_NAME, "stable");
    }
}

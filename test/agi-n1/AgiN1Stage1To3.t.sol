// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "@agievm/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {ISafetyPlane} from "@agievm/ISafetyPlane.sol";
import {SafetyPlane} from "@agievm/SafetyPlane.sol";
import {WormGraphReceiptAnchor} from "@agievm/WormGraphReceiptAnchor.sol";
import {SeamS7Stub} from "@agievm-test/mocks/SafetyPlaneStub.sol";
import {HumanDecisionInput, HumanDecisionType, N1EpisodeRecord} from "@agi-n1/AgiN1Types.sol";
import {N1EpisodeAnchor} from "@agi-n1/N1EpisodeAnchor.sol";

/// @title AgiN1Stage1To3Test
/// @notice Suíte Foundry cobrindo Estágio 1 (N1EpisodeAnchor + MMR + HumanDecision) e
///         Estágio 3 (SafetyPlane com guarda de PII/consent_scope e ModelRegistry pin/promote/resolve).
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

    bytes32 private constant ACTION_N1_SUGGEST = keccak256("N1_TICKET_SUGGESTION");
    bytes32 private constant ACTION_BILLING_REFUND = keccak256("BILLING_REFUND");

    bytes32 private constant CONSENT_N1_STANDARD = keccak256("consent-n1-atendimento-v1");
    bytes32 private constant CONSENT_N1_NO_PII = keccak256("consent-n1-sem-pii-v1");
    bytes32 private constant PII_COMMITMENT = keccak256("pii-commitment-stage3");
    bytes32 private constant REGULATORY_TRAIL = keccak256("DECRETO_13135_2026_STAGE3");

    ECDSAVerifier private verifier;
    AegisPolicyRegistry private policyRegistry;
    ModelRegistry private modelRegistry;
    WormGraphReceiptAnchor private wormGraph;
    N1EpisodeAnchor private episodeAnchor;
    SafetyPlane private safetyPlane;
    AgiN1GateFacade private stage3Gate;

    bytes32 private modelV1Id;
    address private agentSigner;
    address private operatorSigner;
    address private safetySigner;

    function setUp() public {
        vm.warp(1_760_000_000);

        agentSigner = vm.addr(AGENT_PK);
        operatorSigner = vm.addr(OPERATOR_PK);
        safetySigner = vm.addr(SAFETY_SIGNER_PK);

        verifier = new ECDSAVerifier();
        policyRegistry = new AegisPolicyRegistry();
        modelRegistry = new ModelRegistry();

        modelV1Id =
            modelRegistry.registerModelVersion(MODEL_NAME, V1, MODEL_V1_ADDR, keccak256("agi-n1-stage1to3-prereg-v1"));
        modelRegistry.setGateAdapter(address(this));
        modelRegistry.pinModelVersion(MODEL_NAME, V1);
        modelRegistry.promote(MODEL_NAME, V1);

        wormGraph = new WormGraphReceiptAnchor(address(0));
        episodeAnchor = new N1EpisodeAnchor(wormGraph, verifier);
        wormGraph.setActionGate(address(episodeAnchor));

        uint256 policyVersionNum = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_N1_SUGGEST,
            uint64(vm.getBlockTimestamp() + 365 days),
            keccak256("agi-n1-stage3-policy")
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
                policyBundleHash: keccak256("agi-n1-stage3-policy"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelV1Id, true);
        safetyPlane.setStrictConsentRegistry(true);

        safetyPlane.registerConsentScope(
            CONSENT_N1_STANDARD, true, uint64(vm.getBlockTimestamp() + 3600), ACTION_N1_SUGGEST
        );
        safetyPlane.registerConsentScope(
            CONSENT_N1_NO_PII, false, uint64(vm.getBlockTimestamp() + 3600), ACTION_N1_SUGGEST
        );

        stage3Gate = new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, POLICY_ID, POLICY_VERSION, 5000, 8000, 1);
        safetyPlane.setAuthorizedGate(address(stage3Gate));
        stage3Gate.setSeamS7(new SeamS7Stub());
        stage3Gate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(agentSigner), true);
    }

    uint256 private nextNonce = 1;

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
            receiptHash, proposalHash, decisionType, operatorIdHash, rationaleHash, consentScope, decidedAt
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

    function _stage3Proposal(bytes32 proposalHash, bytes memory payload)
        internal
        returns (AgiN1GateFacade.Proposal memory p)
    {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("episode-mmr-ref-001");

        p = AgiN1GateFacade.Proposal({
            proposalHash: proposalHash,
            modelId: modelV1Id,
            modelName: MODEL_NAME,
            modelVersion: V1,
            contextHash: keccak256("context-n1-ticket-42"),
            payload: payload,
            actionType: ACTION_N1_SUGGEST,
            riskScore: 2000,
            isWriteAction: false,
            evidenceRefs: refs,
            evidenceCoverage: 9200,
            pubkey: abi.encodePacked(agentSigner),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            nonce: nextNonce++
        });
    }

    function _defaultCompliance() internal pure returns (AgiN1GateFacade.ComplianceContext memory) {
        return AgiN1GateFacade.ComplianceContext({
            consentScope: CONSENT_N1_STANDARD,
            piiCommitment: PII_COMMITMENT,
            regulatoryTrailHash: REGULATORY_TRAIL,
            piiExposed: false,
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
        bytes32 digest = stage3Gate.computeSigningDigest(p, ctx);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AGENT_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    // -------------------------------------------------------------------------
    // Estágio 1: Ancoragem MMR de propostas N1 e HumanDecision
    // -------------------------------------------------------------------------

    function test_stage1_anchor_n1_episode_and_human_decision_mmr() public {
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
            uint64(vm.getBlockTimestamp()),
            OPERATOR_PK
        );

        (uint64 seq1, bytes32 parent1, bytes32 mmrRoot1) =
            episodeAnchor.anchorN1Episode(receipt1, proposal1, modelV1Id, chatSeed1, CONSENT_N1_STANDARD, decision1);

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
            uint64(vm.getBlockTimestamp() + 10),
            OPERATOR_PK
        );

        (uint64 seq2, bytes32 parent2, bytes32 mmrRoot2) =
            episodeAnchor.anchorN1Episode(receipt2, proposal2, modelV1Id, chatSeed2, CONSENT_N1_STANDARD, decision2);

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
        (bool finalized, bytes32 mmrRoot,,) = episodeAnchor.verifyFinalizedEpisode(unfinalizedReceipt);
        assertFalse(finalized);
        assertEq(mmrRoot, bytes32(0));

        vm.expectRevert(abi.encodeWithSelector(N1EpisodeAnchor.EpisodeNotFinalized.selector, unfinalizedReceipt));
        episodeAnchor.getFinalizedEpisodeByReceipt(unfinalizedReceipt);

        vm.expectRevert(abi.encodeWithSelector(N1EpisodeAnchor.SequenceNotFinalized.selector, 99));
        episodeAnchor.getFinalizedEpisode(99);

        bytes32 proposalHash = keccak256("proposal-sig-invalida");
        HumanDecisionInput memory tampered = _signHumanDecision(
            unfinalizedReceipt,
            proposalHash,
            HumanDecisionType.APPROVE,
            keccak256("op-01"),
            keccak256("motivo"),
            CONSENT_N1_STANDARD,
            uint64(vm.getBlockTimestamp()),
            OPERATOR_PK
        );
        tampered.signature[0] = bytes1(uint8(tampered.signature[0]) ^ 0xFF);

        vm.expectRevert(N1EpisodeAnchor.InvalidHumanDecisionSignature.selector);
        episodeAnchor.anchorN1Episode(
            unfinalizedReceipt, proposalHash, modelV1Id, keccak256("seed"), CONSENT_N1_STANDARD, tampered
        );
    }

    // -------------------------------------------------------------------------
    // Estágio 3: SafetyPlane com guarda de PII e validação obrigatória de consent_scope
    // -------------------------------------------------------------------------

    function test_stage3_blocks_raw_pii_in_payload_fail_closed() public {
        AgiN1GateFacade.ComplianceContext memory ctx = _defaultCompliance();

        // Caso A: CPF formatado no payload.
        AgiN1GateFacade.Proposal memory pCpf = _stage3Proposal(
            keccak256("stage3-pii-cpf"), bytes("sugestao-n1: titular CPF 123.456.789-01 sem mascaramento")
        );
        AgiN1GateFacade.FacadeDecision memory dCpf =
            stage3Gate.evaluateProposalWithCompliance(pCpf, ctx, _signProposal(pCpf, ctx));
        assertFalse(dCpf.approved);
        assertEq(dCpf.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(
            dCpf.receipt.safetyVetoHash,
            safetyPlane.computeComplianceVetoHash(
                pCpf.proposalHash,
                ReasonCodes.REJECTED_COMPLIANCE_VIOLATION,
                safetyPlane.VETO_REASON_RAW_PII_IN_PAYLOAD()
            )
        );

        // Caso B: Endereço de e-mail bruto no payload.
        AgiN1GateFacade.Proposal memory pEmail =
            _stage3Proposal(keccak256("stage3-pii-email"), bytes("encaminhar resposta para cliente@exemplo.com.br"));
        AgiN1GateFacade.FacadeDecision memory dEmail =
            stage3Gate.evaluateProposalWithCompliance(pEmail, ctx, _signProposal(pEmail, ctx));
        assertFalse(dEmail.approved);
        assertEq(dEmail.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(
            dEmail.receipt.safetyVetoHash,
            safetyPlane.computeComplianceVetoHash(
                pEmail.proposalHash,
                ReasonCodes.REJECTED_COMPLIANCE_VIOLATION,
                safetyPlane.VETO_REASON_RAW_PII_IN_PAYLOAD()
            )
        );
    }

    function test_stage3_blocks_missing_expired_revoked_and_incompatible_consent_scope() public {
        bytes memory cleanPayload = bytes("ticket_hash=0x9a8b7c6d;template=redefinicao-acesso");

        // 1. consent_scope ausente.
        AgiN1GateFacade.Proposal memory pMissing = _stage3Proposal(keccak256("stage3-missing"), cleanPayload);
        AgiN1GateFacade.ComplianceContext memory ctxMissing = _defaultCompliance();
        ctxMissing.consentScope = bytes32(0);
        AgiN1GateFacade.FacadeDecision memory dMissing =
            stage3Gate.evaluateProposalWithCompliance(pMissing, ctxMissing, _signProposal(pMissing, ctxMissing));
        assertFalse(dMissing.approved);
        assertEq(dMissing.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(
            dMissing.receipt.safetyVetoHash,
            safetyPlane.computeComplianceVetoHash(
                pMissing.proposalHash,
                ReasonCodes.REJECTED_COMPLIANCE_VIOLATION,
                safetyPlane.VETO_REASON_CONSENT_SCOPE_MISSING()
            )
        );

        // 2. consent_scope incompatível com actionType.
        AgiN1GateFacade.Proposal memory pIncompat = _stage3Proposal(keccak256("stage3-incompat"), cleanPayload);
        pIncompat.actionType = ACTION_BILLING_REFUND;
        AgiN1GateFacade.ComplianceContext memory ctxDefault = _defaultCompliance();
        AgiN1GateFacade.FacadeDecision memory dIncompat =
            stage3Gate.evaluateProposalWithCompliance(pIncompat, ctxDefault, _signProposal(pIncompat, ctxDefault));
        assertFalse(dIncompat.approved);
        assertEq(dIncompat.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(
            dIncompat.receipt.safetyVetoHash,
            safetyPlane.computeComplianceVetoHash(
                pIncompat.proposalHash,
                ReasonCodes.REJECTED_COMPLIANCE_VIOLATION,
                safetyPlane.VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE()
            )
        );

        // 3. piiExposed == true em política que não permite PII.
        AgiN1GateFacade.Proposal memory pNoPii = _stage3Proposal(keccak256("stage3-nopii"), cleanPayload);
        AgiN1GateFacade.ComplianceContext memory ctxNoPii = _defaultCompliance();
        ctxNoPii.consentScope = CONSENT_N1_NO_PII;
        ctxNoPii.piiExposed = true;
        AgiN1GateFacade.FacadeDecision memory dNoPii =
            stage3Gate.evaluateProposalWithCompliance(pNoPii, ctxNoPii, _signProposal(pNoPii, ctxNoPii));
        assertFalse(dNoPii.approved);
        assertEq(dNoPii.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(
            dNoPii.receipt.safetyVetoHash,
            safetyPlane.computeComplianceVetoHash(
                pNoPii.proposalHash,
                ReasonCodes.REJECTED_COMPLIANCE_VIOLATION,
                safetyPlane.VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE()
            )
        );

        // 4. Proposta válida com consent_scope ativo e payload sanitizado aprova.
        AgiN1GateFacade.Proposal memory pValid = _stage3Proposal(keccak256("stage3-valid"), cleanPayload);
        AgiN1GateFacade.FacadeDecision memory dValid =
            stage3Gate.evaluateProposalWithCompliance(pValid, ctxDefault, _signProposal(pValid, ctxDefault));
        assertTrue(dValid.approved);
        assertEq(dValid.reasonCode, ReasonCodes.APPROVED);

        // 5. consent_scope expirado bloqueia fail-closed.
        vm.warp(vm.getBlockTimestamp() + 4000);
        pValid.nonce = nextNonce++;
        AgiN1GateFacade.FacadeDecision memory dExpired =
            stage3Gate.evaluateProposalWithCompliance(pValid, ctxDefault, _signProposal(pValid, ctxDefault));
        assertFalse(dExpired.approved);
        assertEq(dExpired.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(
            dExpired.receipt.safetyVetoHash,
            safetyPlane.computeComplianceVetoHash(
                pValid.proposalHash,
                ReasonCodes.REJECTED_COMPLIANCE_VIOLATION,
                safetyPlane.VETO_REASON_CONSENT_SCOPE_EXPIRED()
            )
        );

        // 6. consent_scope revogado bloqueia fail-closed mesmo antes da expiração.
        vm.warp(vm.getBlockTimestamp() - 3000);
        safetyPlane.revokeConsentScope(CONSENT_N1_STANDARD);
        pValid.nonce = nextNonce++;
        AgiN1GateFacade.FacadeDecision memory dRevoked =
            stage3Gate.evaluateProposalWithCompliance(pValid, ctxDefault, _signProposal(pValid, ctxDefault));
        assertFalse(dRevoked.approved);
        assertEq(dRevoked.reasonCode, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(
            dRevoked.receipt.safetyVetoHash,
            safetyPlane.computeComplianceVetoHash(
                pValid.proposalHash,
                ReasonCodes.REJECTED_COMPLIANCE_VIOLATION,
                safetyPlane.VETO_REASON_CONSENT_SCOPE_INVALID()
            )
        );
    }

    // -------------------------------------------------------------------------
    // Estágio 3: ModelRegistry pin / promote / resolve + replay histórico
    // -------------------------------------------------------------------------

    function test_stage3_model_registry_pin_promote_resolve_preserves_historical_replay() public {
        assertEq(modelRegistry.pinnedVersion(MODEL_NAME), V1);
        assertEq(modelRegistry.activeVersion(MODEL_NAME), V1);
        assertTrue(modelRegistry.isPinned(MODEL_NAME, V1));

        // Registra e promove V1.1 mantendo V1 pinned via gateAdapter vinculado.
        bytes32 v11Id = modelRegistry.registerAndPromote(MODEL_NAME, V1_1, MODEL_V1_1_ADDR);

        assertEq(modelRegistry.pinnedVersion(MODEL_NAME), V1);
        assertEq(modelRegistry.activeVersion(MODEL_NAME), V1_1);

        (address pinnedAddr, string memory pinnedVer, bytes32 pinnedId) = modelRegistry.resolvePinned(MODEL_NAME);
        assertEq(pinnedAddr, MODEL_V1_ADDR);
        assertEq(pinnedVer, V1);
        assertEq(pinnedId, modelV1Id);

        // Fixa V1.1 e registra/promove V2 via gateAdapter vinculado.
        modelRegistry.pinModelVersion(MODEL_NAME, V1_1);
        bytes32 v2Id = modelRegistry.registerAndPromote(MODEL_NAME, V2, MODEL_V2_ADDR);

        assertEq(modelRegistry.pinnedVersion(MODEL_NAME), V1_1);
        assertEq(modelRegistry.activeVersion(MODEL_NAME), V2);

        // Replay histórico: todas as versões anteriores permanecem imutavelmente resolvíveis por modelId.
        assertEq(modelRegistry.resolve(modelV1Id), MODEL_V1_ADDR);
        assertEq(modelRegistry.resolve(v11Id), MODEL_V1_1_ADDR);
        assertEq(modelRegistry.resolve(v2Id), MODEL_V2_ADDR);

        // Histórico append-only completo.
        assertEq(modelRegistry.versionHistoryCount(MODEL_NAME), 3);
        assertEq(modelRegistry.versionHistoryAt(MODEL_NAME, 0), V1);
        assertEq(modelRegistry.versionHistoryAt(MODEL_NAME, 1), V1_1);
        assertEq(modelRegistry.versionHistoryAt(MODEL_NAME, 2), V2);

        // Aliases mutáveis (incluindo maiúsculas e variantes novas) são rejeitados em pinModelVersion, registerAndPromote e promote.
        string[6] memory rejectedAliases = ["stable", "STABLE", "production", "canary", "staging", "main"];
        for (uint256 i = 0; i < rejectedAliases.length; i++) {
            string memory aliasVersion = rejectedAliases[i];
            vm.expectRevert(abi.encodeWithSelector(ModelRegistry.InvalidModelVersion.selector, aliasVersion));
            modelRegistry.pinModelVersion(MODEL_NAME, aliasVersion);

            vm.expectRevert(abi.encodeWithSelector(ModelRegistry.InvalidModelVersion.selector, aliasVersion));
            modelRegistry.registerAndPromote(MODEL_NAME, aliasVersion, MODEL_V2_ADDR);

            vm.expectRevert(abi.encodeWithSelector(ModelRegistry.InvalidModelVersion.selector, aliasVersion));
            modelRegistry.promote(MODEL_NAME, aliasVersion);
        }
    }
}

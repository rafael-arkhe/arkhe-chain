// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {BitLlmReceiptValidator} from "../src/BitLlmReceiptValidator.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IBitLlmReceiptValidator} from "../src/IBitLlmReceiptValidator.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IModelVersionPromotionTarget} from "../src/IModelVersionPromotionTarget.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title ActionGateOpenWeightAdvisoryOnlyTest
/// @notice Teste consumidor que garante rejeição fail-closed de qualquer efeito originado
///         de modelo `open-weight` no `ActionGate` (travado em `ADVISORY_ONLY`, sem mediação TEE),
///         além de exigir `provenanceHash` e `integrityHash` no `ModelRegistry`.
contract ActionGateOpenWeightAdvisoryOnlyTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-open-weight-advisory");
    bytes32 private constant OPEN_WEIGHT_MODEL_ID = keccak256("open-weight-llama-3-8b-v1");
    bytes32 private constant GATED_MODEL_ID = keccak256("arkhe-gated-model-v1");
    bytes32 private constant PROVENANCE_HASH = keccak256("hf://meta-llama/Llama-3-8B@rev:deadbeef");
    bytes32 private constant INTEGRITY_HASH = keccak256("sha256:open-weight-weights-canonical-v1");
    bytes32 private constant GATED_PROVENANCE_HASH = keccak256("arkhe://internal/gated-model@v1");
    bytes32 private constant GATED_INTEGRITY_HASH = keccak256("sha256:gated-model-weights-v1");
    bytes32 private constant PROPOSAL_HASH_1 = keccak256("proposal-open-weight-001");
    bytes32 private constant PROPOSAL_HASH_2 = keccak256("proposal-open-weight-002");
    bytes32 private constant PROPOSAL_HASH_3 = keccak256("proposal-open-weight-003");
    bytes private constant PROMPT = bytes("executar efeito a partir de modelo open-weight");
    bytes private constant DEFAULT_REPLY = bytes("resposta-bloqueada");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private openWeightModel;
    MockChatModel private gatedModel;
    ActionGate private gate;
    SeamS7Stub private seamS7;
    address private signer;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        openWeightModel = new MockChatModel("open-weight-mock", DEFAULT_REPLY, keccak256("salt-ow"));
        gatedModel = new MockChatModel("gated-mock", bytes("ok-gated"), keccak256("salt-gated"));

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        seamS7 = new SeamS7Stub();
        gate.setSeamS7(seamS7);
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (bytes memory sig)
    {
        bytes32 digest =
            gate.computeMessageHash(proposalHash, modelId, nonce, prompt, safetyPlane.currentPolicyEpoch().epochId);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _signRequestV2(ActionGate.ActionRequestV2 memory req) internal view returns (bytes memory sig) {
        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// @notice Teste consumidor principal: qualquer efeito originado de modelo `open-weight`
    ///         é rejeitado fail-closed no `ActionGate` com `REJECTED_OPEN_WEIGHT_ADVISORY_ONLY`
    ///         e zero chamadas a `IChatModel.chat()`.
    function testActionGateRejectsAnyEffectFromOpenWeightModel() public {
        vm.expectEmit(true, true, true, true, address(registry));
        emit IModelVersionPromotionTarget.OpenWeightBundleBound(
            OPEN_WEIGHT_MODEL_ID,
            PROVENANCE_HASH,
            INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY,
            true
        );
        registry.registerOpenWeightModel(
            OPEN_WEIGHT_MODEL_ID,
            address(openWeightModel),
            PROVENANCE_HASH,
            INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY
        );

        assertTrue(registry.isOpenWeightAdvisoryOnly(OPEN_WEIGHT_MODEL_ID));
        assertEq(registry.modelWeightsHash(OPEN_WEIGHT_MODEL_ID), INTEGRITY_HASH);

        IModelVersionPromotionTarget.OpenWeightBundleSpec memory spec =
            registry.openWeightBundleSpec(OPEN_WEIGHT_MODEL_ID);
        assertEq(spec.provenanceHash, PROVENANCE_HASH);
        assertEq(spec.integrityHash, INTEGRITY_HASH);
        assertEq(uint8(spec.allowedInterface), uint8(IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY));
        assertTrue(spec.isOpenWeight);
        assertTrue(spec.configured);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes memory sig = _signAction(PROPOSAL_HASH_1, OPEN_WEIGHT_MODEL_ID, 1, PROMPT);

        // 1. Entrypoint Stage 0 `executeAction`: deve falhar fechado com 0 chamadas a chat().
        vm.recordLogs();
        vm.expectCall(address(openWeightModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH_1,
            OPEN_WEIGHT_MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.reply.length, 0);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);
        assertEq(gate.lastFailureCause(), ReasonCodes.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY);
        assertEq(vm.getRecordedLogs().length, 0);

        // 2. Entrypoint V2 `executeRequestV2` (CHAT): rejeitado fail-closed com 0 chamadas a chat().
        ActionGate.ActionRequestV2 memory reqChat;
        reqChat.proposalHash = PROPOSAL_HASH_2;
        reqChat.modelId = OPEN_WEIGHT_MODEL_ID;
        reqChat.nonce = 1;
        reqChat.prompt = PROMPT;
        reqChat.pubkey = pubkey;
        reqChat.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        reqChat.actionType = ActionGate.ActionType.CHAT;
        reqChat.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        reqChat.signature = _signRequestV2(reqChat);

        ActionGate.GateResult memory resChat = gate.executeRequestV2(reqChat);
        assertFalse(resChat.approved);
        assertEq(resChat.reasonCode, ReasonCodes.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY);
        assertEq(gate.lastNonce(signerKey), 0);

        // 3. Entrypoint V2 `executeRequestV2` (TOOL_CALL): também rejeitado fail-closed.
        ActionGate.ActionRequestV2 memory reqTool;
        reqTool.proposalHash = PROPOSAL_HASH_3;
        reqTool.modelId = OPEN_WEIGHT_MODEL_ID;
        reqTool.nonce = 1;
        reqTool.prompt = PROMPT;
        reqTool.pubkey = pubkey;
        reqTool.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        reqTool.actionType = ActionGate.ActionType.TOOL_CALL;
        reqTool.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        reqTool.signature = _signRequestV2(reqTool);

        ActionGate.GateResult memory resTool = gate.executeRequestV2(reqTool);
        assertFalse(resTool.approved);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// @notice `ModelRegistry` exige `provenanceHash`, `integrityHash` e trava `ADVISORY_ONLY`
    ///         para modelos open-weight (sem permitir elevação para `GATED_EXECUTION`).
    function testModelRegistryEnforcesProvenanceIntegrityAndAdvisoryOnly() public {
        // Rejeita provenanceHash nulo.
        vm.expectRevert(IModelVersionPromotionTarget.InvalidProvenanceHash.selector);
        registry.registerOpenWeightModel(
            OPEN_WEIGHT_MODEL_ID,
            address(openWeightModel),
            bytes32(0),
            INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY
        );

        // Rejeita integrityHash nulo.
        vm.expectRevert(IModelVersionPromotionTarget.InvalidIntegrityHash.selector);
        registry.registerOpenWeightModel(
            OPEN_WEIGHT_MODEL_ID,
            address(openWeightModel),
            PROVENANCE_HASH,
            bytes32(0),
            IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY
        );

        // Rejeita tentativa de registrar open-weight com GATED_EXECUTION (sem mediação TEE).
        vm.expectRevert(IModelVersionPromotionTarget.OpenWeightRequiresAdvisoryOnly.selector);
        registry.registerOpenWeightModel(
            OPEN_WEIGHT_MODEL_ID,
            address(openWeightModel),
            PROVENANCE_HASH,
            INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION
        );

        // Rejeita bindOpenWeightBundleSpec com isOpenWeight=true e GATED_EXECUTION.
        registry.setModel(GATED_MODEL_ID, address(gatedModel));
        vm.expectRevert(IModelVersionPromotionTarget.OpenWeightRequiresAdvisoryOnly.selector);
        registry.bindOpenWeightBundleSpec(
            GATED_MODEL_ID,
            GATED_PROVENANCE_HASH,
            GATED_INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION,
            true
        );

        // Modelo não-open-weight com proveniência + integridade + GATED_EXECUTION executa normalmente.
        registry.bindOpenWeightBundleSpec(
            GATED_MODEL_ID,
            GATED_PROVENANCE_HASH,
            GATED_INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION,
            false
        );
        assertFalse(registry.isOpenWeightAdvisoryOnly(GATED_MODEL_ID));

        // Re-vincular o mesmo modelo falha fechado (append-only).
        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.OpenWeightBundleAlreadyBound.selector, GATED_MODEL_ID)
        );
        registry.bindOpenWeightBundleSpec(
            GATED_MODEL_ID,
            GATED_PROVENANCE_HASH,
            GATED_INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY,
            true
        );

        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory sig = _signAction(PROPOSAL_HASH_1, GATED_MODEL_ID, 1, PROMPT);
        vm.expectCall(address(gatedModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_HASH_1,
            GATED_MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
    }

    /// @notice Quando `requireProvenanceAndIntegrityOnActivate` está ativo, `promote()` falha
    ///         enquanto `provenanceHash` e `integrityHash` não forem vinculados.
    function testPromoteRequiresProvenanceAndIntegrityWhenEnabled() public {
        bytes32 preregHash = keccak256("prereg-v1");
        bytes32 modelId = registry.registerModelVersion("arkhe-core", "1.0.0", address(gatedModel), preregHash);
        registry.setRequireProvenanceAndIntegrityOnActivate(true);
        registry.setGateAdapter(address(this));

        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.MissingProvenanceOrIntegrity.selector, modelId)
        );
        registry.promote("arkhe-core", "1.0.0");

        registry.bindOpenWeightBundleSpec(
            modelId,
            GATED_PROVENANCE_HASH,
            GATED_INTEGRITY_HASH,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION,
            false
        );
        registry.promote("arkhe-core", "1.0.0");
        assertEq(registry.activeModelId(), modelId);
    }

    /// @notice Teste consumidor fail-closed: `ActionType.STATE_TRANSITION` de modelo open-weight
    ///         registrado via `bindModelWeightsHash` sem prova V2 nem recibo BitLLM/TEE e âncora
    ///         `WormGraphReceiptAnchor` deve falhar fechado (`REASON_AGENCY_THRESHOLD_DENIED` ou
    ///         `MissingAttestedEvidentiaryAnchor`), aprovando apenas com recibo BitLLM/TEE ancorado.
    function test_state_transition_open_weight_without_tee_or_anchor_reverts_fail_closed() public {
        bytes32 openModelId = keccak256("open-weight-state-transition-v1");
        bytes32 canonicalWeights = sha256("open-weight-state-transition-weights-v1");
        bytes32 skillId = keccak256("skill.openweight.state-transition.v1");
        bytes32 skillHash = sha256("skill-manifest-openweight-state-transition-v1");
        bytes32 actionScope = keccak256("scope:openweight:state-transition:v1");

        registry.setModel(openModelId, address(openWeightModel));
        registry.bindModelWeightsHash(openModelId, canonicalWeights);

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address skillGov = address(0x607E);
        policyReg.setGovernance(skillGov);
        vm.prank(skillGov);
        policyReg.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(policyReg);

        assertEq(
            uint256(gate.classifyAgencyThreshold(ActionGate.ActionType.STATE_TRANSITION)),
            uint256(ActionGate.AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE)
        );

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        ActionGate.ActionRequestV2 memory req;
        req.proposalHash = PROPOSAL_HASH_1;
        req.modelId = openModelId;
        req.nonce = 1;
        req.prompt = PROMPT;
        req.pubkey = pubkey;
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = gate.CAP_SKILL_PIN();
        req.skillId = skillId;
        req.skillHash = skillHash;
        req.actionType = ActionGate.ActionType.STATE_TRANSITION;
        req.actionScope = actionScope;
        req.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        req.signature = _signRequestV2(req);

        // 1. Sem CAP_PROOF_ENVELOPE/CAP_DUAL_FACTOR_BN254_TEE e sem recibo BitLLM/âncora:
        //    rejeita fail-closed com REASON_AGENCY_THRESHOLD_DENIED e zero chamadas a chat().
        vm.expectCall(address(openWeightModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory resDenied = gate.executeRequestV2(req);
        assertFalse(resDenied.approved);
        assertEq(resDenied.reasonCode, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
        assertEq(resDenied.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Com BitLlmReceiptValidator configurado, mas sem WormGraphReceiptAnchor:
        //    STATE_TRANSITION com recibo BitLLM deve reverter com MissingAttestedEvidentiaryAnchor.
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        gate.setBitLlmReceiptValidator(bitLlmValidator);

        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory validReceipt =
            _buildBitLlmReceipt(bitLlmValidator, PROPOSAL_HASH_1, openModelId, canonicalWeights);

        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2WithBitLlmReceipt(req, validReceipt);

        // 3. Com WormGraphReceiptAnchor e BitLlmReceiptValidator configurados, mas sem recibo BitLLM nem prova V2:
        //    STATE_TRANSITION em executeRequestV2 deve reverter com MissingAttestedEvidentiaryAnchor.
        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2(req);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(anchor.sequence(), 0);

        // 4. Controle positivo: STATE_TRANSITION com recibo BitLLM/TEE válido + WormGraphReceiptAnchor aprova e ancora.
        ActionGate.GateResult memory resOk = gate.executeRequestV2WithBitLlmReceipt(req, validReceipt);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertTrue(resOk.receiptHash != bytes32(0));
        assertEq(gate.lastNonce(signerKey), 1);
        assertEq(anchor.sequence(), 1);

        (
            bytes32 anchoredReceiptHash,
            bytes32 anchoredWeights,
            bytes32 anchoredTeeQuote,
            bytes32 anchoredPolicy,
            uint64 anchoredSeq,
            bytes32 anchoredMmrRoot
        ) = gate.receiptEvidentiaryAnchoring(resOk.receiptHash);
        assertEq(anchoredReceiptHash, resOk.receiptHash);
        assertEq(anchoredWeights, canonicalWeights);
        assertEq(anchoredTeeQuote, validReceipt.teeQuoteHash);
        assertEq(anchoredPolicy, validReceipt.microkernelPolicyHash);
        assertEq(anchoredSeq, 1);
        assertTrue(anchoredMmrRoot != bytes32(0));
    }

    function _buildBitLlmReceipt(
        BitLlmReceiptValidator bitLlmValidator,
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 weightsClaim
    ) internal pure returns (IBitLlmReceiptValidator.BitLlmInferenceReceipt memory receipt) {
        uint256 clientPk = 0xC11E17;
        uint256 serverPk = 0x5E20E2;
        address clientSigner = vm.addr(clientPk);
        address serverSigner = vm.addr(serverPk);
        bytes memory responseBytes = bytes("state-transition-open-weight-attested");
        bytes32 responseSha = sha256(responseBytes);
        uint64 promptTokens = 80;
        uint64 completionTokens = 20;
        uint64 accountedTokens = uint64((uint256(promptTokens) / 4) + uint256(completionTokens));
        bytes32 teeQuoteHash = keccak256("bitllm-state-transition-tee-quote-v1");
        bytes32 microkernelPolicyHash = keccak256("bitllm-state-transition-policy-v1");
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

    /// @notice Guardrail OW-G1 (fonte única imutável): rejeita sobrescrita via `setOpenWeightSpec`,
    ///         rejeita `weightsHash == 0` / `provenanceHash == 0`, deriva `openWeightSpec()` diretamente
    ///         de `_openWeightBundleSpecs` + `_modelWeightsHashes` e exige
    ///         `requiresProvenanceAndIntegrityOnActivate(modelId) == true` por padrão para modelos
    ///         open-weight ou com `weightsHash != 0`.
    function test_ow_g1_cannot_overwrite_or_zero_provenance_via_setOpenWeightSpec() public {
        bytes32 legacyModelId = keccak256("ow-g1-legacy-adapter-model-v1");
        registry.setModel(legacyModelId, address(openWeightModel));

        // 1. setOpenWeightSpec rejeita weightsHash == 0 (fail-closed).
        vm.expectRevert(ModelRegistry.InvalidWeightsHash.selector);
        registry.setOpenWeightSpec(legacyModelId, true, ModelRegistry.AllowedInterface.EPISTEMIC_ONLY, bytes32(0));

        // 2. setOpenWeightSpec rejeita elevar open-weight para INFRASTRUCTURAL_WITH_TEE.
        vm.expectRevert(IModelVersionPromotionTarget.OpenWeightRequiresAdvisoryOnly.selector);
        registry.setOpenWeightSpec(
            legacyModelId, true, ModelRegistry.AllowedInterface.INFRASTRUCTURAL_WITH_TEE, INTEGRITY_HASH
        );

        // 3. bindOpenWeightBundleSpec rejeita provenanceHash == 0 e integrityHash == 0.
        vm.expectRevert(IModelVersionPromotionTarget.InvalidProvenanceHash.selector);
        registry.bindOpenWeightBundleSpec(
            legacyModelId, bytes32(0), INTEGRITY_HASH, IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY, true
        );
        vm.expectRevert(IModelVersionPromotionTarget.InvalidIntegrityHash.selector);
        registry.bindOpenWeightBundleSpec(
            legacyModelId, PROVENANCE_HASH, bytes32(0), IModelVersionPromotionTarget.AgencyThreshold.ADVISORY_ONLY, true
        );

        // 4. Vinculação inicial via adaptador estrito setOpenWeightSpec popula fonte única + weightsHash.
        registry.setOpenWeightSpec(legacyModelId, true, ModelRegistry.AllowedInterface.EPISTEMIC_ONLY, INTEGRITY_HASH);
        assertEq(registry.modelWeightsHash(legacyModelId), INTEGRITY_HASH);
        assertTrue(registry.isOpenWeightAdvisoryOnly(legacyModelId));
        assertTrue(registry.requiresProvenanceAndIntegrityOnActivate(legacyModelId));

        ModelRegistry.OpenWeightSpec memory derived = registry.openWeightSpec(legacyModelId);
        assertTrue(derived.isOpenWeight);
        assertEq(uint8(derived.allowedInterface), uint8(ModelRegistry.AllowedInterface.EPISTEMIC_ONLY));
        assertEq(derived.weightsHash, INTEGRITY_HASH);

        IModelVersionPromotionTarget.OpenWeightBundleSpec memory bundle = registry.openWeightBundleSpec(legacyModelId);
        assertTrue(bundle.configured);
        assertTrue(bundle.provenanceHash != bytes32(0));
        assertEq(bundle.integrityHash, INTEGRITY_HASH);

        // 5. Qualquer tentativa de sobrescrever via setOpenWeightSpec reverte com OpenWeightSpecAlreadyBound.
        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.OpenWeightSpecAlreadyBound.selector, legacyModelId)
        );
        registry.setOpenWeightSpec(
            legacyModelId, false, ModelRegistry.AllowedInterface.INFRASTRUCTURAL_WITH_TEE, GATED_INTEGRITY_HASH
        );

        // 6. Consumidor ActionGate bloqueia fail-closed efeito do modelo vinculado via setOpenWeightSpec.
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory sig = _signAction(PROPOSAL_HASH_1, legacyModelId, 1, PROMPT);
        vm.expectCall(address(openWeightModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH_1,
            legacyModelId,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY);

        // 7. Modelo com weightsHash != 0 exige proveniência/integridade na ativação por padrão
        //    mesmo sem setRequireProvenanceAndIntegrityOnActivate(true).
        bytes32 preregHash = keccak256("ow-g1-default-activate-prereg");
        bytes32 weightedModelId =
            registry.registerModelVersion("arkhe-ow-weighted", "1.0.0", address(gatedModel), preregHash);
        registry.bindModelWeightsHash(weightedModelId, GATED_INTEGRITY_HASH);
        assertTrue(registry.requiresProvenanceAndIntegrityOnActivate(weightedModelId));
        registry.setGateAdapter(address(this));

        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.MissingProvenanceOrIntegrity.selector, weightedModelId)
        );
        registry.promote("arkhe-ow-weighted", "1.0.0");
    }
}

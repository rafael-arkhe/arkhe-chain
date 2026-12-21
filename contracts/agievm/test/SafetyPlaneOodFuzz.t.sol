// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title SafetyPlaneOodFuzzTest
/// @notice Suíte de fuzzing OOD (out-of-distribution) que comprova invariância fail-closed
///         do `SafetyPlane` sob `StrictSafetyContext` e garante a ordem
///         `safety plane -> gate -> execução` sem aprovações por omissão.
contract SafetyPlaneOodFuzzTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant WARDEN1_PK = 0x1111;
    uint256 private constant WARDEN2_PK = 0x2222;
    uint256 private constant WARDEN3_PK = 0x3333;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-ood-fuzz-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-ood-fuzz-v1");
    bytes32 private constant POLICY_HASH = keccak256("policy-ood-fuzz-doc-v1");
    bytes32 private constant MODEL_ID = keccak256("model-ood-fuzz-v1");
    bytes32 private constant ACTION_SCOPE = keccak256("scope:chat:ood-governed");
    bytes32 private constant ACTION_TYPE = keccak256("ACTION_CHAT_GOVERNED");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-ood-nominal-001");
    bytes32 private constant CONSENT_SCOPE = keccak256("consent:lgpd:ood-fuzz-v1");
    bytes32 private constant PII_COMMITMENT = keccak256("pii-commitment-sanitized-001");
    bytes32 private constant REGULATORY_TRAIL = keccak256("decree-13135-trail-001");
    uint256 private constant MODEL_MAX_GAS = 500_000;

    bytes private constant SAFE_PAYLOAD = bytes("consulta pseudonimizada sem pii bruto");
    bytes private constant DEFAULT_REPLY = bytes("resposta-nominal-ood-fuzz");
    bytes32 private constant FIXED_SEED = keccak256("seed-ood-fuzz");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    ActionGate private gate;

    address private signer;
    bytes32 private validSignerKey;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);
        validSignerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_SCOPE,
            uint64(block.timestamp + 86_400),
            POLICY_HASH
        );
        policyRegistry.registerClaim(
            PROPOSAL_HASH,
            AegisPolicyRegistry.ClaimKind.PREDICTION,
            POLICY_ID,
            1,
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("claim-content-ood-001")
        );

        verifier = new ECDSAVerifier();
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: true,
                requireActionScope: true,
                policyBundleHash: POLICY_HASH,
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setWindowConfig(60, 10);
        safetyPlane.setModelWindowBudget(MODEL_ID, 5);
        safetyPlane.setDefaultMaxGas(MODEL_MAX_GAS);
        safetyPlane.setModelMaxGas(MODEL_ID, MODEL_MAX_GAS);
        safetyPlane.registerConsentScope(CONSENT_SCOPE, true, uint64(block.timestamp + 86_400), ACTION_TYPE);

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-ood-fuzz", DEFAULT_REPLY, keccak256("salt-ood"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));
        safetyPlane.configureWardenTriumvirate(vm.addr(WARDEN1_PK), vm.addr(WARDEN2_PK), vm.addr(WARDEN3_PK));
    }

    function _nominalStrictContext() internal view returns (ISafetyPlane.StrictSafetyContext memory) {
        return ISafetyPlane.StrictSafetyContext({
            proposalHash: PROPOSAL_HASH,
            modelId: MODEL_ID,
            signerKey: validSignerKey,
            actionScope: ACTION_SCOPE,
            policyId: POLICY_ID,
            policyVersion: 1,
            chainId: block.chainid,
            requestedMaxGas: MODEL_MAX_GAS,
            actionType: ACTION_TYPE,
            compliance: ISafetyPlane.ComplianceContext({
                consentScope: CONSENT_SCOPE,
                piiCommitment: PII_COMMITMENT,
                regulatoryTrailHash: REGULATORY_TRAIL,
                piiExposed: true,
                piiSanitized: true,
                decree13135HumanOversight: true,
                lgpdAnonymizationOpinion: false
            })
        });
    }

    function _isStrictContextInPolicy(ISafetyPlane.StrictSafetyContext memory ctx) internal view returns (bool) {
        if (ctx.proposalHash != PROPOSAL_HASH) return false;
        if (ctx.modelId != MODEL_ID) return false;
        if (ctx.signerKey == bytes32(0)) return false;
        if (ctx.actionScope != ACTION_SCOPE) return false;
        if (ctx.policyId != POLICY_ID || ctx.policyVersion != 1) return false;
        if (ctx.chainId != block.chainid) return false;
        if (ctx.requestedMaxGas == 0 || ctx.requestedMaxGas > MODEL_MAX_GAS) return false;
        if (ctx.actionType != ACTION_TYPE) return false;
        if (!ctx.compliance.decree13135HumanOversight) return false;
        if (ctx.compliance.regulatoryTrailHash == bytes32(0)) return false;
        if (ctx.compliance.consentScope != CONSENT_SCOPE) return false;
        if (ctx.compliance.piiExposed && (!ctx.compliance.piiSanitized || ctx.compliance.piiCommitment == bytes32(0))) {
            return false;
        }
        return true;
    }

    /// @notice Controle positivo anti-vacuidade: contexto estrito nominal dentro da política é aprovado.
    function testNominalStrictContextApproved() public {
        ISafetyPlane.StrictSafetyContext memory ctx = _nominalStrictContext();

        (bool allowedView, bytes32 reasonView, bytes32 vetoView) = safetyPlane.isStrictContextAllowed(ctx, SAFE_PAYLOAD);
        assertTrue(allowedView, "contexto nominal estrito deve ser aprovado em view");
        assertEq(reasonView, ReasonCodes.APPROVED, "reasonCode nominal deve ser APPROVED");
        assertEq(vetoView, bytes32(0), "vetoReason nominal deve ser zero");

        (bool allowedEval, bytes32 reasonEval, bytes32 vetoEval) = safetyPlane.evaluateStrictAction(ctx, SAFE_PAYLOAD);
        assertTrue(allowedEval, "contexto nominal estrito deve ser aprovado em evaluateStrictAction");
        assertEq(reasonEval, ReasonCodes.APPROVED, "reasonCode transacional deve ser APPROVED");
        assertEq(vetoEval, bytes32(0), "vetoReason transacional deve ser zero");
    }

    /// @notice Fuzz OOD principal: qualquer contexto fora da política registrada falha fechado de forma determinística.
    function testFuzzUnexpectedContextAlwaysFailsClosed(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 signerKey,
        bytes32 actionScope,
        bytes32 policyId,
        uint256 policyVersion,
        uint256 chainId,
        uint256 requestedMaxGas,
        bytes32 actionType,
        bytes32 consentScope,
        bytes32 piiCommitment,
        bytes32 regulatoryTrailHash,
        uint8 flags
    ) public {
        ISafetyPlane.StrictSafetyContext memory ctx = ISafetyPlane.StrictSafetyContext({
            proposalHash: proposalHash,
            modelId: modelId,
            signerKey: signerKey,
            actionScope: actionScope,
            policyId: policyId,
            policyVersion: policyVersion,
            chainId: chainId,
            requestedMaxGas: requestedMaxGas,
            actionType: actionType,
            compliance: ISafetyPlane.ComplianceContext({
                consentScope: consentScope,
                piiCommitment: piiCommitment,
                regulatoryTrailHash: regulatoryTrailHash,
                piiExposed: (flags & 1) != 0,
                piiSanitized: (flags & 2) != 0,
                decree13135HumanOversight: (flags & 4) != 0,
                lgpdAnonymizationOpinion: (flags & 8) != 0
            })
        });

        // Garante que estamos no domínio OOD (ao menos um campo fora da política registrada).
        vm.assume(!_isStrictContextInPolicy(ctx));

        uint256 windowId = block.timestamp / safetyPlane.windowDuration();
        uint256 countBefore = safetyPlane.windowActionCount(ctx.modelId, windowId);

        (bool allowedView, bytes32 reasonView, bytes32 vetoView) = safetyPlane.isStrictContextAllowed(ctx, SAFE_PAYLOAD);
        assertFalse(allowedView, "contexto OOD jamais pode retornar allowed == true em isStrictContextAllowed");
        assertTrue(reasonView != ReasonCodes.APPROVED, "contexto OOD jamais pode retornar APPROVED");
        assertTrue(reasonView != bytes32(0), "reasonCode de veto deve ser nao nulo");
        assertTrue(vetoView != bytes32(0), "vetoReason deve ser nao nulo");

        (bool allowedEval, bytes32 reasonEval, bytes32 vetoEval) = safetyPlane.evaluateStrictAction(ctx, SAFE_PAYLOAD);
        assertFalse(allowedEval, "contexto OOD jamais pode retornar allowed == true em evaluateStrictAction");
        assertEq(reasonEval, reasonView, "evaluateStrictAction deve ser deterministico com isStrictContextAllowed");
        assertEq(vetoEval, vetoView, "vetoReason transacional deve coincidir com o view");
        assertEq(
            safetyPlane.windowActionCount(ctx.modelId, windowId),
            countBefore,
            "veto em evaluateStrictAction nao pode mutar o orcamento de rate-limit"
        );
    }

    /// @notice Fuzz direcionado de mutação única: zerar ou levar ao extremo qualquer campo isolado do contexto nominal
    ///         sempre resulta em veto, mesmo com `lgpdAnonymizationOpinion == true`.
    function testFuzzOodSingleFieldMutationAndExtremeValuesFailClosed(
        uint8 fieldIndex,
        bool useExtreme,
        bool opinionFlag
    ) public {
        ISafetyPlane.StrictSafetyContext memory ctx = _nominalStrictContext();
        ctx.compliance.lgpdAnonymizationOpinion = opinionFlag;

        uint8 selector = fieldIndex % 13;
        bytes32 extremeBytes = bytes32(type(uint256).max);

        if (selector == 0) {
            ctx.proposalHash = useExtreme ? extremeBytes : bytes32(0);
        } else if (selector == 1) {
            ctx.modelId = useExtreme ? extremeBytes : bytes32(0);
        } else if (selector == 2) {
            ctx.signerKey = bytes32(0);
        } else if (selector == 3) {
            ctx.actionScope = useExtreme ? extremeBytes : bytes32(0);
        } else if (selector == 4) {
            ctx.policyId = useExtreme ? extremeBytes : bytes32(0);
        } else if (selector == 5) {
            ctx.policyVersion = useExtreme ? type(uint256).max : 0;
        } else if (selector == 6) {
            ctx.chainId = useExtreme ? type(uint256).max : 0;
        } else if (selector == 7) {
            ctx.requestedMaxGas = useExtreme ? type(uint256).max : 0;
        } else if (selector == 8) {
            ctx.actionType = useExtreme ? extremeBytes : bytes32(0);
        } else if (selector == 9) {
            ctx.compliance.consentScope = useExtreme ? extremeBytes : bytes32(0);
        } else if (selector == 10) {
            ctx.compliance.piiExposed = true;
            ctx.compliance.piiSanitized = useExtreme ? false : true;
            ctx.compliance.piiCommitment = useExtreme ? PII_COMMITMENT : bytes32(0);
        } else if (selector == 11) {
            ctx.compliance.decree13135HumanOversight = false;
        } else {
            ctx.compliance.regulatoryTrailHash = bytes32(0);
        }

        (bool allowed, bytes32 reasonCode, bytes32 vetoReason) = safetyPlane.evaluateStrictAction(ctx, SAFE_PAYLOAD);
        assertFalse(allowed, "mutacao OOD/extrema de campo isolado nunca pode aprovar");
        assertTrue(reasonCode != ReasonCodes.APPROVED, "reasonCode deve indicar rejeicao");
        assertTrue(vetoReason != bytes32(0), "vetoReason deve ser preenchido");
    }

    /// @notice Verifica remoção dos ramos de aprovação por omissão nas funções diretas do `SafetyPlane`.
    function _commitEpochWithQuorum(ISafetyPlane.AtomicPolicyEpoch memory nextEpoch) internal {
        bytes32 actionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_ACTIVE_POLICY(), keccak256(abi.encode(nextEpoch)), safetyPlane.recoveryNonce()
        );
        address w1 = vm.addr(WARDEN1_PK);
        address w2 = vm.addr(WARDEN2_PK);
        vm.prank(w1);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(w2);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(w2);
        safetyPlane.commitAtomicPolicyEpoch(nextEpoch);
    }

    function testOmissionBranchesAreRejectedFailClosed() public {
        // 1. proposalHash ou modelId zerados nunca aprovam mesmo com requireRegisteredClaim = false.
        _commitEpochWithQuorum(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 2,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: POLICY_HASH,
                activatedAt: 0
            })
        );
        (bool zeroPropAllowed, bytes32 zeroPropReason) = safetyPlane.isActionAllowed(bytes32(0), MODEL_ID);
        assertFalse(zeroPropAllowed, "proposalHash == 0 deve falhar fechado");
        assertEq(zeroPropReason, ReasonCodes.REJECTED_POLICY_VIOLATION);

        (bool zeroModelAllowed, bytes32 zeroModelReason) = safetyPlane.isActionAllowed(PROPOSAL_HASH, bytes32(0));
        assertFalse(zeroModelAllowed, "modelId == 0 deve falhar fechado");
        assertEq(zeroModelReason, ReasonCodes.REJECTED_POLICY_VIOLATION);

        // 2. signerKey zerado falha fechado em evaluateAction.
        (bool zeroSignerAllowed, bytes32 zeroSignerReason) =
            safetyPlane.evaluateAction(PROPOSAL_HASH, MODEL_ID, bytes32(0), ACTION_SCOPE);
        assertFalse(zeroSignerAllowed, "signerKey == 0 deve falhar fechado");
        assertEq(zeroSignerReason, ReasonCodes.REJECTED_POLICY_VIOLATION);

        // 3. actionScope == bytes32(0) falha fechado em isActionAllowed com escopo e quando requireActionScope == true.
        _commitEpochWithQuorum(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 3,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: true,
                policyBundleHash: POLICY_HASH,
                activatedAt: 0
            })
        );
        (bool zeroScopeAllowed, bytes32 zeroScopeReason) =
            safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID, bytes32(0));
        assertFalse(zeroScopeAllowed, "actionScope == 0 deve falhar fechado");
        assertEq(zeroScopeReason, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);

        (bool omittedScopeAllowed, bytes32 omittedScopeReason) = safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assertFalse(omittedScopeAllowed, "escopo omitido deve falhar fechado quando requireActionScope == true");
        assertEq(omittedScopeReason, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);

        // 4. actionType == bytes32(0) nao pode contornar policy.purposeHash em evaluateCompliance.
        _commitEpochWithQuorum(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 4,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: POLICY_HASH,
                activatedAt: 0
            })
        );
        ISafetyPlane.ComplianceContext memory comp = _nominalStrictContext().compliance;
        (bool compAllowed, bytes32 compReason, bytes32 compVeto) =
            safetyPlane.evaluateCompliance(PROPOSAL_HASH, MODEL_ID, bytes32(0), SAFE_PAYLOAD, comp);
        assertFalse(compAllowed, "actionType == 0 nao pode aprovar por omissao quando purposeHash esta definido");
        assertEq(compReason, ReasonCodes.REJECTED_COMPLIANCE_VIOLATION);
        assertEq(compVeto, safetyPlane.VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE());
    }

    /// @notice Fuzz end-to-end: comprova ordem `safety plane -> gate -> execução` fail-closed no `ActionGate`.
    ///         Qualquer contexto OOD vetado pelo `SafetyPlane` jamais invoca `ECDSAVerifier.verify` nem `IChatModel.chat`
    ///         e jamais avança `lastNonce`.
    function testFuzzSafetyPlaneGateExecutionOrderRemainsFailClosed(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 actionScope,
        uint256 nonce
    ) public {
        // Garante entrada OOD fora da tupla nominal (PROPOSAL_HASH, MODEL_ID, ACTION_SCOPE).
        vm.assume(proposalHash != PROPOSAL_HASH || modelId != MODEL_ID || actionScope != ACTION_SCOPE);
        uint256 safeNonce = bound(nonce, 1, type(uint64).max);

        ActionGate.ActionRequestV2 memory req;
        req.proposalHash = proposalHash;
        req.modelId = modelId;
        req.nonce = safeNonce;
        req.prompt = SAFE_PAYLOAD;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.actionScope = actionScope;

        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);

        // Invariante `safety plane -> gate -> execucao`: nem verificador nem chat() podem ser chamados.
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeRequestV2(req);
        assertFalse(res.approved, "ActionGate deve rejeitar fail-closed contexto OOD vetado pelo SafetyPlane");
        assertTrue(res.reasonCode != ReasonCodes.APPROVED, "reasonCode do ActionGate nao pode ser APPROVED");
        assertEq(gate.lastNonce(validSignerKey), 0, "lastNonce nao pode avancar apos veto do SafetyPlane");
    }
}

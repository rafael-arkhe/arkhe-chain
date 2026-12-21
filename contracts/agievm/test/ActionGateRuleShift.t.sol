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

/// @notice Plano de segurança simulado que aprova `evaluateAction`, mas reverte em `currentPolicyEpoch()`.
contract RevertingEpochSafetyPlane is ISafetyPlane {
    function getGuardianRole(address) external pure override returns (GuardianRole) {
        return GuardianRole.NONE;
    }

    function getGuardianAi(GuardianRole) external pure override returns (address) {
        return address(0);
    }

    function getWardenTriumvirate() external pure override returns (address[3] memory) {
        return [address(0), address(0), address(0)];
    }

    function isWarden(address) external pure override returns (bool) {
        return false;
    }

    function isGuardianOrWarden(address) external pure override returns (bool) {
        return false;
    }

    function canPerformContainment(address, ContainmentDomain) external pure override returns (bool) {
        return false;
    }

    function getProposalHoldState(bytes32) external pure override returns (ProposalHoldState) {
        return ProposalHoldState.NONE;
    }

    function computeRecoveryActionHash(bytes32, bytes32, uint256) external pure override returns (bytes32) {
        return bytes32(0);
    }

    function computeRecoveryProofDigest(bytes32, bytes32, uint64) external pure override returns (bytes32) {
        return bytes32(0);
    }

    function verifyRecoveryProof(EnvelopeRecoveryProof calldata) external pure override returns (bool) {
        return false;
    }

    function tripCircuitBreaker() external pure override {}
    function pauseModel(bytes32) external pure override {}
    function placeProposalHold(bytes32, bytes32) external pure override {}
    function approveRecoveryAction(bytes32) external pure override {}
    function disarmCircuitBreaker(EnvelopeRecoveryProof calldata) external pure override {}
    function unpauseModel(bytes32, EnvelopeRecoveryProof calldata) external pure override {}
    function releaseProposalHold(bytes32, EnvelopeRecoveryProof calldata) external pure override {}
    function rotateWarden(uint8, address) external pure override {}

    function commitAtomicPolicyEpoch(AtomicPolicyEpoch calldata) external pure override {
        revert("POLICY_EPOCH_UNAVAILABLE");
    }

    function currentPolicyEpoch() external pure override returns (AtomicPolicyEpoch memory) {
        revert("POLICY_EPOCH_UNAVAILABLE");
    }

    function isActionAllowed(bytes32, bytes32) external pure override returns (bool, bytes32) {
        return (true, ReasonCodes.APPROVED);
    }

    function isActionAllowed(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        return (true, ReasonCodes.APPROVED);
    }

    function evaluateAction(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        return (true, ReasonCodes.APPROVED);
    }

    function evaluateAction(bytes32, bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        return (true, ReasonCodes.APPROVED);
    }

    function consumeActionBudget(bytes32, bytes32, bytes32) external pure override returns (bool, bytes32) {
        return (true, ReasonCodes.APPROVED);
    }

    function getEffectiveMaxGas(bytes32) external pure override returns (uint256) {
        return 0;
    }

    function recordSignedSafetyVeto(bytes32, bytes32, bytes calldata, bytes calldata, bytes32)
        external
        pure
        override
        returns (bytes32)
    {
        return bytes32(0);
    }

    function getSignedSafetyVeto(bytes32) external pure override returns (SignedSafetyVeto memory) {
        SignedSafetyVeto memory empty;
        return empty;
    }

    function isConsentScopeActive(bytes32) external pure override returns (bool) {
        return true;
    }

    function strictConsentRegistry() external pure override returns (bool) {
        return false;
    }

    function prohibitedPiiScopes(bytes32) external pure override returns (bool) {
        return false;
    }

    function isAuthorizedAttendant(address) external pure override returns (bool) {
        return true;
    }

    function evaluateCompliance(bytes32, bytes32, bytes32, bytes calldata, ComplianceContext calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        return (true, ReasonCodes.APPROVED, bytes32(0));
    }

    function isStrictContextAllowed(StrictSafetyContext calldata, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        return (true, ReasonCodes.APPROVED, bytes32(0));
    }

    function evaluateStrictAction(StrictSafetyContext calldata, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32, bytes32)
    {
        return (true, ReasonCodes.APPROVED, bytes32(0));
    }
}

/// @title ActionGateRuleShiftTest
/// @notice Valida rejeição fail-closed de propostas com `policyEpoch` obsoleto após mudança de regra no `SafetyPlane`.
contract ActionGateRuleShiftTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    bytes32 private constant GATE_VERSION = keccak256("agievm-rule-shift-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-realtime-shift-v1");
    bytes32 private constant POLICY_SCOPE = keccak256("scope:realtime-shift");
    bytes32 private constant MODEL_ID = keccak256("chatevm-rule-shift-v1");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-rule-shift-001");
    bytes private constant PROMPT = bytes("executar proposta sujeita a policyEpoch");
    bytes private constant DEFAULT_REPLY = bytes("resposta-aprovada-epoch-vigente");
    bytes32 private constant FIXED_SEED = keccak256("seed-rule-shift-001");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    ActionGate private gate;
    SeamS7Stub private seamS7;
    address private signer;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);

        policyRegistry = new AegisPolicyRegistry();
        uint256 v1 = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            POLICY_SCOPE,
            uint64(block.timestamp + 86400),
            keccak256("policy-doc-v1")
        );

        verifier = new ECDSAVerifier();
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: v1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-doc-v1"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(MODEL_ID, true);

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-rule-shift", DEFAULT_REPLY, keccak256("salt-rule-shift"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        seamS7 = new SeamS7Stub();
        gate.setSeamS7(seamS7);
        safetyPlane.setAuthorizedGate(address(gate));
    }

    function _buildSignedV2Request(bytes32 proposalHash, uint256 nonce, uint64 policyEpoch)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory req)
    {
        req.proposalHash = proposalHash;
        req.modelId = MODEL_ID;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.actionScope = POLICY_SCOPE;
        req.policyEpoch = policyEpoch;

        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);
    }

    function _advanceSafetyPolicyRuleToNextEpoch() internal returns (uint64 newEpoch) {
        uint256 v2 = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            POLICY_SCOPE,
            uint64(block.timestamp + 86400),
            keccak256("policy-doc-v2-shifted")
        );
        ISafetyPlane.AtomicPolicyEpoch memory current = safetyPlane.currentPolicyEpoch();
        uint64 nextEpochId = current.epochId + 1;
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: nextEpochId,
                policyId: POLICY_ID,
                policyVersion: v2,
                requireRegisteredClaim: current.requireRegisteredClaim,
                requireActionScope: current.requireActionScope,
                policyBundleHash: keccak256(abi.encode("policy-doc-v2-shifted", nextEpochId)),
                activatedAt: 0
            })
        );
        return safetyPlane.currentPolicyEpoch().epochId;
    }

    /// @notice Cria proposta no epoch N, avança o policyEpoch para N+1 no SafetyPlane e valida rejeição fail-closed sem chamar chat().
    function testRejectsStaleProposalAfterRealtimeSafetyPolicyShift() public {
        uint64 epochN = safetyPlane.currentPolicyEpoch().epochId;
        assertGt(epochN, 0, "epoch inicial apos commitAtomicPolicyEpoch deve ser > 0");

        ActionGate.ActionRequestV2 memory staleReq = _buildSignedV2Request(PROPOSAL_HASH, 1, epochN);

        uint64 epochNPlus1 = _advanceSafetyPolicyRuleToNextEpoch();
        assertEq(epochNPlus1, epochN + 1, "mudanca de regra deve avancar policyEpoch para N+1");

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.record();
        ActionGate.GateResult memory res = gate.executeRequestV2(staleReq);
        (bytes32[] memory modelReads,) = vm.accesses(address(mockModel));
        uint256 chatCallCount = modelReads.length;

        assertFalse(res.approved, "proposta com policyEpoch obsoleto deve ser rejeitada");
        assertEq(
            res.reasonCode, ReasonCodes.REJECTED_STALE_POLICY_EPOCH, "reasonCode deve ser REJECTED_STALE_POLICY_EPOCH"
        );
        assertEq(chatCallCount, 0, "IChatModel.chat() nao pode ser invocado em rejeicao de policyEpoch");

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        assertEq(gate.lastNonce(signerKey), 0, "lastNonce nao deve ser mutado apos rejeicao");
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL, "estado terminal deve ser G_FAIL");
        assertEq(gate.lastFailureCause(), ReasonCodes.REJECTED_STALE_POLICY_EPOCH, "causa deve ser registrada");
    }

    /// @notice Confirma que proposta assinada com o novo policyEpoch N+1 é aprovada e invoca IChatModel.chat().
    function testApprovesFreshProposalAtCurrentPolicyEpoch() public {
        uint64 epochNPlus1 = _advanceSafetyPolicyRuleToNextEpoch();
        ActionGate.ActionRequestV2 memory freshReq = _buildSignedV2Request(PROPOSAL_HASH, 1, epochNPlus1);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        ActionGate.GateResult memory res = gate.executeRequestV2(freshReq);

        assertTrue(res.approved, "proposta assinada no policyEpoch vigente deve ser aprovada");
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.chatSeed, FIXED_SEED);
        assertEq(keccak256(res.reply), keccak256(DEFAULT_REPLY));
    }

    /// @notice Impede adulteração do campo policyEpoch em trânsito sem re-assinar a proposta.
    function testRejectsTamperedPolicyEpochWithoutResigning() public {
        uint64 epochN = safetyPlane.currentPolicyEpoch().epochId;
        ActionGate.ActionRequestV2 memory req = _buildSignedV2Request(PROPOSAL_HASH, 1, epochN);

        uint64 epochNPlus1 = _advanceSafetyPolicyRuleToNextEpoch();
        req.policyEpoch = epochNPlus1;

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeRequestV2(req);

        assertFalse(res.approved, "adulterar policyEpoch sem re-assinar deve falhar na assinatura");
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// @notice Confirma que o entrypoint Stage 0 também rejeita fail-closed policyEpoch obsoleto sem chamar chat().
    function testRejectsStage0StalePolicyEpochWithoutCallingChat() public {
        ISafetyPlane.AtomicPolicyEpoch memory current = safetyPlane.currentPolicyEpoch();
        uint64 epochN = current.epochId;
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, epochN);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        // Avança epoch via alteração atômica de regra em tempo real no SafetyPlane.
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: epochN + 1,
                policyId: current.policyId,
                policyVersion: current.policyVersion,
                requireRegisteredClaim: current.requireRegisteredClaim,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-doc-stage0-shifted"),
                activatedAt: 0
            })
        );
        assertEq(safetyPlane.currentPolicyEpoch().epochId, epochN + 1);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            epochN
        );

        assertFalse(res.approved, "Stage 0 com policyEpoch obsoleto deve ser rejeitado");
        assertEq(res.reasonCode, ReasonCodes.REJECTED_STALE_POLICY_EPOCH);
    }

    /// @notice Confirma modo fail-closed quando `safetyPlane.currentPolicyEpoch()` reverte.
    function testRejectsFailClosedWhenCurrentPolicyEpochReverts() public {
        RevertingEpochSafetyPlane brokenPlane = new RevertingEpochSafetyPlane();
        ActionGate brokenGate = new ActionGate(brokenPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        brokenGate.setSeamS7(seamS7);

        ActionGate.ActionRequestV2 memory req;
        req.proposalHash = PROPOSAL_HASH;
        req.modelId = MODEL_ID;
        req.nonce = 1;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.policyEpoch = 1;

        bytes32 digest = brokenGate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = brokenGate.executeRequestV2(req);

        assertFalse(res.approved, "falha ao ler currentPolicyEpoch() deve falhar fechado");
        assertEq(res.reasonCode, ReasonCodes.REJECTED_STALE_POLICY_EPOCH);
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IModelVersionPromotionTarget} from "../src/IModelVersionPromotionTarget.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title ActionGateRefutedModelTest
/// @notice Valida a rejeição fail-closed `REJECTED_MODEL_REFUTED` em `ActionGate.sol`,
///         garantindo zero chamadas a `IChatModel.chat()`, irreversibilidade append-only
///         em `ModelRegistry.sol` e preservação de `replay()` histórico.
contract ActionGateRefutedModelTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-refutation");
    bytes32 private constant MODEL_ID = keccak256("chatevm-refutable-v1");
    bytes32 private constant PROPOSAL_HASH_1 = keccak256("proposal-refute-001");
    bytes32 private constant PROPOSAL_HASH_2 = keccak256("proposal-refute-002");
    bytes32 private constant REFUTATION_HASH = keccak256("eval-evidence-refutation-digest-v1");
    bytes32 private constant REFUTATION_HASH_ALT = keccak256("eval-evidence-refutation-digest-v2");
    bytes32 private constant FIXED_SEED = keccak256("seed-historico-deterministico");
    bytes private constant PROMPT = bytes("verificar bloqueio fail-closed de modelo refutado");
    bytes private constant DEFAULT_REPLY = bytes("resposta-historica-valida");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    SeamS7Stub private seamS7;
    address private signer;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-refutable", DEFAULT_REPLY, keccak256("salt-refute"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        registry.setModel(MODEL_ID, address(mockModel));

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

    /// @notice Registra modelo, marca-o como refutado com digest de evidência e comprova
    ///         retorno `REJECTED_MODEL_REFUTED` com zero chamadas a `IChatModel.chat()`.
    function testRejectedRefutedModelNeverCallsChat() public {
        assertFalse(registry.isModelRefuted(MODEL_ID));
        assertEq(registry.modelRefutationHash(MODEL_ID), bytes32(0));

        vm.expectEmit(true, true, false, true, address(registry));
        emit IModelVersionPromotionTarget.ModelRefuted(MODEL_ID, REFUTATION_HASH);
        registry.refuteModel(MODEL_ID, REFUTATION_HASH);

        assertTrue(registry.isModelRefuted(MODEL_ID));
        assertEq(registry.modelRefutationHash(MODEL_ID), REFUTATION_HASH);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes memory sig = _signAction(PROPOSAL_HASH_1, MODEL_ID, 1, PROMPT);

        uint64 chatCallCount = 0;
        vm.recordLogs();
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), chatCallCount);
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH_1,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_MODEL_REFUTED);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.chatSeed, bytes32(0));
        assertEq(res.replyHash, bytes32(0));
        assertEq(res.reply.length, 0);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);
        assertEq(gate.lastFailureCause(), ReasonCodes.REJECTED_MODEL_REFUTED);
        assertEq(gate.proposalTerminalState(PROPOSAL_HASH_1), ReasonCodes.G_FAIL);
        assertEq(gate.proposalFailureCause(PROPOSAL_HASH_1), ReasonCodes.REJECTED_MODEL_REFUTED);
        assertEq(vm.getRecordedLogs().length, 0);

        // Também deve rejeitar fail-closed no entrypoint tipado executeRequestV2 com zero chamadas a chat().
        ActionGate.ActionRequestV2 memory reqV2;
        reqV2.proposalHash = PROPOSAL_HASH_2;
        reqV2.modelId = MODEL_ID;
        reqV2.nonce = 1;
        reqV2.prompt = PROMPT;
        reqV2.pubkey = pubkey;
        reqV2.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        reqV2.actionType = ActionGate.ActionType.CHAT;
        reqV2.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        reqV2.signature = _signRequestV2(reqV2);

        ActionGate.GateResult memory resV2 = gate.executeRequestV2(reqV2);
        assertFalse(resV2.approved);
        assertEq(resV2.reasonCode, ReasonCodes.REJECTED_MODEL_REFUTED);
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// @notice Comprova que a refutação é irreversível (append-only), bloqueia entradas inválidas
    ///         e preserva integralmente `resolve(modelId)` e `IChatModel.replay()` de recibos anteriores.
    function testRefutationIsIrreversibleAndPreservesHistoricalReplay() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // 1. Execução antes da refutação é aprovada e produz recibo com chatSeed.
        bytes memory sigBefore = _signAction(PROPOSAL_HASH_1, MODEL_ID, 1, PROMPT);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory beforeRes = gate.executeAction(
            PROPOSAL_HASH_1,
            MODEL_ID,
            1,
            PROMPT,
            sigBefore,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertTrue(beforeRes.approved);
        assertEq(beforeRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(beforeRes.chatSeed, FIXED_SEED);
        assertEq(gate.lastNonce(signerKey), 1);

        // 2. Validações fail-closed em refuteModel: não autorizado, modelo desconhecido e digest nulo.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.refuteModel(MODEL_ID, REFUTATION_HASH);

        bytes32 unknownModelId = keccak256("unknown-model-id");
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelNotRegistered.selector, unknownModelId));
        registry.refuteModel(unknownModelId, REFUTATION_HASH);

        vm.expectRevert(IModelVersionPromotionTarget.InvalidRefutationHash.selector);
        registry.refuteModel(MODEL_ID, bytes32(0));

        // 3. Refutação append-only é irreversível (não aceita segunda refutação nem sobrescrita).
        registry.refuteModel(MODEL_ID, REFUTATION_HASH);
        assertTrue(registry.isModelRefuted(MODEL_ID));
        assertEq(registry.modelRefutationHash(MODEL_ID), REFUTATION_HASH);

        vm.expectRevert(abi.encodeWithSelector(IModelVersionPromotionTarget.ModelAlreadyRefuted.selector, MODEL_ID));
        registry.refuteModel(MODEL_ID, REFUTATION_HASH_ALT);
        assertEq(registry.modelRefutationHash(MODEL_ID), REFUTATION_HASH);

        // 4. Mapeamento histórico e replay() de recibos anteriores permanecem integralmente verificáveis.
        address resolvedAddr = registry.resolve(MODEL_ID);
        assertEq(resolvedAddr, address(mockModel));
        IChatModel.Answer memory replayed = IChatModel(resolvedAddr).replay(PROMPT, beforeRes.chatSeed);
        assertEq(keccak256(replayed.reply), beforeRes.replyHash);
        assertEq(replayed.seed, beforeRes.chatSeed);

        // 5. Novas execuções após refutação falham fechado com REJECTED_MODEL_REFUTED e 0 chamadas a chat().
        bytes memory sigAfter = _signAction(PROPOSAL_HASH_2, MODEL_ID, 2, PROMPT);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory afterRes = gate.executeAction(
            PROPOSAL_HASH_2,
            MODEL_ID,
            2,
            PROMPT,
            sigAfter,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertFalse(afterRes.approved);
        assertEq(afterRes.reasonCode, ReasonCodes.REJECTED_MODEL_REFUTED);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// @notice Valida que `gateAdapter` autorizado pode refutar e que modelo refutado não pode ser promovido.
    function testGateAdapterCanRefuteAndRefutedModelCannotBePromoted() public {
        bytes32 preregHash = keccak256("prereg-refute-version-v1");
        bytes32 versionModelId = registry.registerModelVersion("arkhe-model", "1.0.0", address(mockModel), preregHash);

        address adapter = address(0xADAF);
        registry.setGateAdapter(adapter);

        vm.prank(adapter);
        vm.expectEmit(true, true, false, true, address(registry));
        emit IModelVersionPromotionTarget.ModelRefuted(versionModelId, REFUTATION_HASH);
        registry.refuteModel(versionModelId, REFUTATION_HASH);

        assertTrue(registry.isModelRefuted(versionModelId));
        assertEq(registry.modelRefutationHash(versionModelId), REFUTATION_HASH);

        vm.prank(adapter);
        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.ModelAlreadyRefuted.selector, versionModelId)
        );
        registry.promote("arkhe-model", "1.0.0");
    }
}

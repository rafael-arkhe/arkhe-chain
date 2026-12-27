// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {ISeamS7} from "../src/ISeamS7.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

contract CostAccountingSeamS7Stub is ISeamS7 {
    function verifySeamS7(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        pure
        override
        returns (bool approved, bytes32 reasonCode, bytes32 seamDigest)
    {
        return (
            true,
            ReasonCodes.APPROVED,
            keccak256(abi.encode("seam-s7-cost-accounting", proposalHash, modelId, messageHash, signerKey))
        );
    }
}

/// @dev Implementação determinística de IChatModel com consumo de gás configurável para validar `gasUsed`.
contract MeteredChatModel is IChatModel {
    uint256 public immutable workRounds;
    bytes32 public immutable salt;
    bytes private _reply;

    constructor(uint256 workRounds_, bytes32 salt_, bytes memory reply_) {
        workRounds = workRounds_;
        salt = salt_;
        _reply = reply_;
    }

    function chat(bytes calldata prompt) external view override returns (Answer memory) {
        bytes32 acc = keccak256(abi.encodePacked(salt, prompt));
        for (uint256 i = 0; i < workRounds; i++) {
            acc = keccak256(abi.encodePacked(acc, i));
        }
        return Answer({read: prompt, reply: _reply, seed: acc});
    }

    function replay(bytes calldata prompt, bytes32 seed) external view override returns (Answer memory) {
        return Answer({read: prompt, reply: _reply, seed: seed});
    }

    function card() external pure override returns (string memory) {
        return "metered-chatevm-cost-accounting";
    }
}

contract ActionGateCostAccountingTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-cost-accounting-v1");
    bytes32 private constant MODEL_ID = keccak256("chatevm-cost-model-v1");
    bytes32 private constant MODEL_ID_HEAVY = keccak256("chatevm-cost-model-heavy-v1");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-cost-accounting-001");
    bytes private constant PROMPT = bytes("Auditar custo computacional e seed deterministica no ActionGate.");
    bytes private constant DEFAULT_REPLY = bytes("recibo-auditado-ok");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    MeteredChatModel private heavyModel;
    ActionGate private gate;
    address private signer;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();

        mockModel = new MockChatModel("mock-chatevm-cost", DEFAULT_REPLY, keccak256("salt-cost-light"));
        heavyModel = new MeteredChatModel(200, keccak256("salt-cost-heavy"), DEFAULT_REPLY);

        registry.setModel(MODEL_ID, address(mockModel));
        registry.setModel(MODEL_ID_HEAVY, address(heavyModel));

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new CostAccountingSeamS7Stub());
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (bytes memory sig)
    {
        bytes32 digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _extractReceiptAnchored(Vm.Log[] memory logs)
        internal
        view
        returns (
            bool found,
            bytes32 receiptHash,
            bytes32 chatSeed,
            uint256 gasUsed,
            bytes32 replyHash,
            bytes32 gateVer,
            bytes32 policy,
            bytes32 scheme
        )
    {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == address(gate) && logs[i].topics[0] == ActionGate.ReceiptAnchored.selector) {
                found = true;
                receiptHash = logs[i].topics[1];
                (chatSeed, gasUsed, replyHash, gateVer, policy, scheme) =
                    abi.decode(logs[i].data, (bytes32, uint256, bytes32, bytes32, bytes32, bytes32));
                return (found, receiptHash, chatSeed, gasUsed, replyHash, gateVer, policy, scheme);
            }
        }
    }

    function testReceiptEventEmitsDeterministicSeedAndGasUsed() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // 1. Execução com modelo leve (MockChatModel)
        IChatModel.Answer memory directLight = IChatModel(address(mockModel)).chat(PROMPT);
        bytes memory sigLight = _signAction(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        vm.recordLogs();
        uint256 outerGasBefore = gasleft();
        ActionGate.GateResult memory resLight = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sigLight,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        uint256 outerGasAfter = gasleft();
        uint256 outerGasDelta = outerGasBefore - outerGasAfter;

        assertTrue(resLight.approved);
        assertEq(resLight.reasonCode, ReasonCodes.APPROVED);
        assertEq(resLight.chatSeed, directLight.seed);

        (
            bool foundLight,
            bytes32 receiptHashLight,
            bytes32 loggedSeedLight,
            uint256 loggedGasLight,
            bytes32 loggedReplyHashLight,
            bytes32 loggedGateVerLight,
            bytes32 loggedPolicyLight,
            bytes32 loggedSchemeLight
        ) = _extractReceiptAnchored(vm.getRecordedLogs());

        assertTrue(foundLight, "Evento ReceiptAnchored deve ser emitido");
        assertEq(receiptHashLight, resLight.receiptHash);
        assertEq(loggedSeedLight, directLight.seed, "chatSeed no log deve coincidir com IChatModel.chat()");
        assertGt(loggedGasLight, 0, "gasUsed emitido deve ser estritamente positivo");
        assertLt(loggedGasLight, outerGasDelta, "gasUsed de chat() deve ser consistente com gasBefore - gasAfter");
        assertEq(loggedReplyHashLight, keccak256(directLight.reply));
        assertEq(loggedGateVerLight, GATE_VERSION);
        assertEq(loggedPolicyLight, POLICY_ID);
        assertEq(loggedSchemeLight, ReasonCodes.SCHEME_ECDSA_SECP256K1);

        // 2. Execução com modelo de maior custo computacional (MeteredChatModel)
        //    Valida que gasUsed acompanha diretamente o custo real consumido por IChatModel.chat().
        uint256 directHeavyGasBefore = gasleft();
        IChatModel.Answer memory directHeavy = IChatModel(address(heavyModel)).chat(PROMPT);
        uint256 directHeavyGasUsed = directHeavyGasBefore - gasleft();

        bytes32 heavyProposal = keccak256("proposal-cost-accounting-heavy");
        bytes memory sigHeavy = _signAction(heavyProposal, MODEL_ID_HEAVY, 2, PROMPT);

        vm.recordLogs();
        ActionGate.GateResult memory resHeavy = gate.executeAction(
            heavyProposal,
            MODEL_ID_HEAVY,
            2,
            PROMPT,
            sigHeavy,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertTrue(resHeavy.approved);
        assertEq(resHeavy.chatSeed, directHeavy.seed);

        (bool foundHeavy,, bytes32 loggedSeedHeavy, uint256 loggedGasHeavy,,,,) =
            _extractReceiptAnchored(vm.getRecordedLogs());

        assertTrue(foundHeavy, "Evento ReceiptAnchored deve ser emitido para modelo pesado");
        assertEq(loggedSeedHeavy, directHeavy.seed, "chatSeed deterministico deve coincidir com MeteredChatModel");
        assertGt(loggedGasHeavy, loggedGasLight, "Modelo com mais trabalho em chat() deve reportar maior gasUsed");
        // O gasUsed medido dentro do ActionGate deve permanecer proximo da medicao direta de chat().
        assertApproxEqAbs(
            loggedGasHeavy, directHeavyGasUsed, 5_000, "gasUsed deve refletir gasBefore - gasAfter em chat()"
        );
    }

    function testActionReceiptV2EmitsMatchingSeedAndGasUsed() public {
        bytes memory pubkey = abi.encodePacked(signer);
        IChatModel.Answer memory directAnswer = IChatModel(address(heavyModel)).chat(PROMPT);

        ActionGate.ActionRequestV2 memory req;
        req.proposalHash = keccak256("proposal-cost-accounting-v2");
        req.modelId = MODEL_ID_HEAVY;
        req.nonce = 1;
        req.prompt = PROMPT;
        req.pubkey = pubkey;
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;

        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);

        vm.recordLogs();
        ActionGate.GateResult memory res = gate.executeRequestV2(req);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertTrue(res.approved);
        assertEq(res.chatSeed, directAnswer.seed);

        (bool foundV1,, bytes32 v1Seed, uint256 v1GasUsed,,,,) = _extractReceiptAnchored(logs);
        assertTrue(foundV1, "ReceiptAnchored deve ser emitido em executeRequestV2");

        bool foundV2;
        bytes32 v2Seed;
        uint256 v2GasUsed;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == address(gate) && logs[i].topics[0] == ActionGate.ActionReceiptV2Anchored.selector) {
                foundV2 = true;
                (, v2Seed, v2GasUsed,,,,,,,,,,,,,,,,) = abi.decode(
                    logs[i].data,
                    (
                        uint256,
                        bytes32,
                        uint256,
                        bytes32,
                        bytes32,
                        bytes32,
                        bytes32,
                        uint256,
                        uint8,
                        string,
                        bytes32,
                        bytes32,
                        bytes32,
                        bytes32,
                        bytes32,
                        uint256,
                        bytes32,
                        bytes32,
                        bytes32
                    )
                );
            }
        }

        assertTrue(foundV2, "ActionReceiptV2Anchored deve ser emitido em executeRequestV2");
        assertEq(v2Seed, directAnswer.seed);
        assertEq(v1Seed, v2Seed);
        assertGt(v2GasUsed, 0);
        assertEq(v1GasUsed, v2GasUsed, "ReceiptAnchored e ActionReceiptV2Anchored devem reportar o mesmo gasUsed");
    }

    function testRejectedActionEmitsNoReceiptOrGasAccounting() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory invalidSig = new bytes(65);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            invalidSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        (bool found,,,,,,,) = _extractReceiptAnchored(vm.getRecordedLogs());
        assertFalse(found, "Acao rejeitada nao pode emitir ReceiptAnchored");
    }

    function testUnsetOrRevertingMaxGasFailsClosedWithoutCallingChat() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encode(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        uint64 epochId = gate.safetyPlane().currentPolicyEpoch().epochId;

        // 1. effectiveMaxGas == 0 (nao configurado) deve falhar fechado sem chamar IChatModel.chat()
        safetyPlane.setEffectiveMaxGas(0);
        bytes32 unsetProposal = keccak256("proposal-max-gas-unset");
        bytes memory sigUnset = _signAction(unsetProposal, MODEL_ID, 1, PROMPT);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.GateResult memory resUnset = gate.executeAction(
            unsetProposal, MODEL_ID, 1, PROMPT, sigUnset, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1, epochId
        );

        assertFalse(resUnset.approved, "maxGas == 0 deve falhar fechado");
        assertEq(resUnset.reasonCode, ReasonCodes.REJECTED_MAX_GAS_UNSET);
        assertEq(resUnset.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0, "Nonce nao pode avancar quando maxGas == 0");
        (bool foundUnset,,,,,,,) = _extractReceiptAnchored(vm.getRecordedLogs());
        assertFalse(foundUnset, "maxGas == 0 nao pode emitir ReceiptAnchored");

        // 2. effectiveMaxGas revertendo deve falhar fechado sem chamar IChatModel.chat()
        safetyPlane.setEffectiveMaxGas(1_500_000);
        safetyPlane.setRevertEffectiveMaxGas(true);
        bytes32 revertProposal = keccak256("proposal-max-gas-reverts");
        bytes memory sigRevert = _signAction(revertProposal, MODEL_ID, 1, PROMPT);

        vm.recordLogs();
        ActionGate.GateResult memory resRevert = gate.executeAction(
            revertProposal, MODEL_ID, 1, PROMPT, sigRevert, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1, epochId
        );

        assertFalse(resRevert.approved, "Reversao em effectiveMaxGas deve falhar fechado");
        assertEq(resRevert.reasonCode, ReasonCodes.REJECTED_MAX_GAS_UNSET);
        assertEq(resRevert.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0, "Nonce nao pode avancar quando effectiveMaxGas reverte");
        (bool foundRevert,,,,,,,) = _extractReceiptAnchored(vm.getRecordedLogs());
        assertFalse(foundRevert, "Reversao em effectiveMaxGas nao pode emitir ReceiptAnchored");
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {ISeamS7} from "../src/ISeamS7.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

contract RevertingMaxGasSafetyPlane is SafetyPlaneStub {
    function effectiveMaxGas(bytes32) public pure override returns (uint256) {
        revert("MAX_GAS_UNAVAILABLE");
    }
}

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

        // 1. effectiveMaxGas == 0 deve falhar fechado com REJECTED_GAS_LIMIT_UNSET sem invocar chat().
        safetyPlane.setDefaultMaxGas(0);
        bytes32 unsetProposal = keccak256("proposal-unset-max-gas");
        bytes memory unsetSig = _signAction(unsetProposal, MODEL_ID, 1, PROMPT);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();
        ActionGate.GateResult memory unsetRes = gate.executeAction(
            unsetProposal,
            MODEL_ID,
            1,
            PROMPT,
            unsetSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(unsetRes.approved, "maxGas == 0 deve ser rejeitado em modo fail-closed");
        assertEq(unsetRes.reasonCode, ReasonCodes.REJECTED_GAS_LIMIT_UNSET);
        assertEq(gate.lastNonce(signerKey), 0, "nonce nao deve avancar quando maxGas == 0");
        (bool foundUnset,,,,,,,) = _extractReceiptAnchored(vm.getRecordedLogs());
        assertFalse(foundUnset, "rejeicao por maxGas == 0 nao pode emitir ReceiptAnchored");

        // 2. Revert em effectiveMaxGas deve falhar fechado com REJECTED_GAS_LIMIT_UNSET sem invocar chat().
        RevertingMaxGasSafetyPlane revertingPlane = new RevertingMaxGasSafetyPlane();
        ActionGate revertingGate = new ActionGate(revertingPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        revertingGate.setSeamS7(new CostAccountingSeamS7Stub());

        bytes32 revertProposal = keccak256("proposal-reverting-max-gas");
        uint64 revertEpoch = revertingPlane.currentPolicyEpoch().epochId;
        bytes32 revertDigest = revertingGate.computeMessageHash(revertProposal, MODEL_ID, 1, PROMPT, revertEpoch);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, revertDigest);
        bytes memory revertSig = abi.encodePacked(r, s, v);

        vm.recordLogs();
        ActionGate.GateResult memory revertRes = revertingGate.executeAction(
            revertProposal, MODEL_ID, 1, PROMPT, revertSig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1, revertEpoch
        );

        assertFalse(revertRes.approved, "revert em effectiveMaxGas deve falhar fechado");
        assertEq(revertRes.reasonCode, ReasonCodes.REJECTED_GAS_LIMIT_UNSET);
        assertEq(revertingGate.lastNonce(signerKey), 0, "nonce nao deve avancar quando effectiveMaxGas reverte");
        (bool foundRevert,,,,,,,) = _extractReceiptAnchored(vm.getRecordedLogs());
        assertFalse(foundRevert, "rejeicao por revert em effectiveMaxGas nao pode emitir ReceiptAnchored");
    }

    function testWindowGasBudgetRejectsHeavyModelExhaustion() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // Implanta SafetyPlane real para validar inicializacao de defaultMaxGas > 0 e orcamento economico de gas.
        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        uint256 policyVersion = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope-cost-gas-budget"),
            uint64(block.timestamp + 1 days),
            keccak256("policy-doc-cost-gas-budget")
        );

        SafetyPlane realPlane = new SafetyPlane(policyRegistry);
        assertGt(realPlane.defaultMaxGas(), 0, "SafetyPlane deve inicializar defaultMaxGas > 0 no construtor");

        realPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("bundle-cost-gas-budget"),
                activatedAt: uint64(block.timestamp)
            })
        );
        realPlane.setModelAllowed(MODEL_ID_HEAVY, true);

        ActionGate realGate = new ActionGate(realPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        realGate.setSeamS7(new CostAccountingSeamS7Stub());
        realPlane.setAuthorizedGate(address(realGate));

        // Mede custo real de MeteredChatModel(200, ...) e define orcamento de gas para comportar 2 chamadas,
        // mantendo o teto de contagem de acoes alto (100) para provar bloqueio pelo orcamento economico de gas.
        uint256 directHeavyGasBefore = gasleft();
        IChatModel(address(heavyModel)).chat(PROMPT);
        uint256 directHeavyGasUsed = directHeavyGasBefore - gasleft();
        uint256 gasBudget = (directHeavyGasUsed * 3) / 2;

        realPlane.setWindowConfig(3600, 100);
        realPlane.setDefaultWindowGasBudget(gasBudget);
        assertEq(realPlane.defaultWindowGasBudget(), gasBudget);

        uint64 epochId = realPlane.currentPolicyEpoch().epochId;
        uint256 windowId = block.timestamp / realPlane.windowDuration();

        // 1a chamada pesada: aprovada e contabiliza gas na janela.
        bytes32 p1 = keccak256("proposal-heavy-gas-1");
        bytes32 d1 = realGate.computeMessageHash(p1, MODEL_ID_HEAVY, 1, PROMPT, epochId);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(SIGNER_PK, d1);
        ActionGate.GateResult memory res1 = realGate.executeAction(
            p1,
            MODEL_ID_HEAVY,
            1,
            PROMPT,
            abi.encodePacked(r1, s1, v1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            epochId
        );
        assertTrue(res1.approved, "primeira chamada pesada dentro do orcamento deve ser aprovada");
        uint256 gasAfter1 = realPlane.windowGasUsed(MODEL_ID_HEAVY, windowId);
        assertGt(gasAfter1, 0, "windowGasUsed deve registrar gas consumido apos primeira chamada");
        assertLt(gasAfter1, gasBudget, "primeira chamada nao deve esgotar o orcamento de 1.5x");

        // 2a chamada pesada: aprovada e excede o orcamento economico da janela.
        bytes32 p2 = keccak256("proposal-heavy-gas-2");
        bytes32 d2 = realGate.computeMessageHash(p2, MODEL_ID_HEAVY, 2, PROMPT, epochId);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(SIGNER_PK, d2);
        ActionGate.GateResult memory res2 = realGate.executeAction(
            p2,
            MODEL_ID_HEAVY,
            2,
            PROMPT,
            abi.encodePacked(r2, s2, v2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            epochId
        );
        assertTrue(res2.approved, "segunda chamada iniciada abaixo do teto deve completar");
        uint256 gasAfter2 = realPlane.windowGasUsed(MODEL_ID_HEAVY, windowId);
        assertGe(gasAfter2, gasBudget, "duas chamadas pesadas devem esgotar o orcamento de gas da janela");
        assertEq(
            realPlane.windowActionCount(MODEL_ID_HEAVY, windowId), 2, "contagem de acoes ainda longe do teto de 100"
        );

        // 3a chamada pesada: bloqueada pelo orcamento economico de gas sem invocar IChatModel.chat.
        bytes32 p3 = keccak256("proposal-heavy-gas-3");
        bytes32 d3 = realGate.computeMessageHash(p3, MODEL_ID_HEAVY, 3, PROMPT, epochId);
        (uint8 v3, bytes32 r3, bytes32 s3) = vm.sign(SIGNER_PK, d3);

        vm.expectCall(address(heavyModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res3 = realGate.executeAction(
            p3,
            MODEL_ID_HEAVY,
            3,
            PROMPT,
            abi.encodePacked(r3, s3, v3),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            epochId
        );
        assertFalse(res3.approved, "terceira chamada apos esgotamento do orcamento de gas deve ser bloqueada");
        assertEq(res3.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);
    }
}

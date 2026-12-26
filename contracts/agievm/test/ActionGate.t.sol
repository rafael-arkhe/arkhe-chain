// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {BitLlmReceiptValidator} from "../src/BitLlmReceiptValidator.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IBitLlmReceiptValidator} from "../src/IBitLlmReceiptValidator.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {IModelVersionPromotionTarget} from "../src/IModelVersionPromotionTarget.sol";
import {IOpenACVerifier} from "../src/IOpenACVerifier.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {ISeamS6} from "../src/ISeamS6.sol";
import {LeanIMTPlus} from "../src/LeanIMTPlus.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS6AxiomaticCore} from "../src/SeamS6AxiomaticCore.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";
import {MockPhase0OpenACVerifier} from "./mocks/MockPhase0OpenACVerifier.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

contract RevertingAegisPolicyRegistry {
    function verifySkill(bytes32, bytes32) external pure returns (bool, bytes32) {
        revert("AEGIS_POLICY_REGISTRY_UNAVAILABLE");
    }
}

contract RevertingOpenACVerifier is IOpenACVerifier {
    function isProductionVerifier() external pure override returns (bool) {
        return true;
    }

    function verifyIdentity(IdentityProof calldata, bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("OPENAC_VERIFIER_UNAVAILABLE");
    }

    function verifyAndConsumeIdentity(IdentityProof calldata, bytes32, bytes32)
        external
        pure
        override
        returns (bool, bytes32)
    {
        revert("OPENAC_VERIFIER_UNAVAILABLE");
    }

    function isNullifierConsumed(address, bytes32, bytes32) external pure override returns (bool) {
        return false;
    }

    function currentRoot() external pure override returns (bytes32) {
        return bytes32(0);
    }

    function isKnownRoot(bytes32) external pure override returns (bool) {
        return false;
    }
}

contract ApprovingProofSchemeStub is IProofSchemeVerifier {
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool, bytes32)
    {
        return (true, ReasonCodes.APPROVED);
    }
}

contract AlwaysValidProofVerifier is IProofSchemeVerifier {
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool, bytes32)
    {
        return (true, ReasonCodes.APPROVED);
    }
}

contract MockSeamS6 is ISeamS6 {
    bytes32 public override constitutionalRoot;
    bool public allowed = true;
    bytes32 public reasonCode = ReasonCodes.APPROVED;
    bytes32 public quorumDigest = keccak256("l7-quorum-digest-v1");
    uint256 public evalCount;

    constructor(bytes32 root_) {
        constitutionalRoot = root_;
    }

    function setEvaluation(bool allowed_, bytes32 reasonCode_, bytes32 root_, bytes32 quorumDigest_) external {
        allowed = allowed_;
        reasonCode = reasonCode_;
        constitutionalRoot = root_;
        quorumDigest = quorumDigest_;
    }

    function evaluateSeamS6(bytes32, bytes32, bytes32) external override returns (SeamS6Evaluation memory evaluation) {
        evalCount++;
        return SeamS6Evaluation({
            allowed: allowed, reasonCode: reasonCode, constitutionalRoot: constitutionalRoot, quorumDigest: quorumDigest
        });
    }
}

contract RevertingSeamS6 is ISeamS6 {
    function constitutionalRoot() external pure override returns (bytes32) {
        revert("SEAM_S6_UNAVAILABLE");
    }

    function evaluateSeamS6(bytes32, bytes32, bytes32) external pure override returns (SeamS6Evaluation memory) {
        revert("SEAM_S6_UNAVAILABLE");
    }
}

contract ActionGateTest is Test {
    uint256 private constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant OTHER_PK = 0xB0B;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant MODEL_ID_ALT = keccak256("chatevm-mock-alt");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-001");
    bytes private constant PROMPT = bytes("verificar acao stage0");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage0-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage0-deterministica");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    SeamS7Stub private seamS7;
    address private signer;

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        uint256 gasUsed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    event SkillReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 skillId,
        bytes32 skillHash,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage0", DEFAULT_REPLY, keccak256("salt-1"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        registry.setModel(MODEL_ID, address(mockModel));
        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        seamS7 = new SeamS7Stub();
        gate.setSeamS7(seamS7);
    }

    function _signAction(uint256 pk, bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (bytes memory sig, bytes32 digest)
    {
        digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Assinatura válida aprova, chama IChatModel.chat() e emite ReceiptAnchored com chatSeed.
    function test_valid_signature_approves_and_calls_chat() public {
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        bytes32 expectedReplyHash = keccak256(DEFAULT_REPLY);
        bytes32 expectedReceiptHash = keccak256(
            abi.encode(
                PROPOSAL_HASH,
                MODEL_ID,
                uint256(1),
                FIXED_SEED,
                expectedReplyHash,
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        vm.expectEmit(true, true, true, false, address(gate));
        emit ReceiptAnchored(
            expectedReceiptHash,
            PROPOSAL_HASH,
            MODEL_ID,
            FIXED_SEED,
            0,
            expectedReplyHash,
            GATE_VERSION,
            POLICY_ID,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        vm.recordLogs();
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.chatSeed, FIXED_SEED);
        assertEq(res.replyHash, expectedReplyHash);
        assertEq(res.receiptHash, expectedReceiptHash);
        assertEq(keccak256(res.reply), expectedReplyHash);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        (
            bytes32 loggedSeed,
            uint256 loggedGasUsed,
            bytes32 loggedReplyHash,
            bytes32 loggedGateVersion,
            bytes32 loggedPolicyId,
            bytes32 loggedScheme
        ) = abi.decode(logs[0].data, (bytes32, uint256, bytes32, bytes32, bytes32, bytes32));
        assertEq(loggedSeed, FIXED_SEED);
        assertGt(loggedGasUsed, 0);
        assertEq(loggedReplyHash, expectedReplyHash);
        assertEq(loggedGateVersion, GATE_VERSION);
        assertEq(loggedPolicyId, POLICY_ID);
        assertEq(loggedScheme, ReasonCodes.SCHEME_ECDSA_SECP256K1);
    }

    /// 2. Assinatura inválida rejeita com REJECTED_INVALID_SIGNATURE e NÃO chama chat().
    function test_invalid_signature_rejects_and_does_not_call_chat() public {
        // Assina com outra chave privada que não corresponde ao pubkey informado.
        (bytes memory wrongSig,) = _signAction(OTHER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            wrongSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.chatSeed, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 3. Assinatura maleável (high-s) rejeita com REJECTED_INVALID_SIGNATURE e NÃO chama chat().
    function test_high_s_signature_rejects() public {
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);

        // Constrói assinatura maleável equivalente na metade superior da ordem secp256k1.
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory malleableSig = abi.encodePacked(r, highS, flippedV);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            malleableSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 4. Nonce repetido rejeita com REJECTED_REPLAY_NONCE e NÃO chama chat().
    function test_repeated_nonce_rejects_and_does_not_call_chat() public {
        (bytes memory sig1,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        // Primeira execução com nonce 1 deve aprovar.
        ActionGate.GateResult memory first = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(first.approved);

        // Reexecução com o mesmo nonce 1 deve rejeitar sem chamar chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory replayRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(replayRes.approved);
        assertEq(replayRes.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);
        assertEq(replayRes.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 5. Esquema não suportado (ED25519) rejeita antes da verificação com REJECTED_UNSUPPORTED_SIGNATURE_SCHEME e NÃO chama chat().
    function test_unsupported_scheme_rejects_before_verification() public {
        // Assinatura e pubkey propositalmente inválidos para ECDSA para provar rejeição antes da recuperação.
        bytes memory dummyEd25519Sig = hex"deadbeef";
        bytes memory dummyEd25519Pubkey = hex"1234";

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            dummyEd25519Sig,
            dummyEd25519Pubkey,
            ReasonCodes.SCHEME_ED25519,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 6. Veto do SafetyPlaneStub bloqueia execução com REJECTED_SAFETY_PLANE e NÃO chama chat().
    function test_safety_plane_veto_blocks_execution() public {
        assertTrue(safetyPlane.IS_STAGE0_STUB());
        safetyPlane.setProposalVeto(PROPOSAL_HASH, true);

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        // Nem o verificador de assinatura nem o modelo devem ser chamados após veto do SafetyPlane.
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_SAFETY_PLANE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// 7. Interface IChatModel corresponde exatamente ao whitepaper ChatEVM e ancora answer.seed no recibo.
    function test_chat_interface_matches_whitepaper() public {
        // Verifica seletores exatos das funções do whitepaper ChatEVM.
        assertEq(IChatModel.chat.selector, bytes4(keccak256("chat(bytes)")));
        assertEq(IChatModel.replay.selector, bytes4(keccak256("replay(bytes,bytes32)")));
        assertEq(IChatModel.card.selector, bytes4(keccak256("card()")));

        // Verifica retorno direto de Answer{read, reply, seed} via chat(), replay() e card().
        IChatModel model = IChatModel(address(mockModel));
        IChatModel.Answer memory directAnswer = model.chat(PROMPT);
        assertEq(keccak256(directAnswer.read), keccak256(PROMPT));
        assertEq(keccak256(directAnswer.reply), keccak256(DEFAULT_REPLY));
        assertEq(directAnswer.seed, FIXED_SEED);

        IChatModel.Answer memory replayAnswer = model.replay(PROMPT, directAnswer.seed);
        assertEq(keccak256(replayAnswer.read), keccak256(PROMPT));
        assertEq(keccak256(replayAnswer.reply), keccak256(DEFAULT_REPLY));
        assertEq(replayAnswer.seed, directAnswer.seed);
        assertEq(keccak256(bytes(model.card())), keccak256(bytes("mock-chatevm-stage0")));

        // Verifica que o ActionGate invoca chat(bytes) e ancora a seed exata em ReceiptAnchored.
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.recordLogs();
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertTrue(res.approved);
        assertEq(res.chatSeed, directAnswer.seed);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(gate));
        (
            bytes32 loggedSeed,
            uint256 loggedGasUsed,
            bytes32 loggedReplyHash,
            bytes32 loggedGateVersion,
            bytes32 loggedPolicyId,
            bytes32 loggedScheme
        ) = abi.decode(logs[0].data, (bytes32, uint256, bytes32, bytes32, bytes32, bytes32));
        assertEq(loggedSeed, directAnswer.seed);
        assertGt(loggedGasUsed, 0);
        assertEq(loggedReplyHash, keccak256(directAnswer.reply));
        assertEq(loggedGateVersion, GATE_VERSION);
        assertEq(loggedPolicyId, POLICY_ID);
        assertEq(loggedScheme, ReasonCodes.SCHEME_ECDSA_SECP256K1);
    }

    /// 8. ActionGate resolve modelId via ModelRegistry e invoca o contrato de modelo resolvido.
    function test_model_registry_resolves_model_id() public {
        bytes memory altReply = bytes("resposta-modelo-alternativo");
        bytes32 altSeed = keccak256("seed-modelo-alternativo");
        MockChatModel altModel = new MockChatModel("mock-chatevm-alt", altReply, keccak256("salt-alt"));
        altModel.setFixedSeed(true, altSeed);

        // Controle de acesso: endereço não-deployer não pode registrar modelo.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(MODEL_ID_ALT, address(altModel));

        // Deployer registra MODEL_ID_ALT -> altModel.
        registry.setModel(MODEL_ID_ALT, address(altModel));
        assertEq(registry.resolve(MODEL_ID_ALT), address(altModel));

        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID_ALT, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);

        // Deve chamar altModel e NÃO mockModel.
        vm.expectCall(address(altModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_ALT,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertTrue(res.approved);
        assertEq(res.chatSeed, altSeed);
        assertEq(res.replyHash, keccak256(altReply));
        assertEq(keccak256(res.reply), keccak256(altReply));
    }

    /// Fuzz 1: qualquer assinatura maleável (high-s) deve rejeitar com REJECTED_INVALID_SIGNATURE sem chamar chat().
    function testFuzz_high_s_signature_rejects(
        uint256 rawPk,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt
    ) public {
        uint256 pk = bound(rawPk, 1, SECP256K1_N - 1);
        nonce = bound(nonce, 1, type(uint256).max);

        address fuzzSigner = vm.addr(pk);
        bytes32 digest = gate.computeMessageHash(
            proposalHash, MODEL_ID, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);

        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes memory malleableSig = abi.encodePacked(r, highS, flippedV);
        bytes memory pubkey = abi.encodePacked(fuzzSigner);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            malleableSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.chatSeed, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// Fuzz 2: qualquer valor v fora de {27, 28} deve rejeitar com REJECTED_INVALID_SIGNATURE sem chamar chat().
    function testFuzz_invalid_v_rejects_without_calling_chat(
        uint8 invalidV,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt
    ) public {
        vm.assume(invalidV != 27 && invalidV != 28);
        nonce = bound(nonce, 1, type(uint256).max);

        bytes32 digest = gate.computeMessageHash(
            proposalHash, MODEL_ID, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory badVSig = abi.encodePacked(r, s, invalidV);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            badVSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// Fuzz 3 (M1): veto do SafetyPlane sempre precede verificação de assinatura e execução de chat().
    function testFuzz_safety_plane_veto_precedes_signature_and_execution(
        uint8 vetoMode,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata arbitrarySig
    ) public {
        uint8 mode = vetoMode % 3;
        if (mode == 0) {
            safetyPlane.setVetoAll(true);
        } else if (mode == 1) {
            safetyPlane.setProposalVeto(proposalHash, true);
        } else {
            safetyPlane.setModelVeto(MODEL_ID, true);
        }

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            arbitrarySig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_SAFETY_PLANE);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.chatSeed, bytes32(0));
        assertEq(vm.getRecordedLogs().length, 0);
    }

    /// Fuzz 4: ModelRegistry resolve modelId de forma imutável (sem proxy), bloqueia não-deployer e rejeita modelo desconhecido sem chamar chat().
    function testFuzz_model_registry_immutable_resolution(
        bytes32 modelId,
        address modelAddr,
        address unauthorizedCaller
    ) public {
        vm.assume(modelId != bytes32(0) && modelId != MODEL_ID);
        vm.assume(modelAddr != address(0));
        vm.assume(unauthorizedCaller != address(this));

        assertEq(registry.deployer(), address(this));
        assertEq(registry.resolve(modelId), address(0));

        // Modelo não registrado deve rejeitar com REJECTED_UNKNOWN_MODEL e não chamar chat().
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, modelId, 1, PROMPT);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory unknownRes = gate.executeAction(
            PROPOSAL_HASH,
            modelId,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(unknownRes.approved);
        assertEq(unknownRes.reasonCode, ReasonCodes.REJECTED_UNKNOWN_MODEL);

        // Não-deployer não pode registrar modelo.
        vm.prank(unauthorizedCaller);
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(modelId, modelAddr);

        // Deployer registra e resolve exatamente o endereço informado.
        registry.setModel(modelId, modelAddr);
        assertEq(registry.resolve(modelId), modelAddr);
    }

    /// Fuzz 5: assinatura válida aprova, atualiza lastNonce e ancora recibo S3 com chatSeed e modelId.
    function testFuzz_valid_signature_approves_and_anchors_receipt(
        uint256 rawPk,
        bytes32 proposalHash,
        uint256 nonce,
        bytes calldata prompt
    ) public {
        uint256 pk = bound(rawPk, 1, SECP256K1_N - 1);
        nonce = bound(nonce, 1, type(uint256).max);

        address fuzzSigner = vm.addr(pk);
        bytes memory pubkey = abi.encodePacked(fuzzSigner);
        (bytes memory sig,) = _signAction(pk, proposalHash, MODEL_ID, nonce, prompt);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, prompt), 1);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            MODEL_ID,
            nonce,
            prompt,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.chatSeed, FIXED_SEED);
        assertEq(res.replyHash, keccak256(DEFAULT_REPLY));

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        assertEq(gate.lastNonce(signerKey), nonce);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 1);
        assertEq(logs[0].topics[1], res.receiptHash);
        assertEq(logs[0].topics[2], proposalHash);
        assertEq(logs[0].topics[3], MODEL_ID);
    }

    function _buildSignedSkillRequestV2(
        ActionGate targetGate,
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt,
        bytes32 skillId,
        bytes32 skillHash,
        uint256 capabilityFlags
    ) internal view returns (ActionGate.ActionRequestV2 memory req) {
        req.proposalHash = proposalHash;
        req.modelId = modelId;
        req.nonce = nonce;
        req.prompt = prompt;
        req.pubkey = abi.encodePacked(vm.addr(pk));
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = capabilityFlags;
        req.skillId = skillId;
        req.skillHash = skillHash;
        req.policyEpoch = targetGate.safetyPlane().currentPolicyEpoch().epochId;

        bytes32 digest = targetGate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        req.signature = abi.encodePacked(r, s, v);
    }

    /// 6. ActionGate resolve AegisPolicyRegistry via SafetyPlane e rejeita skill não pinado, hash divergente e revogado sem chamar chat() nem consumir nonce.
    function test_aegis_skill_verification_via_safety_plane_enforces_distinct_reason_codes() public {
        vm.warp(1_700_000_000);

        address governance = address(0x607E);
        address relayer = address(0xAE1A);
        bytes32 skillId = keccak256("juno-1:5145:skill.swap.v1");
        bytes32 skillHash = sha256("juno-skill-manifest-v1");
        bytes32 tamperedHash = sha256("juno-skill-manifest-tampered");
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        policyReg.setGovernance(governance);
        vm.prank(governance);
        policyReg.setRelayer(relayer);

        uint256 policyVersion = policyReg.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:skill:governed"),
            uint64(block.timestamp + 7 days),
            keccak256("policy-doc-skill-v1")
        );

        SafetyPlane prodSafetyPlane = new SafetyPlane(policyReg);
        prodSafetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-doc-skill-v1"),
                activatedAt: 0
            })
        );
        prodSafetyPlane.setModelAllowed(MODEL_ID, true);

        ActionGate skillGate = new ActionGate(prodSafetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        skillGate.setSeamS7(seamS7);
        prodSafetyPlane.setAuthorizedGate(address(skillGate));

        assertEq(address(skillGate.resolvePolicyRegistry()), address(policyReg));

        uint256 capSkill = skillGate.CAP_SKILL_PIN();

        // Apenas os 2 caminhos aprovados (C e D antes de 48h) devem invocar IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 2);

        // A. Skill não pinado -> REJECTED_UNPINNED_SKILL, sem chat() e sem atualizar lastNonce.
        ActionGate.ActionRequestV2 memory reqUnpinned = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash, capSkill
        );
        ActionGate.GateResult memory resUnpinned = skillGate.executeRequestV2(reqUnpinned);
        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // Governance pina o skill.
        vm.prank(governance);
        policyReg.pinSkill(skillId, skillHash);

        // B. Hash divergente -> REJECTED_SKILL_HASH_MISMATCH, sem chat() e sem atualizar lastNonce.
        ActionGate.ActionRequestV2 memory reqMismatch = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, tamperedHash, capSkill
        );
        ActionGate.GateResult memory resMismatch = skillGate.executeRequestV2(reqMismatch);
        assertFalse(resMismatch.approved);
        assertEq(resMismatch.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // B2. Flag de capacidade desconhecida -> REJECTED_POLICY_VIOLATION, fail-closed sem chat() nem nonce.
        ActionGate.ActionRequestV2 memory reqUnknownCap = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash, capSkill | (1 << 15)
        );
        ActionGate.GateResult memory resUnknownCap = skillGate.executeRequestV2(reqUnknownCap);
        assertFalse(resUnknownCap.approved);
        assertEq(resUnknownCap.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertEq(skillGate.lastNonce(signerKey), 0);

        // C. Skill pinado e íntegro -> APPROVED, atualiza lastNonce, chama chat() e emite recibo V2 rederivável.
        ActionGate.GateResult memory resOk = skillGate.executeRequestV2(reqUnpinned);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(skillGate.lastNonce(signerKey), 1);

        bytes32 expectedV2ReceiptHash = keccak256(
            abi.encode(
                PROPOSAL_HASH,
                MODEL_ID,
                uint256(1),
                resOk.chatSeed,
                resOk.replyHash,
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1,
                capSkill,
                ActionGate.ActionType.CHAT,
                keccak256(bytes("")),
                skillId,
                skillHash,
                bytes32(0),
                bytes32(0)
            )
        );
        assertEq(resOk.receiptHash, expectedV2ReceiptHash);

        // D. Revogação emergencial (48h timelock): ainda ativo em 48h - 1, rejeitado em 48h.
        uint256 t0 = vm.getBlockTimestamp();
        vm.prank(relayer);
        policyReg.emergencyRevokeSkill(skillId, keccak256("cve-2026-skill"));

        vm.warp(t0 + 48 hours - 1);
        ActionGate.ActionRequestV2 memory reqBeforeCutoff = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 2, PROMPT, skillId, skillHash, capSkill
        );
        ActionGate.GateResult memory resBeforeCutoff = skillGate.executeRequestV2(reqBeforeCutoff);
        assertTrue(resBeforeCutoff.approved);
        assertEq(skillGate.lastNonce(signerKey), 2);

        vm.warp(t0 + 48 hours);
        ActionGate.ActionRequestV2 memory reqRevoked = _buildSignedSkillRequestV2(
            skillGate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 3, PROMPT, skillId, skillHash, capSkill
        );
        ActionGate.GateResult memory resRevoked = skillGate.executeRequestV2(reqRevoked);
        assertFalse(resRevoked.approved);
        assertEq(resRevoked.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
        assertEq(skillGate.lastNonce(signerKey), 2);
    }

    /// 7. ActionGate falha em modo fail-closed quando AegisPolicyRegistry está ausente ou reverte.
    function test_aegis_skill_verification_fails_closed_when_registry_missing_or_reverting() public {
        bytes32 skillId = keccak256("juno-1:5145:skill.failclosed.v1");
        bytes32 skillHash = sha256("fail-closed-v1");

        // Nenhum dos caminhos fail-closed deve invocar IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // `gate` usa SafetyPlaneStub sem policyRegistry configurado -> fail-closed.
        ActionGate.ActionRequestV2 memory req = _buildSignedSkillRequestV2(
            gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT, skillId, skillHash, gate.CAP_SKILL_PIN()
        );
        ActionGate.GateResult memory resMissing = gate.executeRequestV2(req);
        assertFalse(resMissing.approved);
        assertEq(resMissing.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);

        // Vinculando contrato que reverte em verifySkill -> fail-closed.
        RevertingAegisPolicyRegistry revertingReg = new RevertingAegisPolicyRegistry();
        gate.setPolicyRegistry(AegisPolicyRegistry(address(revertingReg)));

        ActionGate.GateResult memory resReverting = gate.executeRequestV2(req);
        assertFalse(resReverting.approved);
        assertEq(resReverting.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
    }

    /// 8. executeRequestV2 com CAP_SKILL_PIN emite ReceiptAnchored vinculado ao skillId/skillHash pinado.
    function test_skill_pin_request_v2_emits_receipt_anchored() public {
        bytes32 skillId = keccak256("juno-1:5145:skill.audit.v1");
        bytes32 skillHash = sha256("juno-skill-audit-v1");
        bytes memory pubkey = abi.encodePacked(signer);

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address skillGov = address(0x607E);
        policyReg.setGovernance(skillGov);
        vm.prank(skillGov);
        policyReg.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(policyReg);

        ActionGate.ActionRequestV2 memory req;
        req.proposalHash = PROPOSAL_HASH;
        req.modelId = MODEL_ID;
        req.nonce = 1;
        req.prompt = PROMPT;
        req.pubkey = pubkey;
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = gate.CAP_SKILL_PIN();
        req.skillId = skillId;
        req.skillHash = skillHash;

        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);

        bytes32 expectedReplyHash = keccak256(DEFAULT_REPLY);

        ActionGate.GateResult memory res = gate.executeRequestV2(req);
        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.replyHash, expectedReplyHash);
        assertTrue(res.receiptHash != bytes32(0));
    }

    function _makeV2CoAttestation(
        WavsSgxTeeVerifier tee,
        uint256 attestorPk,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes32 workloadId,
        uint64 issuedAt,
        bytes32 tcbStatusHash,
        bytes memory rawDcapQuote
    ) internal view returns (bytes memory) {
        bytes32 reportDataDigest = tee.computeReportDataDigest(proofSchemeId, actionDigest, proofDigest, workloadId);
        bytes32 digest = keccak256(
            abi.encode(
                tee.TEE_CO_ATTESTATION_DOMAIN(),
                block.chainid,
                address(tee),
                tee.measurementKey(mrEnclave, mrSigner),
                reportDataDigest,
                issuedAt,
                tcbStatusHash
            )
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(attestorPk, digest);
        return abi.encode(
            mrEnclave, mrSigner, reportDataDigest, issuedAt, tcbStatusHash, abi.encodePacked(r, s, v), rawDcapQuote
        );
    }

    /// 9. Costura fail-closed: ActionGate.executeRequestV2 (CAP_PROOF_ENVELOPE) rejeita
    ///    citação DCAP ausente, verificador address(0), envelope legado 4-tupla, TCB revogado e revert DCAP.
    function test_action_gate_high_value_rejects_unverified_dcap_quote() public {
        vm.warp(1_800_000_000);

        uint256 attestorPk = 0x7EE1;
        address attestor = vm.addr(attestorPk);
        bytes32 mrEnclave = keccak256("agievm-seam-mrenclave");
        bytes32 mrSigner = keccak256("agievm-seam-mrsigner");
        bytes32 tcbUpToDate = keccak256("UpToDate");
        bytes32 tcbRevoked = keccak256("Revoked");
        bytes memory sampleQuote = hex"0300020000000000aabbccdd";

        AlwaysValidProofVerifier proofVerifier = new AlwaysValidProofVerifier();
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(proofVerifier));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setModel(MODEL_ID_ALT, address(mockModel));
        registry.bindModelProofScheme(MODEL_ID_ALT, ReasonCodes.PROOF_SCHEME_BN254_GROTH16);

        WavsSgxTeeVerifier tee = new WavsSgxTeeVerifier(address(this), 3600);
        assertTrue(tee.requireDcapQuote(), "requireDcapQuote deve iniciar true por padrao");
        vm.expectRevert(WavsSgxTeeVerifier.ZeroAddress.selector);
        tee.setDcapQuoteVerifier(address(0), true);

        tee.setPinnedMeasurement(mrEnclave, mrSigner, true);
        tee.setPinnedMeasurement(mrEnclave, true);
        tee.setAuthorizedAttestor(attestor, true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(tee);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes memory proofEnvelope = abi.encode(bytes32(uint256(1)));
        uint64 nowTs = uint64(block.timestamp);

        bytes32 workloadId = keccak256("agievm-seam-workload-001");
        ActionGate.ActionRequestV2 memory v2Req;
        v2Req.proposalHash = PROPOSAL_HASH;
        v2Req.modelId = MODEL_ID_ALT;
        v2Req.nonce = 1;
        v2Req.prompt = PROMPT;
        v2Req.pubkey = pubkey;
        v2Req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        v2Req.capabilityFlags = gate.CAP_PROOF_ENVELOPE();
        v2Req.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
        v2Req.workloadId = workloadId;
        v2Req.proofEnvelope = proofEnvelope;
        bytes32 v2MsgHash = gate.computeRequestV2MessageHash(v2Req);
        bytes32[] memory proofInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, v2MsgHash, MODEL_ID_ALT, workloadId
        );
        v2Req.proofPublicInputs = proofInputs;
        bytes32 proofDigest = keccak256(abi.encode(proofEnvelope, proofInputs));
        (uint8 v2v, bytes32 v2r, bytes32 v2s) = vm.sign(SIGNER_PK, v2MsgHash);
        v2Req.signature = abi.encodePacked(v2r, v2s, v2v);
        v2Req.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            v2MsgHash,
            proofDigest,
            workloadId,
            nowTs,
            tcbUpToDate,
            sampleQuote
        );

        // 0 chamadas nos 6 casos rejeitados + exatamente 1 chamada no caso válido final.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // 1. Verificador DCAP = address(0) (padrão pós-deploy) falha fechado.
        ActionGate.GateResult memory resZero = gate.executeRequestV2(v2Req);
        assertFalse(resZero.approved);
        assertEq(resZero.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Configura MockDcapQuoteVerifier e testa envelope legado 4-tupla ECDSA-only.
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, tcbUpToDate);
        tee.setDcapQuoteVerifier(address(mockDcap), true);

        {
            bytes32 rdLegacy =
                tee.computeReportDataDigest(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, v2MsgHash, proofDigest, workloadId);
            bytes32 legacyDigest = tee.computeAttestationDigest(mrEnclave, rdLegacy, nowTs);
            (uint8 lv, bytes32 lr, bytes32 ls) = vm.sign(attestorPk, legacyDigest);
            v2Req.teeAttestation = abi.encode(mrEnclave, rdLegacy, nowTs, abi.encodePacked(lr, ls, lv));

            ActionGate.GateResult memory resLegacy = gate.executeRequestV2(v2Req);
            assertFalse(resLegacy.approved);
            assertEq(resLegacy.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            assertEq(gate.lastNonce(signerKey), 0);
        }

        // 3. V2 com rawDcapQuote vazio falha fechado.
        v2Req.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            v2MsgHash,
            proofDigest,
            workloadId,
            nowTs,
            tcbUpToDate,
            ""
        );
        ActionGate.GateResult memory resEmpty = gate.executeRequestV2(v2Req);
        assertFalse(resEmpty.approved);
        assertEq(resEmpty.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4. V2 com tcbStatusHash revogado falha fechado.
        v2Req.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            v2MsgHash,
            proofDigest,
            workloadId,
            nowTs,
            tcbRevoked,
            sampleQuote
        );
        ActionGate.GateResult memory resRevokedTcb = gate.executeRequestV2(v2Req);
        assertFalse(resRevokedTcb.approved);
        assertEq(resRevokedTcb.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 5. V2 com IDcapQuoteVerifier revertendo falha fechado.
        v2Req.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            v2MsgHash,
            proofDigest,
            workloadId,
            nowTs,
            tcbUpToDate,
            sampleQuote
        );
        mockDcap.setResult(true, tcbUpToDate, true);
        ActionGate.GateResult memory resRevert = gate.executeRequestV2(v2Req);
        assertFalse(resRevert.approved);
        assertEq(resRevert.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 6. V2 quando IDcapQuoteVerifier retorna inválido falha fechado.
        mockDcap.setResult(false, bytes32(0), false);
        ActionGate.GateResult memory resV2Invalid = gate.executeRequestV2(v2Req);
        assertFalse(resV2Invalid.approved);
        assertEq(resV2Invalid.reasonCode, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 7. Com DCAP válido e TCB permitido, executeRequestV2 aprova, consome nonce e invoca chat().
        mockDcap.setResult(true, tcbUpToDate, false);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory resOk = gate.executeRequestV2(v2Req);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);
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
        return _buildBitLlmReceiptWithAttestation(
                bitLlmValidator,
                proposalHash,
                modelId,
                weightsClaim,
                responseBytes,
                promptTokens,
                completionTokens,
                keccak256("bitllm-tee-quote-v1"),
                keccak256("bitllm-microkernel-policy-allow-v1")
            );
    }

    function _buildBitLlmReceiptWithAttestation(
        BitLlmReceiptValidator bitLlmValidator,
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 weightsClaim,
        bytes memory responseBytes,
        uint64 promptTokens,
        uint64 completionTokens,
        bytes32 teeQuoteHash,
        bytes32 microkernelPolicyHash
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

    /// 18. BitLLM Fase 0 no ActionGate: recibo válido passa por G4 e ancora no WormGraphReceiptAnchor canônico.
    function test_bitllm_g4_valid_receipt_approves_and_anchors_in_receipt_anchor() public {
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        bytes32 canonicalWeights = sha256("bitllm-chatevm-weights-v0");

        registry.bindModelWeightsHash(MODEL_ID, canonicalWeights);
        gate.setBitLlmReceiptValidator(bitLlmValidator);
        gate.setReceiptAnchor(anchor);

        bytes memory responseBytes = bytes("resposta inferencia bitllm fase 0");
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory receipt =
            _buildBitLlmReceipt(bitLlmValidator, PROPOSAL_HASH, MODEL_ID, canonicalWeights, responseBytes, 80, 25);

        (bytes memory actionSig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeActionWithBitLlmReceipt(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            actionSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId,
            receipt
        );

        assertTrue(res.approved);
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(res.replyHash, sha256(responseBytes));
        assertEq(res.reply, responseBytes);
        assertEq(gate.lastNonce(signerKey), 1);

        assertEq(anchor.sequence(), 1);
        WormGraphReceiptAnchor.AnchoredReceipt memory anchored = anchor.getReceipt(1);
        assertEq(anchored.receiptHash, res.receiptHash);
        assertEq(anchored.modelId, MODEL_ID);
        assertEq(anchored.chatSeed, res.chatSeed);
        assertTrue(anchored.mmrRoot != bytes32(0));
    }

    /// 19. BitLLM Fase 0 no ActionGate: recibo inválido ou `weights` divergente rejeita fail-closed sem mutar nonce
    ///     nem ancorar no WormGraphReceiptAnchor.
    function test_bitllm_g4_invalid_receipt_and_weights_mismatch_reject_without_nonce_or_anchor() public {
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        bytes32 canonicalWeights = sha256("bitllm-chatevm-weights-v0");

        registry.bindModelWeightsHash(MODEL_ID, canonicalWeights);
        gate.setBitLlmReceiptValidator(bitLlmValidator);
        gate.setReceiptAnchor(anchor);

        (bytes memory actionSig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // A. Fórmula de tokens inconsistente -> REJECTED_INVALID_INFERENCE_RECEIPT
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory badTokens =
            _buildBitLlmReceipt(bitLlmValidator, PROPOSAL_HASH, MODEL_ID, canonicalWeights, bytes("ok-tokens"), 80, 25);
        badTokens.accountedTokens = 999;
        ActionGate.GateResult memory resBadTokens = gate.executeActionWithBitLlmReceipt(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            actionSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId,
            badTokens
        );
        assertFalse(resBadTokens.approved);
        assertEq(resBadTokens.reasonCode, ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(anchor.sequence(), 0);

        // B. `weights` (*claim, not a proof*) divergente do ModelRegistry -> REJECTED_MODEL_WEIGHTS_MISMATCH
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory badWeights = _buildBitLlmReceipt(
            bitLlmValidator, PROPOSAL_HASH, MODEL_ID, sha256("bitllm-forged-weights-claim"), bytes("ok-weights"), 80, 25
        );
        ActionGate.GateResult memory resBadWeights = gate.executeActionWithBitLlmReceipt(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            actionSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId,
            badWeights
        );
        assertFalse(resBadWeights.approved);
        assertEq(resBadWeights.reasonCode, ReasonCodes.REJECTED_MODEL_WEIGHTS_MISMATCH);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(anchor.sequence(), 0);
    }

    function _buildSignedBasicRequestV2(bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory req, bytes32 messageHash)
    {
        ActionGate.DualFactorProof memory emptyDualFactor;
        req = ActionGate.ActionRequestV2({
            proposalHash: proposalHash,
            modelId: modelId,
            nonce: nonce,
            prompt: prompt,
            signature: "",
            pubkey: abi.encodePacked(signer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            capabilityFlags: 0,
            skillId: bytes32(0),
            skillHash: bytes32(0),
            actionType: ActionGate.ActionType.CHAT,
            dappName: "",
            proofSchemeId: bytes32(0),
            workloadId: bytes32(0),
            proofEnvelope: "",
            proofPublicInputs: new bytes32[](0),
            teeAttestation: "",
            dualFactor: emptyDualFactor,
            actionScope: bytes32(0),
            planId: bytes32(0),
            stepIndex: 0,
            parentReceiptHash: bytes32(0),
            policyEpoch: safetyPlane.currentPolicyEpoch().epochId,
            preregManifestDigest: bytes32(0)
        });
        messageHash = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, messageHash);
        req.signature = abi.encodePacked(r, s, v);
    }

    function _buildSignedIdentityProof(
        LeanIMTPlus leanImt,
        uint256 holderPk,
        bytes32 nullifier,
        bytes32 policyId_,
        bytes32 actionHash,
        bytes32 issuerId,
        bytes32 credentialLeaf,
        bytes32 merkleRoot,
        uint256 leafIndex,
        bytes32[] memory siblings,
        uint64 issuedAt,
        uint64 expiresAt
    ) internal view returns (IOpenACVerifier.IdentityProof memory proof) {
        bytes32 digest = leanImt.computeIdentityProofDigest(
            nullifier, policyId_, actionHash, issuerId, credentialLeaf, merkleRoot, issuedAt, expiresAt
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(holderPk, digest);
        address holder = vm.addr(holderPk);
        proof = IOpenACVerifier.IdentityProof({
            nullifier: nullifier,
            policyId: policyId_,
            actionHash: actionHash,
            issuerId: issuerId,
            credentialLeaf: credentialLeaf,
            merkleRoot: merkleRoot,
            leafIndex: leafIndex,
            merkleSiblings: siblings,
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            proof: abi.encode(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(holder), abi.encodePacked(r, s, v))
        });
    }

    /// 10. OpenAC+ G0 válido: prova LeanIMT+ (árvore dinâmica de 3 folhas) aprova em G0, segue para G1..G5,
    ///     consome o nullifier atomicamente e invoca IChatModel.chat().
    function test_openac_g0_valid_identity_passes_to_g1_g5_and_consumes_nullifier() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 16);
        leanImt.setSignatureVerifier(verifier);
        bytes32 issuerId = keccak256("issuer.arkhe.gov.v1");
        bytes32 leaf0 = keccak256("cred.agent.0");
        bytes32 leaf1 = keccak256("cred.agent.1");
        bytes32 leaf2 = keccak256("cred.agent.2");

        uint256 holderPk0 = 0xB0B0;
        uint256 holderPk1 = 0xB0B1;
        uint256 holderPk2 = 0xB0B2;

        leanImt.setIssuer(issuerId, true);
        (uint256 idx0,) = leanImt.registerHolderCredentialLeaf(issuerId, leaf0, vm.addr(holderPk0));
        (uint256 idx1,) = leanImt.registerHolderCredentialLeaf(issuerId, leaf1, vm.addr(holderPk1));
        (uint256 idx2, bytes32 root3) = leanImt.registerHolderCredentialLeaf(issuerId, leaf2, vm.addr(holderPk2));
        assertEq(idx0, 0);
        assertEq(idx1, 1);
        assertEq(idx2, 2);
        assertEq(leanImt.size(), 3);
        assertEq(leanImt.depth(), 2);
        assertEq(leanImt.currentRoot(), root3);

        bytes32 h0 = leanImt.computeLeafHash(issuerId, leaf0);
        bytes32 h1 = leanImt.computeLeafHash(issuerId, leaf1);
        bytes32 h2 = leanImt.computeLeafHash(issuerId, leaf2);
        bytes32 h01 = leanImt.computeNodeHash(h0, h1);
        assertEq(leanImt.computeNodeHash(h01, h2), root3);

        gate.setOpenACVerifier(leanImt);
        gate.setOpenACRequired(true);

        // 10a. executeRequestV2WithIdentity usando leaf2 (nó esquerdo promovido sem irmão direito no nível 0).
        (ActionGate.ActionRequestV2 memory reqV2, bytes32 actionHashV2) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes32[] memory siblingsL2 = new bytes32[](2);
        siblingsL2[0] = bytes32(0);
        siblingsL2[1] = h01;
        bytes32 nullifier1 = keccak256("nullifier-g0-v2-1");
        IOpenACVerifier.IdentityProof memory proofV2 = _buildSignedIdentityProof(
            leanImt,
            holderPk2,
            nullifier1,
            POLICY_ID,
            actionHashV2,
            issuerId,
            leaf2,
            root3,
            2,
            siblingsL2,
            nowTs,
            nowTs + 600
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 2);
        ActionGate.GateResult memory resV2 = gate.executeRequestV2WithIdentity(reqV2, proofV2);
        assertTrue(resV2.approved);
        assertEq(resV2.reasonCode, ReasonCodes.APPROVED);
        assertTrue(leanImt.isNullifierConsumed(address(gate), POLICY_ID, nullifier1));

        // 10b. executeActionWithIdentity usando leaf1 (caminho completo de irmãos [h0, h2]).
        (bytes memory sigStage0, bytes32 actionHashStage0) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 2, PROMPT);
        bytes32[] memory siblingsL1 = new bytes32[](2);
        siblingsL1[0] = h0;
        siblingsL1[1] = h2;
        bytes32 nullifier2 = keccak256("nullifier-g0-stage0-2");
        IOpenACVerifier.IdentityProof memory proofStage0 = _buildSignedIdentityProof(
            leanImt,
            holderPk1,
            nullifier2,
            POLICY_ID,
            actionHashStage0,
            issuerId,
            leaf1,
            root3,
            1,
            siblingsL1,
            nowTs,
            nowTs + 600
        );

        ActionGate.GateResult memory resStage0 = gate.executeActionWithIdentity(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sigStage0,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId,
            proofStage0
        );
        assertTrue(resStage0.approved);
        assertEq(resStage0.reasonCode, ReasonCodes.APPROVED);
        assertTrue(leanImt.isNullifierConsumed(address(gate), POLICY_ID, nullifier2));
    }

    /// 11. OpenAC+ G0 replay de nullifier: rejeita em modo fail-closed ANTES de G1..G5 (sem chamar SafetyPlane ou chat).
    function test_openac_g0_rejects_nullifier_replay_before_g1_g5() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 16);
        leanImt.setSignatureVerifier(verifier);
        bytes32 issuerId = keccak256("issuer.arkhe.replay.v1");
        bytes32 leaf0 = keccak256("cred.replay.0");
        uint256 holderPk = 0xB101;
        leanImt.setIssuer(issuerId, true);
        (, bytes32 root1) = leanImt.registerHolderCredentialLeaf(issuerId, leaf0, vm.addr(holderPk));

        gate.setOpenACVerifier(leanImt);
        gate.setOpenACRequired(true);

        bytes32 sharedNullifier = keccak256("nullifier-single-use");
        bytes32[] memory emptySiblings = new bytes32[](0);

        // Primeira execução consome o nullifier.
        (ActionGate.ActionRequestV2 memory req1, bytes32 hash1) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        IOpenACVerifier.IdentityProof memory proof1 = _buildSignedIdentityProof(
            leanImt,
            holderPk,
            sharedNullifier,
            POLICY_ID,
            hash1,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs,
            nowTs + 600
        );
        ActionGate.GateResult memory res1 = gate.executeRequestV2WithIdentity(req1, proof1);
        assertTrue(res1.approved);

        // Segunda execução com nonce novo (2) mas mesmo nullifier deve falhar em G0 antes de SafetyPlane e chat().
        (ActionGate.ActionRequestV2 memory req2, bytes32 hash2) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 2, PROMPT);
        IOpenACVerifier.IdentityProof memory proof2 = _buildSignedIdentityProof(
            leanImt,
            holderPk,
            sharedNullifier,
            POLICY_ID,
            hash2,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs,
            nowTs + 600
        );

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));
        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory replayRes = gate.executeRequestV2WithIdentity(req2, proof2);
        assertFalse(replayRes.approved);
        assertEq(replayRes.reasonCode, ReasonCodes.REJECTED_IDENTITY_NULLIFIER_REPLAY);
        assertEq(gate.lastNonce(signerKey), 1);
    }

    /// 12. OpenAC+ G0 TTL fail-closed: rejeita prova expirada, futura, com timestamps zerados ou janela > maxProofTtl.
    function test_openac_g0_rejects_expired_and_invalid_ttl_fail_closed() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 600, 16);
        leanImt.setSignatureVerifier(verifier);
        bytes32 issuerId = keccak256("issuer.arkhe.ttl.v1");
        bytes32 leaf0 = keccak256("cred.ttl.0");
        uint256 holderPk = 0xB102;
        leanImt.setIssuer(issuerId, true);
        (, bytes32 root1) = leanImt.registerHolderCredentialLeaf(issuerId, leaf0, vm.addr(holderPk));

        gate.setOpenACVerifier(leanImt);
        gate.setOpenACRequired(true);

        (ActionGate.ActionRequestV2 memory req, bytes32 actionHash) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes32[] memory emptySiblings = new bytes32[](0);

        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // Expirada (expiresAt < block.timestamp).
        IOpenACVerifier.IdentityProof memory expiredProof = _buildSignedIdentityProof(
            leanImt,
            holderPk,
            keccak256("null-ttl-1"),
            POLICY_ID,
            actionHash,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs - 300,
            nowTs - 1
        );
        ActionGate.GateResult memory resExpired = gate.executeRequestV2WithIdentity(req, expiredProof);
        assertFalse(resExpired.approved);
        assertEq(resExpired.reasonCode, ReasonCodes.REJECTED_IDENTITY_EXPIRED);

        // Emitida no futuro (issuedAt > block.timestamp).
        IOpenACVerifier.IdentityProof memory futureProof = _buildSignedIdentityProof(
            leanImt,
            holderPk,
            keccak256("null-ttl-2"),
            POLICY_ID,
            actionHash,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs + 10,
            nowTs + 120
        );
        ActionGate.GateResult memory resFuture = gate.executeRequestV2WithIdentity(req, futureProof);
        assertFalse(resFuture.approved);
        assertEq(resFuture.reasonCode, ReasonCodes.REJECTED_IDENTITY_EXPIRED);

        // Janela TTL maior que maxProofTtl (601 > 600).
        IOpenACVerifier.IdentityProof memory oversizeTtlProof = _buildSignedIdentityProof(
            leanImt,
            holderPk,
            keccak256("null-ttl-3"),
            POLICY_ID,
            actionHash,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs,
            nowTs + 601
        );
        ActionGate.GateResult memory resOversize = gate.executeRequestV2WithIdentity(req, oversizeTtlProof);
        assertFalse(resOversize.approved);
        assertEq(resOversize.reasonCode, ReasonCodes.REJECTED_IDENTITY_EXPIRED);

        // Sem validade (expiresAt == 0).
        IOpenACVerifier.IdentityProof memory zeroExpProof = _buildSignedIdentityProof(
            leanImt,
            holderPk,
            keccak256("null-ttl-4"),
            POLICY_ID,
            actionHash,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs,
            0
        );
        ActionGate.GateResult memory resZeroExp = gate.executeRequestV2WithIdentity(req, zeroExpProof);
        assertFalse(resZeroExp.approved);
        assertEq(resZeroExp.reasonCode, ReasonCodes.REJECTED_IDENTITY_EXPIRED);
    }

    /// 13. OpenAC+ G0 fail-closed para binding de política/ação, emissor não autorizado, folha revogada e emissor revogado.
    function test_openac_g0_rejects_unauthorized_issuer_revoked_credential_and_policy_mismatch() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 16);
        leanImt.setSignatureVerifier(verifier);
        bytes32 issuerA = keccak256("issuer.arkhe.a");
        bytes32 issuerB = keccak256("issuer.arkhe.b");
        bytes32 leafA = keccak256("cred.a.0");
        bytes32 leafB = keccak256("cred.b.0");
        uint256 holderPkA = 0xB10A;
        uint256 holderPkB = 0xB10B;

        leanImt.setIssuer(issuerA, true);
        leanImt.setIssuer(issuerB, true);
        (, bytes32 rootA) = leanImt.registerHolderCredentialLeaf(issuerA, leafA, vm.addr(holderPkA));
        (, bytes32 rootAB) = leanImt.registerHolderCredentialLeaf(issuerB, leafB, vm.addr(holderPkB));
        bytes32 hA = leanImt.computeLeafHash(issuerA, leafA);
        bytes32 hB = leanImt.computeLeafHash(issuerB, leafB);

        gate.setOpenACVerifier(leanImt);
        gate.setOpenACRequired(true);

        (ActionGate.ActionRequestV2 memory req, bytes32 actionHash) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        bytes32[] memory sibA = new bytes32[](1);
        sibA[0] = hB;
        bytes32[] memory sibB = new bytes32[](1);
        sibB[0] = hA;

        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // 13a. PolicyId divergente -> REJECTED_IDENTITY_POLICY_MISMATCH.
        IOpenACVerifier.IdentityProof memory wrongPolicy = _buildSignedIdentityProof(
            leanImt,
            holderPkA,
            keccak256("null-pol-1"),
            keccak256("other-policy"),
            actionHash,
            issuerA,
            leafA,
            rootAB,
            0,
            sibA,
            nowTs,
            nowTs + 300
        );
        ActionGate.GateResult memory resPolicy = gate.executeRequestV2WithIdentity(req, wrongPolicy);
        assertFalse(resPolicy.approved);
        assertEq(resPolicy.reasonCode, ReasonCodes.REJECTED_IDENTITY_POLICY_MISMATCH);

        // 13b. ActionHash divergente -> REJECTED_IDENTITY_POLICY_MISMATCH.
        IOpenACVerifier.IdentityProof memory wrongAction = _buildSignedIdentityProof(
            leanImt,
            holderPkA,
            keccak256("null-act-1"),
            POLICY_ID,
            keccak256("other-action"),
            issuerA,
            leafA,
            rootAB,
            0,
            sibA,
            nowTs,
            nowTs + 300
        );
        ActionGate.GateResult memory resAction = gate.executeRequestV2WithIdentity(req, wrongAction);
        assertFalse(resAction.approved);
        assertEq(resAction.reasonCode, ReasonCodes.REJECTED_IDENTITY_POLICY_MISMATCH);

        // 13c. Emissor desativado -> REJECTED_UNAUTHORIZED_ISSUER.
        leanImt.setIssuer(issuerA, false);
        IOpenACVerifier.IdentityProof memory unauthIssuer = _buildSignedIdentityProof(
            leanImt,
            holderPkA,
            keccak256("null-unauth-1"),
            POLICY_ID,
            actionHash,
            issuerA,
            leafA,
            rootAB,
            0,
            sibA,
            nowTs,
            nowTs + 300
        );
        ActionGate.GateResult memory resUnauth = gate.executeRequestV2WithIdentity(req, unauthIssuer);
        assertFalse(resUnauth.approved);
        assertEq(resUnauth.reasonCode, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);
        leanImt.setIssuer(issuerA, true);

        // 13d. Credencial revogada no LeanIMT+ -> REJECTED_IDENTITY_REVOKED.
        leanImt.revokeCredentialLeaf(issuerA, leafA);
        assertTrue(leanImt.isCredentialRevoked(issuerA, leafA));
        assertEq(leanImt.revocationEpoch(), 1);
        assertTrue(leanImt.revocationRoot() != bytes32(0));

        IOpenACVerifier.IdentityProof memory revokedLeafProof = _buildSignedIdentityProof(
            leanImt,
            holderPkA,
            keccak256("null-rev-leaf"),
            POLICY_ID,
            actionHash,
            issuerA,
            leafA,
            rootAB,
            0,
            sibA,
            nowTs,
            nowTs + 300
        );
        ActionGate.GateResult memory resRevLeaf = gate.executeRequestV2WithIdentity(req, revokedLeafProof);
        assertFalse(resRevLeaf.approved);
        assertEq(resRevLeaf.reasonCode, ReasonCodes.REJECTED_IDENTITY_REVOKED);

        // 13e. Emissor revogado -> REJECTED_IDENTITY_REVOKED e não pode ser reativado.
        leanImt.revokeIssuer(issuerB);
        assertTrue(leanImt.isCredentialRevoked(issuerB, leafB));
        assertEq(leanImt.revocationEpoch(), 2);
        vm.expectRevert(LeanIMTPlus.IssuerAlreadyRevoked.selector);
        leanImt.setIssuer(issuerB, true);

        IOpenACVerifier.IdentityProof memory revokedIssuerProof = _buildSignedIdentityProof(
            leanImt,
            holderPkB,
            keccak256("null-rev-issuer"),
            POLICY_ID,
            actionHash,
            issuerB,
            leafB,
            rootAB,
            1,
            sibB,
            nowTs,
            nowTs + 300
        );
        ActionGate.GateResult memory resRevIssuer = gate.executeRequestV2WithIdentity(req, revokedIssuerProof);
        assertFalse(resRevIssuer.approved);
        assertEq(resRevIssuer.reasonCode, ReasonCodes.REJECTED_IDENTITY_REVOKED);

        // 13f. Prova Merkle inválida (siblings errados contra rootA) -> REJECTED_INVALID_IDENTITY_PROOF.
        bytes32 issuerC = keccak256("issuer.arkhe.c");
        bytes32 leafC = keccak256("cred.c.0");
        uint256 holderPkC = 0xB10C;
        leanImt.setIssuer(issuerC, true);
        leanImt.registerHolderCredentialLeaf(issuerC, leafC, vm.addr(holderPkC));
        IOpenACVerifier.IdentityProof memory badMerkle = _buildSignedIdentityProof(
            leanImt,
            holderPkC,
            keccak256("null-bad-merkle"),
            POLICY_ID,
            actionHash,
            issuerC,
            leafC,
            rootA,
            0,
            new bytes32[](0),
            nowTs,
            nowTs + 300
        );
        ActionGate.GateResult memory resBadMerkle = gate.executeRequestV2WithIdentity(req, badMerkle);
        assertFalse(resBadMerkle.approved);
        assertEq(resBadMerkle.reasonCode, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
    }

    /// 14. OpenAC+ G0 obrigatório sem bypass: falha fechado sem prova, sem verificador, com verificador revertendo
    ///     e respeita controle de acesso `onlyGovernance`.
    function test_openac_g0_required_fail_closed_no_bypass_and_governance() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        address attacker = address(0xBAD1);
        vm.prank(attacker);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setOpenACRequired(true);

        gate.setOpenACRequired(true);

        (bytes memory sigStage0,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        (ActionGate.ActionRequestV2 memory reqV2, bytes32 hashV2) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // Sem bypass em executeAction e executeRequestV2 quando G0 é obrigatório.
        ActionGate.GateResult memory resStage0NoProof = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sigStage0,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resStage0NoProof.approved);
        assertEq(resStage0NoProof.reasonCode, ReasonCodes.REJECTED_MISSING_IDENTITY_PROOF);

        ActionGate.GateResult memory resV2NoProof = gate.executeRequestV2(reqV2);
        assertFalse(resV2NoProof.approved);
        assertEq(resV2NoProof.reasonCode, ReasonCodes.REJECTED_MISSING_IDENTITY_PROOF);

        // Verificador ausente -> fail-closed REJECTED_MISSING_IDENTITY_PROOF.
        IOpenACVerifier.IdentityProof memory dummyProof;
        dummyProof.nullifier = keccak256("null-missing-verifier");
        dummyProof.policyId = POLICY_ID;
        dummyProof.actionHash = hashV2;
        dummyProof.issuedAt = nowTs;
        dummyProof.expiresAt = nowTs + 300;
        ActionGate.GateResult memory resNoVerifier = gate.executeRequestV2WithIdentity(reqV2, dummyProof);
        assertFalse(resNoVerifier.approved);
        assertEq(resNoVerifier.reasonCode, ReasonCodes.REJECTED_MISSING_IDENTITY_PROOF);

        // Verificador revertendo -> fail-closed REJECTED_INVALID_IDENTITY_PROOF.
        RevertingOpenACVerifier revVerifier = new RevertingOpenACVerifier();
        vm.prank(attacker);
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setOpenACVerifier(revVerifier);

        gate.setOpenACVerifier(revVerifier);
        ActionGate.GateResult memory resReverting = gate.executeRequestV2WithIdentity(reqV2, dummyProof);
        assertFalse(resReverting.approved);
        assertEq(resReverting.reasonCode, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);

        // Controle de acesso onlyGovernance no LeanIMTPlus.
        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 2);
        vm.prank(attacker);
        vm.expectRevert(LeanIMTPlus.Unauthorized.selector);
        leanImt.setIssuer(keccak256("issuer.unauth"), true);
    }

    /// 15. Janela de raízes LeanIMT+ controlada por governança e preservação do nullifier quando G1 (SafetyPlane) veta.
    function test_openac_g0_root_history_window_and_safety_plane_non_consumption() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 2);
        leanImt.setSignatureVerifier(verifier);
        bytes32 issuerId = keccak256("issuer.arkhe.window.v1");
        bytes32 leaf0 = keccak256("cred.win.0");
        bytes32 leaf1 = keccak256("cred.win.1");
        bytes32 leaf2 = keccak256("cred.win.2");
        uint256 holderPk0 = 0xB200;
        uint256 holderPk1 = 0xB201;
        uint256 holderPk2 = 0xB202;

        leanImt.setIssuer(issuerId, true);
        (, bytes32 root1) = leanImt.registerHolderCredentialLeaf(issuerId, leaf0, vm.addr(holderPk0));
        (, bytes32 root2) = leanImt.registerHolderCredentialLeaf(issuerId, leaf1, vm.addr(holderPk1));
        (, bytes32 root3) = leanImt.registerHolderCredentialLeaf(issuerId, leaf2, vm.addr(holderPk2));

        // Janela = 2 -> root1 expirou, root2 e root3 seguem conhecidas.
        assertFalse(leanImt.isKnownRoot(root1));
        assertTrue(leanImt.isKnownRoot(root2));
        assertTrue(leanImt.isKnownRoot(root3));

        gate.setOpenACVerifier(leanImt);
        gate.setOpenACRequired(true);

        (ActionGate.ActionRequestV2 memory req, bytes32 actionHash) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        // Raiz expirada (root1) falha fechado com REJECTED_UNAUTHORIZED_ISSUER.
        IOpenACVerifier.IdentityProof memory staleRootProof = _buildSignedIdentityProof(
            leanImt,
            holderPk0,
            keccak256("null-stale-root"),
            POLICY_ID,
            actionHash,
            issuerId,
            leaf0,
            root1,
            0,
            new bytes32[](0),
            nowTs,
            nowTs + 300
        );
        ActionGate.GateResult memory resStale = gate.executeRequestV2WithIdentity(req, staleRootProof);
        assertFalse(resStale.approved);
        assertEq(resStale.reasonCode, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);

        // Raiz histórica dentro da janela (root2) com veto no SafetyPlane:
        // G0 passa, SafetyPlane rejeita e nullifier NÃO é consumido prematuramente.
        bytes32[] memory sibL0AtRoot2 = new bytes32[](1);
        sibL0AtRoot2[0] = leanImt.computeLeafHash(issuerId, leaf1);
        bytes32 nullifierWin = keccak256("null-valid-root2");
        IOpenACVerifier.IdentityProof memory root2Proof = _buildSignedIdentityProof(
            leanImt,
            holderPk0,
            nullifierWin,
            POLICY_ID,
            actionHash,
            issuerId,
            leaf0,
            root2,
            0,
            sibL0AtRoot2,
            nowTs,
            nowTs + 300
        );

        safetyPlane.setProposalVeto(PROPOSAL_HASH, true);
        ActionGate.GateResult memory resVeto = gate.executeRequestV2WithIdentity(req, root2Proof);
        assertFalse(resVeto.approved);
        assertEq(resVeto.reasonCode, ReasonCodes.REJECTED_SAFETY_PLANE);
        assertFalse(leanImt.isNullifierConsumed(address(gate), POLICY_ID, nullifierWin));

        // Após levantar o veto, a mesma prova contra root2 (ainda na janela) aprova e consome o nullifier.
        safetyPlane.setProposalVeto(PROPOSAL_HASH, false);
        ActionGate.GateResult memory resOk = gate.executeRequestV2WithIdentity(req, root2Proof);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertTrue(leanImt.isNullifierConsumed(address(gate), POLICY_ID, nullifierWin));
    }

    /// 16. Teste de consumidor (seam G0): observador externo sem chave privada do titular não consegue
    ///     forjar prova G0 apenas com dados públicos de `CredentialLeafRegistered`; assinaturas com chave
    ///     não vinculada, `v` fora de `{27, 28}` ou `high-s` são rejeitadas antes de SafetyPlane e chat().
    function test_openac_g0_rejects_forged_proof_without_holder_signature() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 16);
        bytes32 issuerId = keccak256("issuer.arkhe.forged.v1");
        bytes32 leaf0 = keccak256("cred.forged.0");
        uint256 holderPk = 0xC001;
        uint256 attackerPk = 0xBAD2;
        address holder = vm.addr(holderPk);
        address attacker = vm.addr(attackerPk);

        // LeanIMTPlus sem signatureVerifier configurado não é produtivo e é bloqueado em setOpenACVerifier.
        vm.expectRevert(ActionGate.NonProductionOpenACVerifier.selector);
        gate.setOpenACVerifier(leanImt);

        // Simulador Fase 0 isolado em test/mocks/ também é bloqueado em setOpenACVerifier.
        MockPhase0OpenACVerifier mockPhase0 = new MockPhase0OpenACVerifier(3600);
        assertFalse(mockPhase0.isProductionVerifier(), "MockPhase0OpenACVerifier deve retornar false");
        vm.expectRevert(ActionGate.NonProductionOpenACVerifier.selector);
        gate.setOpenACVerifier(mockPhase0);

        leanImt.setSignatureVerifier(verifier);
        leanImt.setIssuer(issuerId, true);
        (, bytes32 root1) = leanImt.registerHolderCredentialLeaf(issuerId, leaf0, holder);

        gate.setOpenACVerifier(leanImt);
        gate.setOpenACRequired(true);

        (ActionGate.ActionRequestV2 memory req, bytes32 actionHash) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        bytes32 nullifier = keccak256("null-forged-no-secret");
        bytes32 publicCommitment = keccak256(
            abi.encode(
                keccak256("ARKHE_OPENAC_G0_PHASE0_PROOF_V1"),
                block.chainid,
                address(leanImt),
                nullifier,
                POLICY_ID,
                actionHash,
                issuerId,
                leaf0,
                root1,
                nowTs,
                nowTs + 300
            )
        );
        IOpenACVerifier.IdentityProof memory forgedProof = IOpenACVerifier.IdentityProof({
            nullifier: nullifier,
            policyId: POLICY_ID,
            actionHash: actionHash,
            issuerId: issuerId,
            credentialLeaf: leaf0,
            merkleRoot: root1,
            leafIndex: 0,
            merkleSiblings: new bytes32[](0),
            issuedAt: nowTs,
            expiresAt: nowTs + 300,
            proof: abi.encode(publicCommitment)
        });

        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(
            address(safetyPlane),
            abi.encodeWithSelector(bytes4(keccak256("evaluateAction(bytes32,bytes32,bytes32,bytes32)"))),
            0
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // 16a. Hash público Fase 0 (somente dados de CredentialLeafRegistered) -> REJECTED_INVALID_IDENTITY_PROOF.
        ActionGate.GateResult memory resForged = gate.executeRequestV2WithIdentity(req, forgedProof);
        assertFalse(resForged.approved, "prova forjada sem assinatura do titular deve ser rejeitada");
        assertEq(resForged.reasonCode, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);

        // 16b. Assinatura válida EIP-712 de chave não vinculada à credentialLeaf -> REJECTED_INVALID_IDENTITY_PROOF.
        bytes32 digest = leanImt.computeIdentityProofDigest(
            nullifier, POLICY_ID, actionHash, issuerId, leaf0, root1, nowTs, nowTs + 300
        );
        (uint8 vAtt, bytes32 rAtt, bytes32 sAtt) = vm.sign(attackerPk, digest);
        IOpenACVerifier.IdentityProof memory wrongHolderProof = forgedProof;
        wrongHolderProof.proof = abi.encode(
            ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(attacker), abi.encodePacked(rAtt, sAtt, vAtt)
        );
        ActionGate.GateResult memory resWrongHolder = gate.executeRequestV2WithIdentity(req, wrongHolderProof);
        assertFalse(resWrongHolder.approved, "chave nao vinculada a folha deve ser rejeitada");
        assertEq(resWrongHolder.reasonCode, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);

        // 16c. Assinatura do titular com v fora de {27, 28} -> REJECTED_INVALID_IDENTITY_PROOF.
        (uint8 vHolder, bytes32 rHolder, bytes32 sHolder) = vm.sign(holderPk, digest);
        IOpenACVerifier.IdentityProof memory badVProof = forgedProof;
        badVProof.proof = abi.encode(
            ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(holder), abi.encodePacked(rHolder, sHolder, uint8(26))
        );
        ActionGate.GateResult memory resBadV = gate.executeRequestV2WithIdentity(req, badVProof);
        assertFalse(resBadV.approved, "assinatura com v invalido deve ser rejeitada");
        assertEq(resBadV.reasonCode, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);

        // 16d. Assinatura do titular com high-s (maleabilidade) -> REJECTED_INVALID_IDENTITY_PROOF.
        bytes32 highS = bytes32(SECP256K1_N - uint256(sHolder));
        uint8 flippedV = vHolder == 27 ? 28 : 27;
        IOpenACVerifier.IdentityProof memory highSProof = forgedProof;
        highSProof.proof = abi.encode(
            ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(holder), abi.encodePacked(rHolder, highS, flippedV)
        );
        ActionGate.GateResult memory resHighS = gate.executeRequestV2WithIdentity(req, highSProof);
        assertFalse(resHighS.approved, "assinatura high-s deve ser rejeitada");
        assertEq(resHighS.reasonCode, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
    }

    /// @notice Guardrail 1 (teste de consumidor): `_preflightAndExecute` exige conjunção `S3 && S7 -> E_EXEC`
    ///         e faz curto-circuito para `G_FAIL` com `chat_calls = 0` quando S7 está ausente ou falha.
    function test_preflightAndExecute_requiresS3AndS7Conjunction() public {
        ActionGate strictGate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 digest = strictGate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, strictGate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        // Expect exactly 1 call to IChatModel.chat across the entire test (0 on missing S7, 0 on failed S7, 1 on S3 && S7).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // 1. Sem ISeamS7 configurado: S3 válido, S7 ausente -> G_FAIL (REJECTED_SEAM_S7_MISSING), chat_calls = 0.
        ActionGate.GateResult memory resMissing = strictGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            strictGate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resMissing.approved);
        assertEq(resMissing.reasonCode, ReasonCodes.REJECTED_SEAM_S7_MISSING);
        assertEq(resMissing.reply.length, 0);
        assertEq(resMissing.chatSeed, bytes32(0));
        assertEq(strictGate.lastTerminalState(), ReasonCodes.G_FAIL);
        assertEq(strictGate.proposalTerminalState(PROPOSAL_HASH), ReasonCodes.G_FAIL);
        assertEq(strictGate.proposalFailureCause(PROPOSAL_HASH), ReasonCodes.REJECTED_SEAM_S7_MISSING);

        // 2. Com ISeamS7 configurado porém rejeitando -> G_FAIL (REJECTED_SEAM_S7_FAILED), chat_calls = 0.
        SeamS7Stub localS7 = new SeamS7Stub();
        localS7.setApproved(false);
        strictGate.setSeamS7(localS7);

        ActionGate.GateResult memory resFailed = strictGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            strictGate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resFailed.approved);
        assertEq(resFailed.reasonCode, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertEq(resFailed.reply.length, 0);
        assertEq(resFailed.chatSeed, bytes32(0));
        assertEq(strictGate.lastTerminalState(), ReasonCodes.G_FAIL);
        assertEq(strictGate.proposalTerminalState(PROPOSAL_HASH), ReasonCodes.G_FAIL);

        // 3. Conjunção válida S3 && S7 -> E_EXEC com 1 chamada a IChatModel.chat e digest S7 vinculado ao recibo.
        localS7.setApproved(true);
        ActionGate.GateResult memory resOk = strictGate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            strictGate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(strictGate.lastTerminalState(), ReasonCodes.APPROVED);
        assertTrue(strictGate.receiptSeamS7Digest(resOk.receiptHash) != bytes32(0));
    }

    /// Seam S6: estado HOLD interrompe o pré-voo antes de M1 e IChatModel.chat sem consumir nonce.
    function test_seamS6_hold_short_circuits_before_chat() public {
        bytes32 canonicalRoot = 0xc5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e;
        MockSeamS6 mockS6 = new MockSeamS6(canonicalRoot);
        mockS6.setEvaluation(false, ReasonCodes.WARDEN_HOLD, canonicalRoot, keccak256("quorum-hold-1"));

        gate.setSeamS6(mockS6);
        gate.setSeamS6Required(true);
        gate.setExpectedConstitutionalRoot(canonicalRoot);

        (ActionGate.ActionRequestV2 memory req,) = _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, req.pubkey));

        // Mesmo com veto no SafetyPlane (M1), Seam S6 (L7) tem precedência e retorna WARDEN_HOLD.
        safetyPlane.setProposalVeto(PROPOSAL_HASH, true);
        ActionGate.GateResult memory res = gate.executeRequestV2(req);

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.WARDEN_HOLD);
        assertEq(res.receiptHash, bytes32(0));
        assertEq(res.reply.length, 0);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(mockS6.evalCount(), 1);
    }

    /// Seam S6: divergência de raiz constitucional bloqueia fail-closed com REJECTED_AXIOMATIC_INVARIANT.
    function test_seamS6_axiomatic_root_mismatch_reverts_fail_closed() public {
        bytes32 canonicalRoot = 0xc5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e;
        bytes32 forgedRoot = keccak256("forged-constitutional-root");
        MockSeamS6 mockS6 = new MockSeamS6(forgedRoot);
        mockS6.setEvaluation(true, ReasonCodes.APPROVED, forgedRoot, keccak256("quorum-forged"));

        gate.setSeamS6(mockS6);
        gate.setSeamS6Required(true);
        gate.setExpectedConstitutionalRoot(canonicalRoot);

        (ActionGate.ActionRequestV2 memory req,) = _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, req.pubkey));

        ActionGate.GateResult memory res = gate.executeRequestV2(req);

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_AXIOMATIC_INVARIANT);
        assertEq(gate.lastNonce(signerKey), 0);
        assertEq(mockS6.evalCount(), 1);
    }

    /// Seam S6: dependência indisponível (revert ou address(0) com seamS6Required) falha fechado.
    function test_seamS6_unavailable_fails_closed() public {
        gate.setSeamS6Required(true);
        (ActionGate.ActionRequestV2 memory req,) = _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        ActionGate.GateResult memory resMissing = gate.executeRequestV2(req);
        assertFalse(resMissing.approved);
        assertEq(resMissing.reasonCode, ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE);

        RevertingSeamS6 revS6 = new RevertingSeamS6();
        gate.setSeamS6(revS6);

        ActionGate.GateResult memory resRev = gate.executeRequestV2(req);
        assertFalse(resRev.approved);
        assertEq(resRev.reasonCode, ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE);
    }

    /// Seam S6 ponta a ponta com `SeamS6AxiomaticCore`: HOLD padrão, veto axiomático e aprovação com âncora.
    function test_seamS6_axiomatic_core_approval_hold_and_veto() public {
        SeamS6AxiomaticCore core =
            new SeamS6AxiomaticCore(0xc5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e, address(this));
        bytes32 canonicalRoot = core.CANONICAL_CONSTITUTIONAL_ROOT();
        assertEq(core.constitutionalRoot(), canonicalRoot);

        gate.setSeamS6(core);
        gate.setSeamS6Required(true);
        gate.setExpectedConstitutionalRoot(canonicalRoot);

        (ActionGate.ActionRequestV2 memory req,) = _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, req.pubkey));

        // 1. Sem decisão de quórum L7 registrada -> fail-closed em WARDEN_HOLD.
        ActionGate.GateResult memory resUnrecorded = gate.executeRequestV2(req);
        assertFalse(resUnrecorded.approved);
        assertEq(resUnrecorded.reasonCode, ReasonCodes.WARDEN_HOLD);
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Decisão com raiz constitucional divergente -> REJECTED_AXIOMATIC_INVARIANT.
        bytes32 quorumDigest = keccak256("quorum-l7-approved-001");
        core.recordQuorumDecision(
            PROPOSAL_HASH, ISeamS6.Verdict.APPROVED, keccak256("wrong-root"), quorumDigest, ReasonCodes.APPROVED
        );
        ActionGate.GateResult memory resWrongRoot = gate.executeRequestV2(req);
        assertFalse(resWrongRoot.approved);
        assertEq(resWrongRoot.reasonCode, ReasonCodes.REJECTED_AXIOMATIC_INVARIANT);
        assertEq(gate.lastNonce(signerKey), 0);

        // 3. Decisão VETOED -> REJECTED_AXIOMATIC_INVARIANT.
        core.recordQuorumDecision(PROPOSAL_HASH, ISeamS6.Verdict.VETOED, canonicalRoot, quorumDigest, bytes32(0));
        ActionGate.GateResult memory resVeto = gate.executeRequestV2(req);
        assertFalse(resVeto.approved);
        assertEq(resVeto.reasonCode, ReasonCodes.REJECTED_AXIOMATIC_INVARIANT);
        assertEq(gate.lastNonce(signerKey), 0);

        // 4. Decisão APPROVED com raiz canônica e quórum válido -> aprova, consome nonce e ancora digest S6.
        core.recordQuorumDecision(
            PROPOSAL_HASH, ISeamS6.Verdict.APPROVED, canonicalRoot, quorumDigest, ReasonCodes.APPROVED
        );
        ActionGate.GateResult memory resOk = gate.executeRequestV2(req);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        bytes32 expectedReceiptHash = keccak256(
            abi.encode(
                req.proposalHash,
                req.modelId,
                req.nonce,
                FIXED_SEED,
                keccak256(DEFAULT_REPLY),
                GATE_VERSION,
                POLICY_ID,
                req.signatureScheme,
                req.capabilityFlags,
                req.actionType,
                keccak256(bytes(req.dappName)),
                req.skillId,
                req.skillHash,
                req.proofSchemeId,
                bytes32(0),
                canonicalRoot,
                quorumDigest
            )
        );
        assertEq(resOk.receiptHash, expectedReceiptHash);
    }

    function test_execute_action_short_circuits_on_safety_hold() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        (bytes memory sig,) = _signAction(SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PROMPT);

        safetyPlane.placeProposalHold(PROPOSAL_HASH, ReasonCodes.SAFETY_HOLD);
        assertEq(
            uint256(safetyPlane.getProposalHoldState(PROPOSAL_HASH)), uint256(IGuardianHierarchy.ProposalHoldState.HELD)
        );

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved, "ActionGate deve bloquear proposta em HOLD");
        assertEq(res.reasonCode, ReasonCodes.SAFETY_HOLD, "ActionGate deve propagar ReasonCodes.SAFETY_HOLD");
        assertEq(gate.lastNonce(signerKey), 0, "HOLD nao deve consumir nonce antes da verificacao");
    }

    function test_tool_call_with_identity_and_zero_capability_flags_fails_closed() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());

        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 16);
        leanImt.setSignatureVerifier(verifier);
        bytes32 issuerId = keccak256("issuer.arkhe.toolcall.v1");
        bytes32 leaf0 = keccak256("cred.toolcall.0");
        leanImt.setIssuer(issuerId, true);
        (, bytes32 root1) = leanImt.registerHolderCredentialLeaf(issuerId, leaf0, signer);

        gate.setOpenACVerifier(leanImt);
        gate.setOpenACRequired(true);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes32[] memory emptySiblings = new bytes32[](0);

        vm.expectCall(address(safetyPlane), abi.encodeWithSelector(ISafetyPlane.consumeActionBudget.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // 1. executeRequestV2WithIdentity com TOOL_CALL e capabilityFlags == 0 falha fechado sem consumir orçamento nem nonce.
        (ActionGate.ActionRequestV2 memory zeroFlagsReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        zeroFlagsReq.actionType = ActionGate.ActionType.TOOL_CALL;
        zeroFlagsReq.capabilityFlags = 0;
        bytes32 zeroFlagsHash = gate.computeRequestV2MessageHash(zeroFlagsReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, zeroFlagsHash);
            zeroFlagsReq.signature = abi.encodePacked(r, s, v);
        }
        bytes32 nullifierZero = keccak256("null-toolcall-zero-flags");
        IOpenACVerifier.IdentityProof memory proofZero = _buildSignedIdentityProof(
            leanImt,
            SIGNER_PK,
            nullifierZero,
            POLICY_ID,
            zeroFlagsHash,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs,
            nowTs + 600
        );

        ActionGate.GateResult memory resZero = gate.executeRequestV2WithIdentity(zeroFlagsReq, proofZero);
        assertFalse(resZero.approved);
        assertEq(resZero.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resZero.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);
        assertFalse(leanImt.isNullifierConsumed(address(gate), POLICY_ID, nullifierZero));

        // 2. TOOL_CALL com CAP_PROOF_ENVELOPE sem CAP_SKILL_PIN nem CAP_TYPED_ACTION também falha fechado.
        (ActionGate.ActionRequestV2 memory proofOnlyReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        proofOnlyReq.actionType = ActionGate.ActionType.TOOL_CALL;
        proofOnlyReq.capabilityFlags = gate.CAP_PROOF_ENVELOPE();
        proofOnlyReq.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
        proofOnlyReq.proofEnvelope = abi.encode(bytes32(uint256(1)));
        bytes32 proofOnlyHash = gate.computeRequestV2MessageHash(proofOnlyReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, proofOnlyHash);
            proofOnlyReq.signature = abi.encodePacked(r, s, v);
        }
        bytes32 nullifierProofOnly = keccak256("null-toolcall-proof-only");
        IOpenACVerifier.IdentityProof memory proofOnlyIdentity = _buildSignedIdentityProof(
            leanImt,
            SIGNER_PK,
            nullifierProofOnly,
            POLICY_ID,
            proofOnlyHash,
            issuerId,
            leaf0,
            root1,
            0,
            emptySiblings,
            nowTs,
            nowTs + 600
        );

        ActionGate.GateResult memory resProofOnly = gate.executeRequestV2WithIdentity(proofOnlyReq, proofOnlyIdentity);
        assertFalse(resProofOnly.approved);
        assertEq(resProofOnly.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resProofOnly.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);
        assertFalse(leanImt.isNullifierConsumed(address(gate), POLICY_ID, nullifierProofOnly));
    }

    /// @notice Guardrail fail-closed de AgencyThreshold: rejeita TOOL_CALL de modelo open-weight
    ///         quando `allowedInterface == EPISTEMIC_ONLY` ou sem atestação TEE + recibo probatório válido
    ///         (independentemente de `capabilityFlags` opt-in).
    function testOpenWeightToolCallRejectedWithoutTeeAttestation() public {
        vm.warp(1_800_000_000);
        bytes32 openEpistemicModelId = keccak256("open-weight-epistemic-only-v1");
        bytes32 openInfraModelId = keccak256("open-weight-infra-tee-v1");
        bytes32 weightsHash = keccak256("weights:bitllm-open-v1");
        bytes32 skillId = keccak256("juno-1:5145:skill.agency.v1");
        bytes32 skillHash = sha256("juno-skill-agency-v1");

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address skillGov = address(0x607E);
        policyReg.setGovernance(skillGov);
        vm.prank(skillGov);
        policyReg.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(policyReg);

        bytes32 openProvenanceHash = keccak256("hf://arkhe/open-weight-agency-test@v1");

        registry.setModel(openEpistemicModelId, address(mockModel));
        registry.bindOpenWeightBundleSpec(
            openEpistemicModelId,
            openProvenanceHash,
            weightsHash,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION,
            false
        );
        registry.setOpenWeightSpec(
            openEpistemicModelId, true, ModelRegistry.AllowedInterface.EPISTEMIC_ONLY, weightsHash
        );

        registry.setModel(openInfraModelId, address(mockModel));
        registry.bindOpenWeightBundleSpec(
            openInfraModelId,
            openProvenanceHash,
            weightsHash,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION,
            false
        );
        registry.setOpenWeightSpec(
            openInfraModelId, true, ModelRegistry.AllowedInterface.INFRASTRUCTURAL_WITH_TEE, weightsHash
        );

        assertEq(
            uint256(gate.classifyAgencyThreshold(ActionGate.ActionType.CHAT)),
            uint256(ActionGate.AgencyThreshold.EPISTEMIC_ADVISORY)
        );
        assertEq(
            uint256(gate.classifyAgencyThreshold(ActionGate.ActionType.TOOL_CALL)),
            uint256(ActionGate.AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE)
        );
        assertEq(
            uint256(gate.classifyAgencyThreshold(ActionGate.ActionType.STATE_TRANSITION)),
            uint256(ActionGate.AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE)
        );

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // 1. Open-weight EPISTEMIC_ONLY tentando TOOL_CALL deve ser rejeitado fail-closed sem chamar chat().
        (ActionGate.ActionRequestV2 memory epistemicToolReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, openEpistemicModelId, 1, PROMPT);
        epistemicToolReq.actionType = ActionGate.ActionType.TOOL_CALL;
        epistemicToolReq.capabilityFlags = gate.CAP_SKILL_PIN();
        epistemicToolReq.skillId = skillId;
        epistemicToolReq.skillHash = skillHash;
        {
            bytes32 h = gate.computeRequestV2MessageHash(epistemicToolReq);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, h);
            epistemicToolReq.signature = abi.encodePacked(r, s, v);
        }

        // Das 4 chamadas executeRequestV2 abaixo (2 rejeitadas + 2 aprovadas), IChatModel.chat deve ser chamado exatamente 2 vezes.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);
        ActionGate.GateResult memory resEpistemic = gate.executeRequestV2(epistemicToolReq);
        assertFalse(resEpistemic.approved, "EPISTEMIC_ONLY open-weight nao pode executar TOOL_CALL");
        assertEq(resEpistemic.reasonCode, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
        assertEq(resEpistemic.reply.length, 0);
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Open-weight INFRASTRUCTURAL_WITH_TEE tentando TOOL_CALL sem TEE e sem CAP_PROOF_ENVELOPE (bypass opt-in).
        (ActionGate.ActionRequestV2 memory infraNoTeeReq,) =
            _buildSignedBasicRequestV2(keccak256("prop-open-infra-no-tee"), openInfraModelId, 1, PROMPT);
        infraNoTeeReq.actionType = ActionGate.ActionType.TOOL_CALL;
        infraNoTeeReq.capabilityFlags = gate.CAP_SKILL_PIN();
        infraNoTeeReq.skillId = skillId;
        infraNoTeeReq.skillHash = skillHash;
        {
            bytes32 h = gate.computeRequestV2MessageHash(infraNoTeeReq);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, h);
            infraNoTeeReq.signature = abi.encodePacked(r, s, v);
        }

        ActionGate.GateResult memory resNoTee = gate.executeRequestV2(infraNoTeeReq);
        assertFalse(resNoTee.approved, "Open-weight TOOL_CALL sem TEE deve falhar fechado mesmo sem opt-in");
        assertEq(resNoTee.reasonCode, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
        assertEq(resNoTee.reply.length, 0);
        assertEq(gate.lastNonce(signerKey), 0);

        // 3. Open-weight EPISTEMIC_ONLY executando CHAT (epistêmico) continua permitido.
        (ActionGate.ActionRequestV2 memory epistemicChatReq,) =
            _buildSignedBasicRequestV2(keccak256("prop-open-chat"), openEpistemicModelId, 1, PROMPT);
        epistemicChatReq.actionType = ActionGate.ActionType.CHAT;
        {
            bytes32 h = gate.computeRequestV2MessageHash(epistemicChatReq);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, h);
            epistemicChatReq.signature = abi.encodePacked(r, s, v);
        }
        ActionGate.GateResult memory resChat = gate.executeRequestV2(epistemicChatReq);
        assertTrue(resChat.approved, "Chamada CHAT epistemica de modelo open-weight deve ser permitida");
        assertEq(resChat.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        // 4. Open-weight INFRASTRUCTURAL_WITH_TEE com prova + atestação TEE válidas é aprovado em TOOL_CALL.
        uint256 attestorPk = 0x7EE9;
        address attestor = vm.addr(attestorPk);
        bytes32 mrEnclave = keccak256("agievm-agency-mrenclave");
        bytes32 mrSigner = keccak256("agievm-agency-mrsigner");
        bytes32 tcbUpToDate = keccak256("UpToDate");
        bytes memory sampleQuote = hex"0300020000000000aabbccdd";

        AlwaysValidProofVerifier proofVerifier = new AlwaysValidProofVerifier();
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(proofVerifier));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        WavsSgxTeeVerifier tee = new WavsSgxTeeVerifier(address(this), 3600);
        MockDcapQuoteVerifier dcap = new MockDcapQuoteVerifier(true, tcbUpToDate);
        tee.setDcapQuoteVerifier(address(dcap), true);
        tee.setPinnedMeasurement(mrEnclave, mrSigner, true);
        tee.setPinnedMeasurement(mrEnclave, true);
        tee.setAuthorizedAttestor(attestor, true);
        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(tee);

        bytes32 workloadId = keccak256("agievm-open-weight-workload-001");
        bytes memory proofEnvelope = abi.encode(bytes32(uint256(7)));
        (ActionGate.ActionRequestV2 memory infraWithTeeReq,) =
            _buildSignedBasicRequestV2(keccak256("prop-open-infra-tee-ok"), openInfraModelId, 2, PROMPT);
        infraWithTeeReq.actionType = ActionGate.ActionType.TOOL_CALL;
        infraWithTeeReq.capabilityFlags = gate.CAP_SKILL_PIN() | gate.CAP_PROOF_ENVELOPE();
        infraWithTeeReq.skillId = skillId;
        infraWithTeeReq.skillHash = skillHash;
        infraWithTeeReq.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
        infraWithTeeReq.workloadId = workloadId;
        infraWithTeeReq.proofEnvelope = proofEnvelope;
        bytes32 msgHashOk = gate.computeRequestV2MessageHash(infraWithTeeReq);
        bytes32[] memory proofInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, msgHashOk, openInfraModelId, workloadId
        );
        infraWithTeeReq.proofPublicInputs = proofInputs;
        bytes32 proofDigest = keccak256(abi.encode(proofEnvelope, proofInputs));
        infraWithTeeReq.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            msgHashOk,
            proofDigest,
            workloadId,
            uint64(block.timestamp),
            tcbUpToDate,
            sampleQuote
        );
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, msgHashOk);
            infraWithTeeReq.signature = abi.encodePacked(r, s, v);
        }

        ActionGate.GateResult memory resWithTee = gate.executeRequestV2(infraWithTeeReq);
        assertTrue(resWithTee.approved, "Open-weight TOOL_CALL com TEE e prova validos deve ser aprovado");
        assertEq(resWithTee.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 2);
    }

    /// 14. AgencyThreshold fail-closed: modelos open-weight (com `weightsHash` vinculado no `ModelRegistry`)
    ///     em `ActionType.TOOL_CALL` exigem obrigatoriamente `CAP_PROOF_ENVELOPE` ou `CAP_DUAL_FACTOR_BN254_TEE`
    ///     com atestação TEE válida, enquanto `ActionType.CHAT` (advisory) permanece permitido sem TEE.
    function testOpenWeightWeightsHashToolCallRejectedWithoutTeeAttestation() public {
        vm.warp(1_800_000_000);

        bytes32 openWeightModelId = keccak256("open-weight-bitllm-v1");
        bytes32 canonicalWeights = sha256("open-weight-bitllm-weights-v1");
        registry.setModel(openWeightModelId, address(mockModel));
        registry.bindModelWeightsHash(openWeightModelId, canonicalWeights);

        // Configura skill pinado para que o passo 5 (CAP_SKILL_PIN) seja aprovado e o bloqueio ocorra no AgencyThreshold.
        bytes32 skillId = keccak256("skill.openweight.infra.v1");
        bytes32 skillHash = sha256("skill-manifest-openweight-infra-v1");
        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address skillGov = address(0x607E);
        policyReg.setGovernance(skillGov);
        vm.prank(skillGov);
        policyReg.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(policyReg);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // 1. TOOL_CALL de modelo open-weight apenas com CAP_SKILL_PIN (sem CAP_PROOF_ENVELOPE/CAP_DUAL_FACTOR_BN254_TEE)
        //    deve falhar fechado com REASON_AGENCY_THRESHOLD_DENIED sem consumir orçamento, nonce ou chamar chat().
        //    Ao longo do teste: 0 chamadas nos 2 casos rejeitados + exatamente 2 chamadas nos 2 controles positivos finais.
        vm.expectCall(address(safetyPlane), abi.encodeWithSelector(ISafetyPlane.consumeActionBudget.selector), 2);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);

        (ActionGate.ActionRequestV2 memory noProofReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, openWeightModelId, 1, PROMPT);
        noProofReq.actionType = ActionGate.ActionType.TOOL_CALL;
        noProofReq.capabilityFlags = gate.CAP_SKILL_PIN();
        noProofReq.skillId = skillId;
        noProofReq.skillHash = skillHash;
        bytes32 noProofHash = gate.computeRequestV2MessageHash(noProofReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, noProofHash);
            noProofReq.signature = abi.encodePacked(r, s, v);
        }

        ActionGate.GateResult memory resNoProof = gate.executeRequestV2(noProofReq);
        assertFalse(resNoProof.approved);
        assertEq(resNoProof.reasonCode, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
        assertEq(resNoProof.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. TOOL_CALL de modelo open-weight com CAP_SKILL_PIN | CAP_PROOF_ENVELOPE mas sem teeAttestation falha fechado.
        AlwaysValidProofVerifier proofVerifier = new AlwaysValidProofVerifier();
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(proofVerifier));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        gate.setProofSchemeRouter(router);

        uint256 attestorPk = 0x7EE9;
        address attestor = vm.addr(attestorPk);
        bytes32 mrEnclave = keccak256("agency-threshold-mrenclave");
        bytes32 mrSigner = keccak256("agency-threshold-mrsigner");
        bytes32 tcbUpToDate = keccak256("UpToDate");
        bytes memory sampleQuote = hex"0300020000000000aabbccdd";

        WavsSgxTeeVerifier tee = new WavsSgxTeeVerifier(address(this), 3600);
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, tcbUpToDate);
        tee.setDcapQuoteVerifier(address(mockDcap), true);
        tee.setPinnedMeasurement(mrEnclave, mrSigner, true);
        tee.setPinnedMeasurement(mrEnclave, true);
        tee.setAuthorizedAttestor(attestor, true);
        gate.setTeeAttestationVerifier(tee);

        bytes32 workloadId = keccak256("agency-threshold-workload-001");
        bytes memory proofEnvelope = abi.encode(bytes32(uint256(7)));
        (ActionGate.ActionRequestV2 memory missingTeeReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, openWeightModelId, 1, PROMPT);
        missingTeeReq.actionType = ActionGate.ActionType.TOOL_CALL;
        missingTeeReq.capabilityFlags = gate.CAP_SKILL_PIN() | gate.CAP_PROOF_ENVELOPE();
        missingTeeReq.skillId = skillId;
        missingTeeReq.skillHash = skillHash;
        missingTeeReq.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
        missingTeeReq.workloadId = workloadId;
        missingTeeReq.proofEnvelope = proofEnvelope;
        bytes32 missingTeeHash = gate.computeRequestV2MessageHash(missingTeeReq);
        missingTeeReq.proofPublicInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, missingTeeHash, openWeightModelId, workloadId
        );
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, missingTeeHash);
            missingTeeReq.signature = abi.encodePacked(r, s, v);
        }

        ActionGate.GateResult memory resMissingTee = gate.executeRequestV2(missingTeeReq);
        assertFalse(resMissingTee.approved);
        assertEq(resMissingTee.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        assertEq(gate.lastNonce(signerKey), 0);

        // 3. Controle positivo 1: ActionType.CHAT (advisory) no mesmo modelo open-weight passa sem TEE.
        (ActionGate.ActionRequestV2 memory advisoryReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, openWeightModelId, 1, PROMPT);
        advisoryReq.actionType = ActionGate.ActionType.CHAT;
        advisoryReq.capabilityFlags = 0;
        bytes32 advisoryHash = gate.computeRequestV2MessageHash(advisoryReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, advisoryHash);
            advisoryReq.signature = abi.encodePacked(r, s, v);
        }
        ActionGate.GateResult memory resAdvisory = gate.executeRequestV2(advisoryReq);
        assertTrue(resAdvisory.approved);
        assertEq(resAdvisory.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        // 4. Controle positivo 2: TOOL_CALL de modelo open-weight com CAP_SKILL_PIN | CAP_PROOF_ENVELOPE
        //    e atestação TEE válida é aprovado.
        (ActionGate.ActionRequestV2 memory attestedReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, openWeightModelId, 2, PROMPT);
        attestedReq.actionType = ActionGate.ActionType.TOOL_CALL;
        attestedReq.capabilityFlags = gate.CAP_SKILL_PIN() | gate.CAP_PROOF_ENVELOPE();
        attestedReq.skillId = skillId;
        attestedReq.skillHash = skillHash;
        attestedReq.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
        attestedReq.workloadId = workloadId;
        attestedReq.proofEnvelope = proofEnvelope;
        bytes32 attestedHash = gate.computeRequestV2MessageHash(attestedReq);
        bytes32[] memory attestedInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, attestedHash, openWeightModelId, workloadId
        );
        attestedReq.proofPublicInputs = attestedInputs;
        bytes32 proofDigest = keccak256(abi.encode(proofEnvelope, attestedInputs));
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, attestedHash);
            attestedReq.signature = abi.encodePacked(r, s, v);
        }
        attestedReq.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            attestedHash,
            proofDigest,
            workloadId,
            uint64(block.timestamp),
            tcbUpToDate,
            sampleQuote
        );

        ActionGate.GateResult memory resAttested = gate.executeRequestV2(attestedReq);
        assertTrue(resAttested.approved);
        assertEq(resAttested.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 2);
    }

    /// @notice Saídas de modelos open-weight em `ActionType.TOOL_CALL` devem reverter sem
    ///         `WormGraphReceiptAnchor` (fail-closed) e rejeitar recibos sem `teeQuoteHash` ou
    ///         `microkernelPolicyHash` vinculados.
    function testOpenWeightEffectRevertsWithoutAttestedEvidentiaryAnchoring() public {
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        bytes32 canonicalWeights = sha256("open-weight-tool-call-weights-v1");
        bytes32 skillId = keccak256("skill-open-weight-exec");
        bytes32 skillHash = keccak256("skill-open-weight-exec-hash-v1");
        address skillGov = address(0x607E);

        policyReg.setGovernance(skillGov);
        vm.prank(skillGov);
        policyReg.pinSkill(skillId, skillHash);
        registry.bindModelWeightsHash(MODEL_ID, canonicalWeights);
        gate.setPolicyRegistry(policyReg);
        gate.setBitLlmReceiptValidator(bitLlmValidator);

        (ActionGate.ActionRequestV2 memory req,) = _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        req.actionType = ActionGate.ActionType.TOOL_CALL;
        req.capabilityFlags = gate.CAP_SKILL_PIN();
        req.skillId = skillId;
        req.skillHash = skillHash;
        bytes32 reqHash = gate.computeRequestV2MessageHash(req);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, reqHash);
            req.signature = abi.encodePacked(r, s, v);
        }

        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory validReceipt = _buildBitLlmReceipt(
            bitLlmValidator, PROPOSAL_HASH, MODEL_ID, canonicalWeights, bytes("tool-call-open-weight-out"), 80, 20
        );

        // 1. Sem `WormGraphReceiptAnchor` configurado (`receiptAnchor == address(0)`), DEVE reverter fail-closed.
        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2WithBitLlmReceipt(req, validReceipt);

        // 2. Modelo open-weight tentando `TOOL_CALL` sem recibo atestado também DEVE reverter fail-closed.
        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2(req);

        // 3. Recibo apenas com ECDSA + modelWeightsHash mas sem `teeQuoteHash` (bytes32(0)) rejeita fail-closed.
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory noTeeReceipt = _buildBitLlmReceiptWithAttestation(
            bitLlmValidator,
            PROPOSAL_HASH,
            MODEL_ID,
            canonicalWeights,
            bytes("tool-call-no-tee"),
            80,
            20,
            bytes32(0),
            keccak256("bitllm-microkernel-policy-allow-v1")
        );
        ActionGate.GateResult memory resNoTee = gate.executeRequestV2WithBitLlmReceipt(req, noTeeReceipt);
        assertFalse(resNoTee.approved);
        assertEq(resNoTee.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        assertEq(anchor.sequence(), 0);

        // 4. Recibo sem `microkernelPolicyHash` (bytes32(0)) rejeita fail-closed.
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory noPolicyReceipt = _buildBitLlmReceiptWithAttestation(
            bitLlmValidator,
            PROPOSAL_HASH,
            MODEL_ID,
            canonicalWeights,
            bytes("tool-call-no-policy"),
            80,
            20,
            keccak256("bitllm-tee-quote-v1"),
            bytes32(0)
        );
        ActionGate.GateResult memory resNoPolicy = gate.executeRequestV2WithBitLlmReceipt(req, noPolicyReceipt);
        assertFalse(resNoPolicy.approved);
        assertEq(resNoPolicy.reasonCode, ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertEq(anchor.sequence(), 0);

        // 5. Com `WormGraphReceiptAnchor`, `teeQuoteHash` e `microkernelPolicyHash` válidos -> aprova e ancora.
        ActionGate.GateResult memory resOk = gate.executeRequestV2WithBitLlmReceipt(req, validReceipt);
        assertTrue(resOk.approved);
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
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

    function test_asm_state_transition_emits_receipt_and_blocks_unauthorized() public {
        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address asmGov = address(0xA5A1);
        policyReg.setGovernance(asmGov);
        gate.setPolicyRegistry(policyReg);

        string memory asmDapp = "asm.working_memory";
        bytes32 asmSkillId = keccak256(bytes(asmDapp));
        bytes32 asmSkillHash = keccak256("asm-state-transition-v1");
        bytes32 asmScope = keccak256("scope:asm:working-memory:v1");
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // Nas etapas 1..3 (rejeitadas), chat() não deve ser chamado; apenas a etapa 4 (autorizada) chama chat() uma vez.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // 1. STATE_TRANSITION sem CAP_SKILL_PIN nem CAP_TYPED_ACTION falha fechado sem chamar chat() nem avançar nonce.
        (ActionGate.ActionRequestV2 memory unauthFlagsReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        unauthFlagsReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        unauthFlagsReq.capabilityFlags = 0;
        unauthFlagsReq.actionScope = asmScope;
        bytes32 unauthFlagsHash = gate.computeRequestV2MessageHash(unauthFlagsReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, unauthFlagsHash);
            unauthFlagsReq.signature = abi.encodePacked(r, s, v);
        }
        ActionGate.GateResult memory resNoFlags = gate.executeRequestV2(unauthFlagsReq);
        assertFalse(resNoFlags.approved);
        assertEq(resNoFlags.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resNoFlags.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. STATE_TRANSITION com CAP_TYPED_ACTION mas skill ASM não pinada no AegisPolicyRegistry falha fechado.
        (ActionGate.ActionRequestV2 memory unpinnedReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        unpinnedReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        unpinnedReq.capabilityFlags = gate.CAP_TYPED_ACTION();
        unpinnedReq.dappName = asmDapp;
        unpinnedReq.skillHash = asmSkillHash;
        unpinnedReq.actionScope = asmScope;
        bytes32 unpinnedHash = gate.computeRequestV2MessageHash(unpinnedReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, unpinnedHash);
            unpinnedReq.signature = abi.encodePacked(r, s, v);
        }
        ActionGate.GateResult memory resUnpinned = gate.executeRequestV2(unpinnedReq);
        assertFalse(resUnpinned.approved);
        assertEq(resUnpinned.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
        assertEq(resUnpinned.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);

        // Pinagem autorizada da skill ASM no AegisPolicyRegistry.
        vm.prank(asmGov);
        policyReg.pinSkill(asmSkillId, asmSkillHash);

        // 3. STATE_TRANSITION com skill pinada mas actionScope == bytes32(0) falha fechado (REJECTED_POLICY_SCOPE_MISMATCH).
        (ActionGate.ActionRequestV2 memory zeroScopeReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        zeroScopeReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        zeroScopeReq.capabilityFlags = gate.CAP_TYPED_ACTION();
        zeroScopeReq.dappName = asmDapp;
        zeroScopeReq.skillHash = asmSkillHash;
        zeroScopeReq.actionScope = bytes32(0);
        bytes32 zeroScopeHash = gate.computeRequestV2MessageHash(zeroScopeReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, zeroScopeHash);
            zeroScopeReq.signature = abi.encodePacked(r, s, v);
        }
        ActionGate.GateResult memory resZeroScope = gate.executeRequestV2(zeroScopeReq);
        assertFalse(resZeroScope.approved);
        assertEq(resZeroScope.reasonCode, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);
        assertEq(resZeroScope.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);

        // 4. STATE_TRANSITION autorizada (skill pinada + actionScope não nulo) executa e emite ActionReceiptV2Anchored com STATE_TRANSITION.
        (ActionGate.ActionRequestV2 memory authReq,) = _buildSignedBasicRequestV2(PROPOSAL_HASH, MODEL_ID, 1, PROMPT);
        authReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        authReq.capabilityFlags = gate.CAP_TYPED_ACTION();
        authReq.dappName = asmDapp;
        authReq.skillHash = asmSkillHash;
        authReq.actionScope = asmScope;
        bytes32 authHash = gate.computeRequestV2MessageHash(authReq);
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, authHash);
            authReq.signature = abi.encodePacked(r, s, v);
        }

        vm.recordLogs();
        ActionGate.GateResult memory resAuth = gate.executeRequestV2(authReq);
        assertTrue(resAuth.approved);
        assertEq(resAuth.reasonCode, ReasonCodes.APPROVED);
        assertTrue(resAuth.receiptHash != bytes32(0));
        assertEq(gate.lastNonce(signerKey), 1);

        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 v2Topic = keccak256(
            "ActionReceiptV2Anchored(bytes32,bytes32,bytes32,uint256,bytes32,uint256,bytes32,bytes32,bytes32,bytes32,uint256,uint8,string,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,bytes32,bytes32,bytes32)"
        );
        bool foundStateTransitionEvent = false;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length == 4 && logs[i].topics[0] == v2Topic && logs[i].topics[1] == resAuth.receiptHash)
            {
                // O campo actionType ocupa a palavra 9 (índice 8, offset 256 bytes) em ActionReceiptV2Anchored.
                uint256 rawActionTypeWord;
                bytes memory logData = logs[i].data;
                assertGe(logData.length, 608);
                assembly {
                    rawActionTypeWord := mload(add(logData, add(32, mul(8, 32))))
                }
                assertEq(rawActionTypeWord, uint256(ActionGate.ActionType.STATE_TRANSITION));
                foundStateTransitionEvent = true;
                break;
            }
        }
        assertTrue(foundStateTransitionEvent, "ActionReceiptV2Anchored com ActionType.STATE_TRANSITION ausente");
    }

    /// @notice Regressão OW-G2/OW-G3: `ActionType.STATE_TRANSITION` em modelo open-weight
    ///         (`bindModelWeightsHash`) exige `CAP_PROOF_ENVELOPE`/`CAP_DUAL_FACTOR_BN254_TEE` com TEE
    ///         ou recibo BitLLM/TEE ancorado no `WormGraphReceiptAnchor` (sem bypass por `actionType`).
    function testOpenWeightStateTransitionEnforcesAgencyThresholdAndAttestedAnchoring() public {
        vm.warp(1_800_000_000);

        bytes32 openWeightModelId = keccak256("open-weight-state-transition-model-v1");
        bytes32 canonicalWeights = sha256("open-weight-state-transition-canonical-weights-v1");
        bytes32 skillId = keccak256("skill.openweight.state.v1");
        bytes32 skillHash = sha256("skill-manifest-openweight-state-v1");
        bytes32 stateScope = keccak256("scope:openweight:state:v1");

        registry.setModel(openWeightModelId, address(mockModel));
        registry.bindModelWeightsHash(openWeightModelId, canonicalWeights);

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address skillGov = address(0x607E);
        policyReg.setGovernance(skillGov);
        vm.prank(skillGov);
        policyReg.pinSkill(skillId, skillHash);
        gate.setPolicyRegistry(policyReg);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // 1. STATE_TRANSITION sem prova V2 e sem recibo BitLLM falha fechado com REASON_AGENCY_THRESHOLD_DENIED.
        (ActionGate.ActionRequestV2 memory noProofReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, openWeightModelId, 1, PROMPT);
        noProofReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        noProofReq.actionScope = stateScope;
        noProofReq.capabilityFlags = gate.CAP_SKILL_PIN();
        noProofReq.skillId = skillId;
        noProofReq.skillHash = skillHash;
        {
            bytes32 h = gate.computeRequestV2MessageHash(noProofReq);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, h);
            noProofReq.signature = abi.encodePacked(r, s, v);
        }

        // Apenas o controle positivo via CAP_PROOF_ENVELOPE invoca IChatModel.chat() (o caminho BitLLM usa o recibo).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        ActionGate.GateResult memory resNoProof = gate.executeRequestV2(noProofReq);
        assertFalse(resNoProof.approved);
        assertEq(resNoProof.reasonCode, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
        assertEq(resNoProof.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. Controle positivo 1: STATE_TRANSITION com CAP_PROOF_ENVELOPE + prova + atestação TEE válida aprova.
        AlwaysValidProofVerifier proofVerifier = new AlwaysValidProofVerifier();
        ProofSchemeRouter router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(proofVerifier));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        gate.setProofSchemeRouter(router);

        uint256 attestorPk = 0x7EE9;
        address attestor = vm.addr(attestorPk);
        bytes32 mrEnclave = keccak256("state-transition-mrenclave");
        bytes32 mrSigner = keccak256("state-transition-mrsigner");
        bytes32 tcbUpToDate = keccak256("UpToDate");
        bytes memory sampleQuote = hex"0300020000000000aabbccdd";

        WavsSgxTeeVerifier tee = new WavsSgxTeeVerifier(address(this), 3600);
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, tcbUpToDate);
        tee.setDcapQuoteVerifier(address(mockDcap), true);
        tee.setPinnedMeasurement(mrEnclave, mrSigner, true);
        tee.setPinnedMeasurement(mrEnclave, true);
        tee.setAuthorizedAttestor(attestor, true);
        gate.setTeeAttestationVerifier(tee);

        bytes32 workloadId = keccak256("state-transition-workload-001");
        bytes memory proofEnvelope = abi.encode(bytes32(uint256(11)));
        (ActionGate.ActionRequestV2 memory attestedReq,) =
            _buildSignedBasicRequestV2(keccak256("prop-st-attested"), openWeightModelId, 1, PROMPT);
        attestedReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        attestedReq.actionScope = stateScope;
        attestedReq.capabilityFlags = gate.CAP_SKILL_PIN() | gate.CAP_PROOF_ENVELOPE();
        attestedReq.skillId = skillId;
        attestedReq.skillHash = skillHash;
        attestedReq.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
        attestedReq.workloadId = workloadId;
        attestedReq.proofEnvelope = proofEnvelope;
        bytes32 attestedHash = gate.computeRequestV2MessageHash(attestedReq);
        bytes32[] memory attestedInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, attestedHash, openWeightModelId, workloadId
        );
        attestedReq.proofPublicInputs = attestedInputs;
        bytes32 proofDigest = keccak256(abi.encode(proofEnvelope, attestedInputs));
        {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, attestedHash);
            attestedReq.signature = abi.encodePacked(r, s, v);
        }
        attestedReq.teeAttestation = _makeV2CoAttestation(
            tee,
            attestorPk,
            mrEnclave,
            mrSigner,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            attestedHash,
            proofDigest,
            workloadId,
            uint64(block.timestamp),
            tcbUpToDate,
            sampleQuote
        );

        ActionGate.GateResult memory resAttested = gate.executeRequestV2(attestedReq);
        assertTrue(resAttested.approved);
        assertEq(resAttested.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);

        // 3. OW-G3 (AttestedEvidentiaryAnchoring) em STATE_TRANSITION:
        //    sem WormGraphReceiptAnchor reverte; sem recibo BitLLM reverte; com recibo BitLLM/TEE válido aprova e ancora.
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        gate.setBitLlmReceiptValidator(bitLlmValidator);

        bytes32 bitLlmProposal = keccak256("prop-st-bitllm");
        (ActionGate.ActionRequestV2 memory bitLlmReq,) =
            _buildSignedBasicRequestV2(bitLlmProposal, openWeightModelId, 2, PROMPT);
        bitLlmReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        bitLlmReq.actionScope = stateScope;
        bitLlmReq.capabilityFlags = gate.CAP_SKILL_PIN();
        bitLlmReq.skillId = skillId;
        bitLlmReq.skillHash = skillHash;
        {
            bytes32 h = gate.computeRequestV2MessageHash(bitLlmReq);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, h);
            bitLlmReq.signature = abi.encodePacked(r, s, v);
        }

        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory validReceipt = _buildBitLlmReceipt(
            bitLlmValidator, bitLlmProposal, openWeightModelId, canonicalWeights, bytes("st-bitllm-ok"), 80, 20
        );

        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2WithBitLlmReceipt(bitLlmReq, validReceipt);

        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2(bitLlmReq);
        assertEq(anchor.sequence(), 0);

        ActionGate.GateResult memory resBitLlm = gate.executeRequestV2WithBitLlmReceipt(bitLlmReq, validReceipt);
        assertTrue(resBitLlm.approved);
        assertEq(resBitLlm.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 2);
        assertEq(anchor.sequence(), 1);

        (
            bytes32 anchoredReceiptHash,
            bytes32 anchoredWeights,
            bytes32 anchoredTeeQuote,
            bytes32 anchoredPolicy,
            uint64 anchoredSeq,
            bytes32 anchoredMmrRoot
        ) = gate.receiptEvidentiaryAnchoring(resBitLlm.receiptHash);
        assertEq(anchoredReceiptHash, resBitLlm.receiptHash);
        assertEq(anchoredWeights, canonicalWeights);
        assertEq(anchoredTeeQuote, validReceipt.teeQuoteHash);
        assertEq(anchoredPolicy, validReceipt.microkernelPolicyHash);
        assertEq(anchoredSeq, 1);
        assertTrue(anchoredMmrRoot != bytes32(0));
    }

    /// @notice Teste consumidor fail-closed: `ActionType.STATE_TRANSITION` em modelo open-weight
    ///         (`modelWeightsHash != bytes32(0)`) exige `CAP_PROOF_ENVELOPE`/`CAP_DUAL_FACTOR_BN254_TEE`
    ///         com atestação TEE válida ou recibo BitLLM ancorado em `WormGraphReceiptAnchor`.
    function test_state_transition_open_weight_requires_tee_and_anchor() public {
        vm.warp(1_800_000_000);

        bytes32 openWeightModelId = keccak256("open-weight-state-transition-v1");
        bytes32 canonicalWeights = sha256("open-weight-state-transition-weights-v1");
        registry.setModel(openWeightModelId, address(mockModel));
        registry.bindModelWeightsHash(openWeightModelId, canonicalWeights);

        string memory asmDapp = "asm.working_memory";
        bytes32 asmSkillId = keccak256(bytes(asmDapp));
        bytes32 asmSkillHash = keccak256("asm-open-weight-state-transition-v1");
        bytes32 asmScope = keccak256("scope:asm:open-weight-state-transition:v1");

        AegisPolicyRegistry policyReg = new AegisPolicyRegistry();
        address asmGov = address(0xA5A2);
        policyReg.setGovernance(asmGov);
        vm.prank(asmGov);
        policyReg.pinSkill(asmSkillId, asmSkillHash);
        gate.setPolicyRegistry(policyReg);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // Apenas o controle positivo V2 com CAP_PROOF_ENVELOPE+TEE invoca chat() (o caminho BitLLM usa a resposta do recibo).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // 1. STATE_TRANSITION de modelo open-weight sem CAP_PROOF_ENVELOPE/CAP_DUAL_FACTOR_BN254_TEE e sem recibo BitLLM
        //    deve falhar fechado em `_checkAgencyThreshold` com REASON_AGENCY_THRESHOLD_DENIED (0 chamadas a chat()).
        (ActionGate.ActionRequestV2 memory baseReq,) =
            _buildSignedBasicRequestV2(PROPOSAL_HASH, openWeightModelId, 1, PROMPT);
        baseReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
        baseReq.capabilityFlags = gate.CAP_TYPED_ACTION();
        baseReq.dappName = asmDapp;
        baseReq.skillHash = asmSkillHash;
        baseReq.actionScope = asmScope;
        {
            bytes32 baseHash = gate.computeRequestV2MessageHash(baseReq);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, baseHash);
            baseReq.signature = abi.encodePacked(r, s, v);
        }

        ActionGate.GateResult memory resNoProof = gate.executeRequestV2(baseReq);
        assertFalse(resNoProof.approved);
        assertEq(resNoProof.reasonCode, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
        assertEq(resNoProof.receiptHash, bytes32(0));
        assertEq(gate.lastNonce(signerKey), 0);

        // 2. STATE_TRANSITION com recibo BitLLM válido mas sem `WormGraphReceiptAnchor` configurado DEVE reverter
        //    em `requiresAttestedAnchoring` com `MissingAttestedEvidentiaryAnchor`.
        BitLlmReceiptValidator bitLlmValidator = new BitLlmReceiptValidator();
        gate.setBitLlmReceiptValidator(bitLlmValidator);
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory validReceipt = _buildBitLlmReceipt(
            bitLlmValidator,
            PROPOSAL_HASH,
            openWeightModelId,
            canonicalWeights,
            bytes("state-transition-open-weight-out"),
            80,
            20
        );

        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2WithBitLlmReceipt(baseReq, validReceipt);

        // 3. Com `WormGraphReceiptAnchor` configurado, STATE_TRANSITION sem recibo BitLLM nem prova V2 reverte fail-closed.
        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        vm.expectRevert(ActionGate.MissingAttestedEvidentiaryAnchor.selector);
        gate.executeRequestV2(baseReq);

        // 4. Controle positivo 1: STATE_TRANSITION com recibo BitLLM válido e `WormGraphReceiptAnchor` aprova e ancora.
        ActionGate.GateResult memory resBitLlm = gate.executeRequestV2WithBitLlmReceipt(baseReq, validReceipt);
        assertTrue(resBitLlm.approved);
        assertEq(resBitLlm.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.lastNonce(signerKey), 1);
        assertEq(anchor.sequence(), 1);
        {
            (
                bytes32 anchoredReceiptHash,
                bytes32 anchoredWeights,
                bytes32 anchoredTeeQuote,
                bytes32 anchoredPolicy,
                uint64 anchoredSeq,
                bytes32 anchoredMmrRoot
            ) = gate.receiptEvidentiaryAnchoring(resBitLlm.receiptHash);
            assertEq(anchoredReceiptHash, resBitLlm.receiptHash);
            assertEq(anchoredWeights, canonicalWeights);
            assertEq(anchoredTeeQuote, validReceipt.teeQuoteHash);
            assertEq(anchoredPolicy, validReceipt.microkernelPolicyHash);
            assertEq(anchoredSeq, 1);
            assertTrue(anchoredMmrRoot != bytes32(0));
        }

        // 5. STATE_TRANSITION com CAP_PROOF_ENVELOPE sem atestação TEE falha fechado; com atestação TEE válida aprova.
        {
            AlwaysValidProofVerifier proofVerifier = new AlwaysValidProofVerifier();
            ProofSchemeRouter router = new ProofSchemeRouter(address(this));
            router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, address(proofVerifier));
            router.setSchemePolicy(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
            );
            registry.setProofSchemePolicy(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
            );
            gate.setProofSchemeRouter(router);

            uint256 attestorPk = 0x7EEA;
            bytes32 mrEnclave = keccak256("state-transition-mrenclave");
            bytes32 mrSigner = keccak256("state-transition-mrsigner");
            bytes32 tcbUpToDate = keccak256("UpToDate");

            WavsSgxTeeVerifier tee = new WavsSgxTeeVerifier(address(this), 3600);
            MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, tcbUpToDate);
            tee.setDcapQuoteVerifier(address(mockDcap), true);
            tee.setPinnedMeasurement(mrEnclave, mrSigner, true);
            tee.setPinnedMeasurement(mrEnclave, true);
            tee.setAuthorizedAttestor(vm.addr(attestorPk), true);
            gate.setTeeAttestationVerifier(tee);

            bytes32 workloadId = keccak256("state-transition-workload-001");
            bytes memory proofEnvelope = abi.encode(bytes32(uint256(9)));
            (ActionGate.ActionRequestV2 memory teeReq,) =
                _buildSignedBasicRequestV2(PROPOSAL_HASH, openWeightModelId, 2, PROMPT);
            teeReq.actionType = ActionGate.ActionType.STATE_TRANSITION;
            teeReq.capabilityFlags = gate.CAP_TYPED_ACTION() | gate.CAP_PROOF_ENVELOPE();
            teeReq.dappName = asmDapp;
            teeReq.skillHash = asmSkillHash;
            teeReq.actionScope = asmScope;
            teeReq.proofSchemeId = ReasonCodes.PROOF_SCHEME_BN254_GROTH16;
            teeReq.workloadId = workloadId;
            teeReq.proofEnvelope = proofEnvelope;
            bytes32 teeReqHash = gate.computeRequestV2MessageHash(teeReq);
            bytes32[] memory expectedInputs = gate.computeExpectedProofPublicInputs(
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16, teeReqHash, openWeightModelId, workloadId
            );
            teeReq.proofPublicInputs = expectedInputs;
            {
                (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, teeReqHash);
                teeReq.signature = abi.encodePacked(r, s, v);
            }

            ActionGate.GateResult memory resMissingTee = gate.executeRequestV2(teeReq);
            assertFalse(resMissingTee.approved);
            assertEq(resMissingTee.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
            assertEq(gate.lastNonce(signerKey), 1);

            teeReq.teeAttestation = _makeV2CoAttestation(
                tee,
                attestorPk,
                mrEnclave,
                mrSigner,
                ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
                teeReqHash,
                keccak256(abi.encode(proofEnvelope, expectedInputs)),
                workloadId,
                uint64(block.timestamp),
                tcbUpToDate,
                hex"0300020000000000aabbccdd"
            );

            ActionGate.GateResult memory resAttested = gate.executeRequestV2(teeReq);
            assertTrue(resAttested.approved);
            assertEq(resAttested.reasonCode, ReasonCodes.APPROVED);
            assertEq(gate.lastNonce(signerKey), 2);
        }
    }
}

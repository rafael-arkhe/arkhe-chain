// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {DeployStage3} from "../script/DeployStage3.s.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {EIP1271Verifier} from "../src/EIP1271Verifier.sol";
import {HtnStepVerifier} from "../src/HtnStepVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IEd25519Verifier} from "../src/IEd25519Verifier.sol";
import {IERC1271} from "../src/IERC1271.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {IHTNStepVerifier} from "../src/IHTNStepVerifier.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {ISignatureVerifier} from "../src/ISignatureVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {P256Verifier} from "../src/P256Verifier.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";
import {ActionGateMultiStepHelper} from "./helpers/ActionGateMultiStepHelper.sol";
import {SignatureVerifierRouter} from "../src/SignatureVerifierRouter.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function signP256(uint256 privateKey, bytes32 digest) external returns (bytes32 r, bytes32 s);
    function publicKeyP256(uint256 privateKey) external returns (uint256 x, uint256 y);
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
}

/// @notice Carteira multisig/ERC-4337 simulada que valida assinaturas ECDSA via EIP-1271.
contract MockSmartWallet is IERC1271 {
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes memory signature) external view override returns (bytes4) {
        if (signature.length != 65) return 0xffffffff;
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }
        address recovered = ecrecover(hash, v, r, s);
        if (recovered != address(0) && recovered == owner) {
            return IERC1271.isValidSignature.selector;
        }
        return 0xffffffff;
    }
}

/// @notice Doble determinístico de `IEd25519Verifier` para testes de roteamento Stage 3 no Foundry.
contract MockEd25519ForStage3 is IEd25519Verifier {
    mapping(bytes32 => bytes32) private _validSignatures;

    function registerValidSignature(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey) external {
        require(signature.length == 64, "sig must be 64 bytes");
        require(pubkey.length == 32, "pubkey must be 32 bytes");
        _validSignatures[keccak256(abi.encodePacked(messageHash, pubkey))] = keccak256(signature);
    }

    function verifyEd25519(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey)
        public
        view
        override
        returns (bool)
    {
        if (pubkey.length != 32 || signature.length != 64) {
            return false;
        }
        bytes32 expected = _validSignatures[keccak256(abi.encodePacked(messageHash, pubkey))];
        return expected != bytes32(0) && expected == keccak256(signature);
    }

    function verify(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (signatureScheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (verifyEd25519(messageHash, signature, pubkey)) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function verifyMessage(bytes calldata message, bytes calldata signature, bytes calldata pubkey)
        external
        view
        override
        returns (bool)
    {
        return verifyEd25519(keccak256(message), signature, pubkey);
    }

    function supportedScheme() external pure override returns (bytes32) {
        return ReasonCodes.SCHEME_ED25519;
    }
}

/// @notice Modelo de teste que consome gás configurável para validar o teto `maxGas` em `ActionGate`.
contract GasHeavyChatModel is IChatModel {
    uint256 public immutable iterations;

    constructor(uint256 iterations_) {
        iterations = iterations_;
    }

    function card() external pure override returns (string memory) {
        return "gas-heavy-chat-model";
    }

    function chat(bytes calldata prompt) external view override returns (Answer memory answer) {
        bytes32 acc = keccak256(prompt);
        for (uint256 i = 0; i < iterations; i++) {
            acc = keccak256(abi.encode(acc, i));
        }
        return Answer({read: prompt, reply: abi.encodePacked(acc), seed: acc});
    }

    function replay(bytes calldata prompt, bytes32 seed) external pure override returns (Answer memory answer) {
        return Answer({read: prompt, reply: prompt, seed: seed});
    }
}

contract Stage3IntegrationTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 private constant P256_HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;

    uint256 private constant EOA_PK = 0xA11CE;
    uint256 private constant WALLET_OWNER_PK = 0xB0B;
    uint256 private constant P256_PK = 0xCAFEBABE12345678;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 private constant POLICY_ID = keccak256("aegis-policy-stage3-v1");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-stage3");
    bytes32 private constant MODEL_ID_OTHER = keccak256("chatevm-mock-other");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-stage3-001");
    bytes private constant PROMPT = bytes("verificar acao governada stage3");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage3-aprovada");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage3-deterministica");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private ecdsaVerifier;
    EIP1271Verifier private eip1271Verifier;
    P256Verifier private p256Verifier;
    MockEd25519ForStage3 private ed25519Verifier;
    SignatureVerifierRouter private router;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    ActionGate private gate;
    SeamS7Stub private seamS7;
    MockSmartWallet private smartWallet;

    address private eoaSigner;
    uint256 private p256PubX;
    uint256 private p256PubY;
    uint256 private activePolicyVersion;

    function setUp() public {
        vm.warp(1_700_000_000);

        eoaSigner = vm.addr(EOA_PK);
        smartWallet = new MockSmartWallet(vm.addr(WALLET_OWNER_PK));
        (p256PubX, p256PubY) = vm.publicKeyP256(P256_PK);

        policyRegistry = new AegisPolicyRegistry();
        activePolicyVersion = policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:chat:governed"),
            uint64(block.timestamp + 1 days),
            keccak256("aegis-policy-doc-v1")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: activePolicyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("aegis-policy-doc-v1"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setWindowConfig(3600, 10);

        ecdsaVerifier = new ECDSAVerifier();
        eip1271Verifier = new EIP1271Verifier(0);
        p256Verifier = new P256Verifier();
        ed25519Verifier = new MockEd25519ForStage3();
        router = new SignatureVerifierRouter(ecdsaVerifier, eip1271Verifier, p256Verifier, ed25519Verifier);

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage3", DEFAULT_REPLY, keccak256("salt-s3"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, router, modelRegistry, GATE_VERSION, POLICY_ID);
        seamS7 = new SeamS7Stub();
        gate.setSeamS7(seamS7);
        safetyPlane.setAuthorizedGate(address(gate));
    }

    function _signEcdsa(uint256 pk, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signP256LowS(uint256 pk, bytes32 digest) internal returns (bytes memory) {
        (bytes32 r, bytes32 s) = vm.signP256(pk, digest);
        uint256 sVal = uint256(s);
        if (sVal > P256_HALF_N) {
            sVal = P256_N - sVal;
        }
        return abi.encodePacked(r, bytes32(sVal));
    }

    function _assertValidS3Receipt(
        ActionGate.GateResult memory res,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes32 scheme,
        Vm.Log[] memory logs
    ) internal view {
        assert(res.approved);
        assert(res.reasonCode == ReasonCodes.APPROVED);
        assert(res.chatSeed == FIXED_SEED);

        bytes32 expectedReplyHash = keccak256(DEFAULT_REPLY);
        bytes32 expectedReceiptHash = keccak256(
            abi.encode(proposalHash, modelId, nonce, FIXED_SEED, expectedReplyHash, GATE_VERSION, POLICY_ID, scheme)
        );
        assert(res.replyHash == expectedReplyHash);
        assert(res.receiptHash == expectedReceiptHash);

        // Verifica replay determinístico sem alterar a ABI de IChatModel.
        IChatModel.Answer memory replayed = IChatModel(address(mockModel)).replay(PROMPT, res.chatSeed);
        assert(keccak256(replayed.reply) == res.replyHash);
        assert(replayed.seed == res.chatSeed);

        // Verifica evento ReceiptAnchored emitido pelo ActionGate (compatível com verify_receipt.py).
        assert(logs.length == 1);
        assert(logs[0].emitter == address(gate));
        assert(logs[0].topics[1] == expectedReceiptHash);
        assert(logs[0].topics[2] == proposalHash);
        assert(logs[0].topics[3] == modelId);
        (
            bytes32 loggedSeed,
            uint256 loggedGasUsed,
            bytes32 loggedReplyHash,
            bytes32 loggedGateVer,
            bytes32 loggedPolicy,
            bytes32 loggedScheme
        ) = abi.decode(logs[0].data, (bytes32, uint256, bytes32, bytes32, bytes32, bytes32));
        assert(loggedSeed == FIXED_SEED);
        assert(loggedGasUsed > 0);
        assert(loggedReplyHash == expectedReplyHash);
        assert(loggedGateVer == GATE_VERSION);
        assert(loggedPolicy == POLICY_ID);
        assert(loggedScheme == scheme);
    }

    /// 1. Verifica S3 ponta a ponta para ECDSA, EIP-1271 e P-256 através do SignatureVerifierRouter.
    function test_s3_receipt_verification_for_ecdsa_eip1271_and_p256() public {
        // A. ECDSA secp256k1 (Stage 0 roteado pelo Stage 3 Router)
        {
            bytes32 digest = gate.computeMessageHash(
                PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
            );
            bytes memory sig = _signEcdsa(EOA_PK, digest);
            vm.recordLogs();
            ActionGate.GateResult memory res = gate.executeAction(
                PROPOSAL_HASH,
                MODEL_ID,
                1,
                PROMPT,
                sig,
                abi.encodePacked(eoaSigner),
                ReasonCodes.SCHEME_ECDSA_SECP256K1,
                gate.safetyPlane().currentPolicyEpoch().epochId
            );
            _assertValidS3Receipt(
                res, PROPOSAL_HASH, MODEL_ID, 1, ReasonCodes.SCHEME_ECDSA_SECP256K1, vm.getRecordedLogs()
            );
        }

        // B. EIP-1271 (carteira de contrato inteligente)
        {
            bytes32 digest = gate.computeMessageHash(
                PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
            );
            bytes memory sig = _signEcdsa(WALLET_OWNER_PK, digest);
            vm.recordLogs();
            ActionGate.GateResult memory res = gate.executeAction(
                PROPOSAL_HASH,
                MODEL_ID,
                1,
                PROMPT,
                sig,
                abi.encodePacked(address(smartWallet)),
                ReasonCodes.SCHEME_EIP1271,
                gate.safetyPlane().currentPolicyEpoch().epochId
            );
            _assertValidS3Receipt(res, PROPOSAL_HASH, MODEL_ID, 1, ReasonCodes.SCHEME_EIP1271, vm.getRecordedLogs());
        }

        // C. P-256 / secp256r1 (chave de hardware ou passkey)
        {
            bytes32 digest = gate.computeMessageHash(
                PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
            );
            bytes memory sig = _signP256LowS(P256_PK, digest);
            bytes memory pubkey = abi.encodePacked(bytes32(p256PubX), bytes32(p256PubY));
            vm.recordLogs();
            ActionGate.GateResult memory res = gate.executeAction(
                PROPOSAL_HASH,
                MODEL_ID,
                1,
                PROMPT,
                sig,
                pubkey,
                ReasonCodes.SCHEME_P256_SECP256R1,
                gate.safetyPlane().currentPolicyEpoch().epochId
            );
            _assertValidS3Receipt(
                res, PROPOSAL_HASH, MODEL_ID, 1, ReasonCodes.SCHEME_P256_SECP256R1, vm.getRecordedLogs()
            );
        }
    }

    /// 2.1 Ordem M1: disjuntor de guardião bloqueia antes do verificador e de IChatModel.chat().
    function test_m1_veto_circuit_breaker_blocks_before_verifier_and_chat() public {
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = _signEcdsa(EOA_PK, digest);
        safetyPlane.tripCircuitBreaker();
        _assertVetoBlocksM1(
            PROPOSAL_HASH, MODEL_ID, 1, sig, abi.encodePacked(eoaSigner), ReasonCodes.REJECTED_CIRCUIT_BREAKER
        );
    }

    /// 2.2 Ordem M1: modelo pausado por guardião bloqueia antes do verificador e de chat().
    function test_m1_veto_paused_model_blocks_before_verifier_and_chat() public {
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = _signEcdsa(EOA_PK, digest);
        safetyPlane.pauseModel(MODEL_ID);
        _assertVetoBlocksM1(
            PROPOSAL_HASH, MODEL_ID, 1, sig, abi.encodePacked(eoaSigner), ReasonCodes.REJECTED_SAFETY_PLANE
        );
    }

    /// 2.3 Ordem M1: proposta em HOLD por guardião bloqueia antes do verificador e de chat().
    function test_m1_veto_proposal_blocks_before_verifier_and_chat() public {
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = _signEcdsa(EOA_PK, digest);
        address guardianBeta = address(0x60A2D1A2);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.BETA, guardianBeta);
        vm.prank(guardianBeta);
        safetyPlane.placeProposalHold(PROPOSAL_HASH, ReasonCodes.SAFETY_HOLD);
        _assertVetoBlocksM1(PROPOSAL_HASH, MODEL_ID, 1, sig, abi.encodePacked(eoaSigner), ReasonCodes.SAFETY_HOLD);
    }

    /// 2.4 Ordem M1: modelo fora da allowlist bloqueia antes do verificador e de chat().
    function test_m1_veto_model_not_allowlisted_blocks_before_verifier_and_chat() public {
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = _signEcdsa(EOA_PK, digest);
        safetyPlane.setModelAllowed(MODEL_ID, false);
        _assertVetoBlocksM1(
            PROPOSAL_HASH, MODEL_ID, 1, sig, abi.encodePacked(eoaSigner), ReasonCodes.REJECTED_MODEL_NOT_ALLOWED
        );
    }

    /// 2.5 Ordem M1: incompatibilidade de modelId com a política Aegis bloqueia antes do verificador e de chat().
    function test_m1_veto_policy_model_mismatch_blocks_before_verifier_and_chat() public {
        bytes32 digestOther = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID_OTHER, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sigOther = _signEcdsa(EOA_PK, digestOther);
        _assertVetoBlocksM1(
            PROPOSAL_HASH,
            MODEL_ID_OTHER,
            1,
            sigOther,
            abi.encodePacked(eoaSigner),
            ReasonCodes.REJECTED_POLICY_MODEL_MISMATCH
        );
    }

    /// 2.6 Ordem M1: orçamento por janela temporal bloqueia excedente antes do verificador e de chat().
    function test_m1_veto_rate_limit_blocks_before_verifier_and_chat() public {
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        safetyPlane.setModelWindowBudget(MODEL_ID, 1);

        bytes32 digest1 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        ActionGate.GateResult memory ok1 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _signEcdsa(EOA_PK, digest1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(ok1.approved);

        bytes32 digest2 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig2 = _signEcdsa(EOA_PK, digest2);
        _assertVetoBlocksM1(PROPOSAL_HASH, MODEL_ID, 2, sig2, pubkey, ReasonCodes.REJECTED_RATE_LIMIT);
    }

    /// 2.6b Orçamento por janela temporal renova automaticamente na janela seguinte.
    function test_rate_limit_resets_on_next_window() public {
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        safetyPlane.setModelWindowBudget(MODEL_ID, 1);

        bytes32 digest1 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        ActionGate.GateResult memory ok1 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _signEcdsa(EOA_PK, digest1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(ok1.approved);

        bytes32 digest2 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig2 = _signEcdsa(EOA_PK, digest2);
        ActionGate.GateResult memory blocked = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!blocked.approved);
        assert(blocked.reasonCode == ReasonCodes.REJECTED_RATE_LIMIT);

        // Avança para a próxima janela de 1 hora: orçamento renova.
        vm.warp(1_700_000_000 + 3600);
        ActionGate.GateResult memory ok2 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(ok2.approved);
    }

    /// 2.6c Rejeições não autenticadas (assinatura inválida, esquema não suportado e nonce repetido)
    ///      não consomem orçamento de rate-limit nem bloqueiam chamada legítima subsequente.
    function test_unauthenticated_rejections_do_not_consume_rate_limit_budget() public {
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        safetyPlane.setModelWindowBudget(MODEL_ID, 1);
        uint256 windowId = block.timestamp / safetyPlane.windowDuration();
        assert(safetyPlane.windowActionCount(MODEL_ID, windowId) == 0);

        // 1. Assinatura inválida (assinada por chave diferente do signatário declarado) não consome orçamento.
        bytes32 digest1 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory wrongSig = _signEcdsa(WALLET_OWNER_PK, digest1);
        ActionGate.GateResult memory badSigRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            wrongSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!badSigRes.approved);
        assert(badSigRes.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(safetyPlane.windowActionCount(MODEL_ID, windowId) == 0);

        // 2. Esquema não suportado não consome orçamento.
        ActionGate.GateResult memory badSchemeRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"deadbeef",
            pubkey,
            keccak256("UNSUPPORTED_SIG_SCHEME"),
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!badSchemeRes.approved);
        assert(badSchemeRes.reasonCode == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        assert(safetyPlane.windowActionCount(MODEL_ID, windowId) == 0);

        // 3. Chamada legítima subsequente com orçamento 1 deve ser aprovada e consumir exatamente 1 unidade.
        bytes memory validSig1 = _signEcdsa(EOA_PK, digest1);
        ActionGate.GateResult memory ok1 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            validSig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(ok1.approved);
        assert(ok1.reasonCode == ReasonCodes.APPROVED);
        assert(safetyPlane.windowActionCount(MODEL_ID, windowId) == 1);

        // 4. Amplia orçamento para 2 e valida que nonce repetido rejeita sem consumir a segunda unidade.
        safetyPlane.setModelWindowBudget(MODEL_ID, 2);
        ActionGate.GateResult memory replayRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            validSig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!replayRes.approved);
        assert(replayRes.reasonCode == ReasonCodes.REJECTED_REPLAY_NONCE);
        assert(safetyPlane.windowActionCount(MODEL_ID, windowId) == 1);

        // 5. Segunda chamada legítima (nonce 2) ainda dispõe da segunda unidade de orçamento.
        bytes32 digest2 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        ActionGate.GateResult memory ok2 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            _signEcdsa(EOA_PK, digest2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(ok2.approved);
        assert(ok2.reasonCode == ReasonCodes.APPROVED);
        assert(safetyPlane.windowActionCount(MODEL_ID, windowId) == 2);
    }

    /// 2.6d Chamada direta a consumeActionBudget reverte com Unauthorized se authorizedGate for zero ou remetente terceiro.
    function test_direct_consume_budget_reverts_when_authorized_gate_unset_or_foreign() public {
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(eoaSigner)));

        // Caso A: SafetyPlane recém-implantado com authorizedGate == address(0) falha fechado.
        SafetyPlane freshPlane = new SafetyPlane(policyRegistry);
        freshPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: activePolicyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("aegis-policy-doc-v1"),
                activatedAt: 0
            })
        );
        freshPlane.setModelAllowed(MODEL_ID, true);
        freshPlane.setWindowConfig(3600, 1);

        vm.expectRevert(SafetyPlane.ZeroAddress.selector);
        freshPlane.setAuthorizedGate(address(0));

        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        freshPlane.consumeActionBudget(PROPOSAL_HASH, MODEL_ID, signerKey);

        // Caso B: SafetyPlane com authorizedGate configurado rejeita remetente terceiro e admin.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.consumeActionBudget(PROPOSAL_HASH, MODEL_ID, signerKey);

        vm.prank(address(0xBEEF));
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.consumeActionBudget(PROPOSAL_HASH, MODEL_ID, signerKey);
    }

    /// 2.7 Ordem M1: política Aegis revogada bloqueia antes do verificador e de chat().
    function test_m1_veto_revoked_policy_blocks_before_verifier_and_chat() public {
        policyRegistry.revokePolicyVersion(POLICY_ID, activePolicyVersion, ReasonCodes.REJECTED_POLICY_REVOKED);
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = _signEcdsa(EOA_PK, digest);
        _assertVetoBlocksM1(
            PROPOSAL_HASH, MODEL_ID, 1, sig, abi.encodePacked(eoaSigner), ReasonCodes.REJECTED_POLICY_REVOKED
        );
    }

    /// 2.8 Ordem M1: política Aegis expirada bloqueia antes do verificador e de chat().
    function test_m1_veto_expired_policy_blocks_before_verifier_and_chat() public {
        uint256 v2 = policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope:chat:governed"),
            uint64(1_700_000_000 + 60),
            keccak256("aegis-policy-doc-v2")
        );
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 2,
                policyId: POLICY_ID,
                policyVersion: v2,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("aegis-policy-doc-v2"),
                activatedAt: 0
            })
        );
        vm.warp(1_700_000_000 + 60);

        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = _signEcdsa(EOA_PK, digest);
        _assertVetoBlocksM1(
            PROPOSAL_HASH, MODEL_ID, 1, sig, abi.encodePacked(eoaSigner), ReasonCodes.REJECTED_POLICY_EXPIRED
        );
    }

    function _assertVetoBlocksM1(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory sig,
        bytes memory pubkey,
        bytes32 expectedReason
    ) internal {
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        uint256 nonceBefore = gate.lastNonce(signerKey);

        // Ordem estrita M1: nem o roteador de assinatura nem IChatModel.chat() podem ser invocados.
        vm.expectCall(address(router), abi.encodeWithSelector(ISignatureVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            modelId,
            nonce,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assert(!res.approved);
        assert(res.reasonCode == expectedReason);
        assert(res.receiptHash == bytes32(0));
        assert(res.chatSeed == bytes32(0));
        assert(gate.lastNonce(signerKey) == nonceBefore);

        // Apenas SafetyVetoRecorded deve ser emitido pelo SafetyPlane (nenhum ReceiptAnchored no ActionGate).
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assert(logs.length == 1);
        assert(logs[0].emitter == address(safetyPlane));
    }

    /// 3. Paridade de interface ISafetyPlane entre SafetyPlaneStub (Stage 0) e SafetyPlane (Stage 3).
    function test_safety_plane_interface_parity_with_stub() public {
        assert(!safetyPlane.IS_STAGE0_STUB());
        SafetyPlaneStub stub = new SafetyPlaneStub();
        assert(stub.IS_STAGE0_STUB());

        ISafetyPlane asInterfaceProd = safetyPlane;
        ISafetyPlane asInterfaceStub = stub;

        ActionGate stubGate = new ActionGate(asInterfaceStub, router, modelRegistry, GATE_VERSION, POLICY_ID);
        ActionGate prodGate = new ActionGate(asInterfaceProd, router, modelRegistry, GATE_VERSION, POLICY_ID);

        assert(address(stubGate.safetyPlane()) == address(stub));
        assert(address(prodGate.safetyPlane()) == address(safetyPlane));

        // Paridade v1.5: ambos expõem getSignedSafetyVeto().vetoHash diretamente via ISafetyPlane.
        ISafetyPlane.SignedSafetyVeto memory prodVeto = asInterfaceProd.getSignedSafetyVeto(PROPOSAL_HASH);
        ISafetyPlane.SignedSafetyVeto memory stubVeto = asInterfaceStub.getSignedSafetyVeto(PROPOSAL_HASH);
        assert(!prodVeto.active && prodVeto.vetoHash == bytes32(0));
        assert(!stubVeto.active && stubVeto.vetoHash == bytes32(0));
    }

    /// 4. Roteador rejeita esquemas não suportados (ex.: FN-DSA adiado) sem invocar chat().
    function test_router_rejects_unsupported_schemes() public {
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        bytes32 unsupportedScheme = keccak256("SCHEME_FN_DSA_DEFERRED");
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"deadbeef",
            hex"1234",
            unsupportedScheme,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        assert(res.receiptHash == bytes32(0));
    }

    /// 5.1 Heartbeat ausente com enforcement ativo -> REJECTED_INDETERMINATE sem chat() ou avanço de nonce.
    function test_heartbeat_missing_fails_closed_with_indeterminate() public {
        address relayer = address(0xBEEF);
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        bytes32 digest1 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig1 = _signEcdsa(EOA_PK, digest1);

        safetyPlane.setHeartbeatRelayer(relayer);
        safetyPlane.setHeartbeatConfig(true, 120);
        (bool allowedMissing, bytes32 reasonMissing) = safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assert(!allowedMissing);
        assert(reasonMissing == ReasonCodes.REJECTED_INDETERMINATE);
        _assertVetoBlocksM1(PROPOSAL_HASH, MODEL_ID, 1, sig1, pubkey, ReasonCodes.REJECTED_INDETERMINATE);
    }

    /// 5.2 Heartbeat com zero-TTL (misconfigured) falha fechado com REJECTED_INDETERMINATE mesmo com registro prévio.
    function test_heartbeat_zero_ttl_fails_closed_with_indeterminate() public {
        address relayer = address(0xBEEF);
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        bytes32 digest1 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig1 = _signEcdsa(EOA_PK, digest1);

        safetyPlane.setHeartbeatRelayer(relayer);
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(100, uint64(block.timestamp), keccak256("juno-proof-100"));

        safetyPlane.setHeartbeatConfig(true, 0);
        assert(!safetyPlane.isHeartbeatFresh());
        _assertVetoBlocksM1(PROPOSAL_HASH, MODEL_ID, 1, sig1, pubkey, ReasonCodes.REJECTED_INDETERMINATE);
    }

    /// 5.3 Heartbeat expirado falha fechado e recuperação do relayer após unjail restaura execução.
    function test_heartbeat_stale_fails_closed_and_relayer_recovery_restores_execution() public {
        address relayer = address(0xBEEF);
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes32 digest1 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig1 = _signEcdsa(EOA_PK, digest1);

        safetyPlane.setHeartbeatRelayer(relayer);
        safetyPlane.setHeartbeatConfig(true, 120);

        // Relayer não autorizado não pode registrar heartbeat.
        vm.prank(address(0xBAD));
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.recordHeartbeat(100, uint64(block.timestamp), keccak256("juno-proof-100"));

        // Relayer publica heartbeat válido -> execução aprovada enquanto dentro do TTL.
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(100, uint64(block.timestamp), keccak256("juno-proof-100"));
        assert(safetyPlane.isHeartbeatFresh());
        assert(safetyPlane.lastHeartbeatBlockHeight() == 100);
        assert(safetyPlane.lastHeartbeatTimestamp() == uint64(block.timestamp));

        // Altura não monotônica é rejeitada.
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.StaleHeartbeatHeight.selector, uint64(100), uint64(100)));
        safetyPlane.recordHeartbeat(100, uint64(block.timestamp), keccak256("juno-proof-dup"));

        ActionGate.GateResult memory ok1 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(ok1.approved);
        assert(ok1.reasonCode == ReasonCodes.APPROVED);
        assert(gate.lastNonce(signerKey) == 1);

        // Avança além do TTL -> REJECTED_INDETERMINATE sem chat() nem avanço de nonce.
        uint64 warpedTs = 1_700_000_000 + 121;
        vm.warp(warpedTs);
        assert(!safetyPlane.isHeartbeatFresh());

        bytes32 digest2 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig2 = _signEcdsa(EOA_PK, digest2);
        ActionGate.GateResult memory staleRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!staleRes.approved);
        assert(staleRes.reasonCode == ReasonCodes.REJECTED_INDETERMINATE);
        assert(gate.lastNonce(signerKey) == 1);

        // Recuperação após unjail: relayer posta novo heartbeat -> execução volta a aprovar.
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(120, warpedTs, keccak256("juno-proof-120"));
        assert(safetyPlane.isHeartbeatFresh());
        ActionGate.GateResult memory ok2 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(ok2.approved);
        assert(ok2.reasonCode == ReasonCodes.APPROVED);
        assert(gate.lastNonce(signerKey) == 2);
    }

    /// 5.4 Heartbeat com timestamp regressivo é rejeitado com StaleHeartbeatTimestamp mesmo com altura crescente.
    function test_heartbeat_rejects_backwards_timestamp() public {
        address relayer = address(0xBEEF);
        safetyPlane.setHeartbeatRelayer(relayer);
        safetyPlane.setHeartbeatConfig(true, 120);

        uint64 initialTs = uint64(block.timestamp);
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(100, initialTs, keccak256("juno-proof-100"));

        uint64 backwardsTs = initialTs - 1;
        vm.prank(relayer);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.StaleHeartbeatTimestamp.selector, backwardsTs, initialTs));
        safetyPlane.recordHeartbeat(101, backwardsTs, keccak256("juno-proof-101-backwards"));

        assert(safetyPlane.lastHeartbeatBlockHeight() == 100);
        assert(safetyPlane.lastHeartbeatTimestamp() == initialTs);
    }

    /// 5.5 Heartbeat com desvio futuro acima de MAX_HEARTBEAT_FUTURE_SKEW_SECONDS é rejeitado; no limite é aceito e clampado.
    function test_heartbeat_rejects_excessive_future_skew() public {
        address relayer = address(0xBEEF);
        safetyPlane.setHeartbeatRelayer(relayer);
        safetyPlane.setHeartbeatConfig(true, 120);

        uint64 nowTs = uint64(block.timestamp);
        uint64 maxAllowedTs = nowTs + safetyPlane.MAX_HEARTBEAT_FUTURE_SKEW_SECONDS();
        uint64 excessiveFutureTs = maxAllowedTs + 1;

        vm.prank(relayer);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.FutureHeartbeatTimestamp.selector, excessiveFutureTs, maxAllowedTs)
        );
        safetyPlane.recordHeartbeat(100, excessiveFutureTs, keccak256("juno-proof-100-future"));

        // No limite exato (nowTs + 30s), o heartbeat é aceito e effectiveTs é clampado para nowTs.
        vm.prank(relayer);
        safetyPlane.recordHeartbeat(100, maxAllowedTs, keccak256("juno-proof-100-boundary"));
        assert(safetyPlane.lastHeartbeatBlockHeight() == 100);
        assert(safetyPlane.lastHeartbeatTimestamp() == nowTs);
        assert(safetyPlane.isHeartbeatFresh());
    }

    /// 6. Ordem de precedência: SAFETY_VETO e REJECTED_CIRCUIT_BREAKER precedem REJECTED_INDETERMINATE;
    ///    heartbeat vencido precede vetos legados, allowlist e rate limit.
    function test_heartbeat_staleness_priority_order() public {
        safetyPlane.setHeartbeatConfig(true, 60);
        // Sem heartbeat -> normalmente REJECTED_INDETERMINATE.
        safetyPlane.setModelAllowed(MODEL_ID, false);
        safetyPlane.pauseModel(MODEL_ID);
        (bool allowedStale, bytes32 reasonStale) = safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assert(!allowedStale);
        assert(reasonStale == ReasonCodes.REJECTED_INDETERMINATE);

        // Circuit breaker tem prioridade sobre heartbeat vencido.
        safetyPlane.tripCircuitBreaker();
        (bool allowedCb, bytes32 reasonCb) = safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assert(!allowedCb);
        assert(reasonCb == ReasonCodes.REJECTED_CIRCUIT_BREAKER);

        // SAFETY_VETO assinado irreversível tem prioridade máxima sobre tudo.
        safetyPlane.setSignatureVerifier(ecdsaVerifier);
        bytes32 vetoDigest = safetyPlane.computeSignedVetoDigest(PROPOSAL_HASH, ReasonCodes.SAFETY_VETO);
        bytes memory vetoSig = _signEcdsa(EOA_PK, vetoDigest);
        safetyPlane.configureWardenTriumvirate(eoaSigner, address(0x2002), address(0x2003));
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_HASH,
            ReasonCodes.SAFETY_VETO,
            vetoSig,
            abi.encodePacked(eoaSigner),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        (bool allowedVeto, bytes32 reasonVeto) = safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assert(!allowedVeto);
        assert(reasonVeto == ReasonCodes.SAFETY_VETO);
    }

    /// 7. Roteamento Stage 3 para SCHEME_ED25519 via SignatureVerifierRouter e ActionGate.
    function test_s3_router_dispatches_scheme_ed25519_and_executes_action() public {
        assert(router.resolveVerifier(ReasonCodes.SCHEME_ED25519) == address(ed25519Verifier));

        bytes memory ed25519Pubkey = hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 42, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = abi.encodePacked(
            keccak256(abi.encodePacked("R", digest, ed25519Pubkey)),
            keccak256(abi.encodePacked("S", digest, ed25519Pubkey))
        );

        // Assinatura não registrada falha fechado com REJECTED_INVALID_SIGNATURE.
        (bool badValid, bytes32 badReason) = router.verify(digest, sig, ed25519Pubkey, ReasonCodes.SCHEME_ED25519);
        assert(!badValid);
        assert(badReason == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Assinatura registrada aprova no roteador e gera recibo S3 ponta a ponta no ActionGate.
        ed25519Verifier.registerValidSignature(digest, sig, ed25519Pubkey);
        (bool okValid, bytes32 okReason) = router.verify(digest, sig, ed25519Pubkey, ReasonCodes.SCHEME_ED25519);
        assert(okValid);
        assert(okReason == ReasonCodes.APPROVED);

        vm.recordLogs();
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            42,
            PROMPT,
            sig,
            ed25519Pubkey,
            ReasonCodes.SCHEME_ED25519,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        _assertValidS3Receipt(res, PROPOSAL_HASH, MODEL_ID, 42, ReasonCodes.SCHEME_ED25519, vm.getRecordedLogs());
    }

    function _buildSignedV2Request(
        uint256 nonce,
        bytes32 actionScope,
        uint256 capabilityFlags,
        bytes32 planId,
        uint256 stepIndex,
        bytes32 parentReceiptHash
    ) internal view returns (ActionGate.ActionRequestV2 memory) {
        return ActionGateMultiStepHelper.buildSignedStep(
            gate,
            ActionGateMultiStepHelper.StepParams({
                proposalHash: keccak256(abi.encode(PROPOSAL_HASH, nonce, planId, stepIndex)),
                modelId: MODEL_ID,
                nonce: nonce,
                prompt: PROMPT,
                signerPk: EOA_PK,
                actionScope: actionScope,
                capabilityFlags: capabilityFlags,
                planId: planId,
                stepIndex: stepIndex,
                parentReceiptHash: parentReceiptHash
            })
        );
    }

    /// 8. Enforcement on-chain de `PolicyRecord.actionScope`: escopo divergente falha fechado com REJECTED_POLICY_SCOPE_MISMATCH.
    function testStage3RejectsPolicyActionScopeMismatch() public {
        bytes32 validScope = keccak256("scope:chat:governed");
        bytes32 wrongScope = keccak256("scope:tool:unapproved");
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // Inspeção somente leitura no SafetyPlane rejeita escopo divergente ou zerado.
        (bool allowedWrong, bytes32 reasonWrong) = safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID, wrongScope);
        assert(!allowedWrong);
        assert(reasonWrong == ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);

        (bool allowedZero, bytes32 reasonZero) = safetyPlane.isActionAllowed(PROPOSAL_HASH, MODEL_ID, bytes32(0));
        assert(!allowedZero);
        assert(reasonZero == ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);

        // Execução via ActionGate.executeRequestV2 com escopo divergente falha fechado antes de chat() e sem mutar lastNonce.
        // Ao todo o teste deve invocar mockModel.chat exatamente 1 vez (apenas no caso aprovado abaixo).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        ActionGate.ActionRequestV2 memory badReq = _buildSignedV2Request(1, wrongScope, 0, bytes32(0), 0, bytes32(0));
        ActionGate.GateResult memory badRes = gate.executeRequestV2(badReq);
        assert(!badRes.approved);
        assert(badRes.reasonCode == ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);
        assert(gate.lastNonce(signerKey) == 0);

        // Modo estrito de actionScope rejeita bytes32(0) fail-closed.
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 2,
                policyId: POLICY_ID,
                policyVersion: activePolicyVersion,
                requireRegisteredClaim: false,
                requireActionScope: true,
                policyBundleHash: keccak256("aegis-policy-doc-v1-strict-scope"),
                activatedAt: 0
            })
        );
        ActionGate.ActionRequestV2 memory emptyScopeReq =
            _buildSignedV2Request(1, bytes32(0), 0, bytes32(0), 0, bytes32(0));
        ActionGate.GateResult memory emptyRes = gate.executeRequestV2(emptyScopeReq);
        assert(!emptyRes.approved);
        assert(emptyRes.reasonCode == ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);
        assert(gate.lastNonce(signerKey) == 0);

        // Escopo compatível com PolicyRecord.actionScope aprova e avança o nonce.
        ActionGate.ActionRequestV2 memory okReq = _buildSignedV2Request(1, validScope, 0, bytes32(0), 0, bytes32(0));
        ActionGate.GateResult memory okRes = gate.executeRequestV2(okReq);
        assert(okRes.approved);
        assert(okRes.reasonCode == ReasonCodes.APPROVED);
        assert(gate.lastNonce(signerKey) == 1);
    }

    /// 9. Enforcement on-chain do teto `maxGas` em `IChatModel.chat`: falha fechada sem mutar `lastNonce` nem ancorar recibo.
    function testStage3EnforcesChatModelMaxGasCap() public {
        bytes32 validScope = keccak256("scope:chat:governed");
        bytes32 heavyModelId = keccak256("chatevm-gas-heavy-stage3");
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        GasHeavyChatModel heavyModel = new GasHeavyChatModel(2_000);
        modelRegistry.setModel(heavyModelId, address(heavyModel));
        safetyPlane.setModelAllowed(heavyModelId, true);
        uint256 heavyPolicyVer = policyRegistry.registerPolicy(
            POLICY_ID,
            heavyModelId,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            validScope,
            uint64(block.timestamp + 1 days),
            keccak256("aegis-policy-doc-heavy")
        );
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 2,
                policyId: POLICY_ID,
                policyVersion: heavyPolicyVer,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("aegis-policy-doc-heavy"),
                activatedAt: 0
            })
        );

        // Teto restrito de gás (modelMaxGas) faz chat{gas: maxGas} exceder o orçamento e falhar fechado.
        safetyPlane.setDefaultMaxGas(500_000);
        safetyPlane.setModelMaxGas(heavyModelId, 25_000);
        assert(safetyPlane.effectiveMaxGas(heavyModelId) == 25_000);
        assert(safetyPlane.getEffectiveMaxGas(heavyModelId) == 25_000);

        ActionGate.ActionRequestV2 memory req;
        req.proposalHash = keccak256(abi.encode(PROPOSAL_HASH, heavyModelId, uint256(1)));
        req.modelId = heavyModelId;
        req.nonce = 1;
        req.prompt = PROMPT;
        req.pubkey = pubkey;
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.actionScope = validScope;
        req.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        req.signature = _signEcdsa(EOA_PK, gate.computeRequestV2MessageHash(req));

        uint256 windowId = block.timestamp / safetyPlane.windowDuration();
        ActionGate.GateResult memory exceededRes = gate.executeRequestV2(req);
        assert(!exceededRes.approved);
        assert(exceededRes.reasonCode == ReasonCodes.REJECTED_GAS_LIMIT_EXCEEDED);
        assert(exceededRes.receiptHash == bytes32(0));
        assert(gate.lastNonce(signerKey) == 1);
        assert(safetyPlane.windowGasUsed(heavyModelId, windowId) > 0);
        assert(anchor.sequence() == 0);

        // Aumentar o teto acima do consumo real ainda rejeita replay do nonce 1 (já consumido em OOG),
        // e permite a execução com novo nonce monotônico (nonce 2).
        safetyPlane.setModelMaxGas(heavyModelId, 1_500_000);
        assert(safetyPlane.getEffectiveMaxGas(heavyModelId) == 1_500_000);
        ActionGate.GateResult memory replayRes = gate.executeRequestV2(req);
        assert(!replayRes.approved);
        assert(replayRes.reasonCode == ReasonCodes.REJECTED_REPLAY_NONCE);

        req.proposalHash = keccak256(abi.encode(PROPOSAL_HASH, heavyModelId, uint256(2)));
        req.nonce = 2;
        req.signature = _signEcdsa(EOA_PK, gate.computeRequestV2MessageHash(req));
        ActionGate.GateResult memory okRes = gate.executeRequestV2(req);
        assert(okRes.approved);
        assert(okRes.reasonCode == ReasonCodes.APPROVED);
        assert(gate.lastNonce(signerKey) == 2);
        assert(anchor.sequence() == 1);
    }

    /// 10. ActionGate ancora metadados HTN (`planId`, `stepIndex`, `parentReceiptHash`) no recibo V2 e no WormGraphReceiptAnchor.
    function testStage3AnchorsHtnReceiptMetadata() public {
        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        bytes32 planId = keccak256("htn-plan-stage3-001");
        bytes32 validScope = keccak256("scope:chat:governed");

        // Passo 0 (raiz do plano HTN)
        ActionGate.ActionRequestV2 memory req0 = ActionGateMultiStepHelper.buildSignedStep(
            gate,
            ActionGateMultiStepHelper.StepParams({
                proposalHash: keccak256("proposal-htn-step-0"),
                modelId: MODEL_ID,
                nonce: 1,
                prompt: PROMPT,
                signerPk: EOA_PK,
                actionScope: validScope,
                capabilityFlags: 0,
                planId: planId,
                stepIndex: 0,
                parentReceiptHash: bytes32(0)
            })
        );

        vm.recordLogs();
        ActionGate.GateResult memory res0 = gate.executeRequestV2(req0);
        Vm.Log[] memory logs0 = vm.getRecordedLogs();
        assert(res0.approved);
        assert(res0.reasonCode == ReasonCodes.APPROVED);
        assert(anchor.sequence() == 1);
        assert(anchor.latestReceiptHash() == res0.receiptHash);

        bytes32 v2Topic0 = keccak256(
            "ActionReceiptV2Anchored(bytes32,bytes32,bytes32,uint256,bytes32,uint256,bytes32,bytes32,bytes32,bytes32,uint256,uint8,string,bytes32,bytes32,bytes32,bytes32,bytes32,uint256,bytes32,bytes32,bytes32)"
        );
        bool foundV2Log0 = false;
        for (uint256 i = 0; i < logs0.length; i++) {
            if (logs0[i].emitter == address(gate) && logs0[i].topics[0] == v2Topic0) {
                foundV2Log0 = true;
                (,,,,,,,,,,,,,, bytes32 loggedPlanId, uint256 loggedStepIndex, bytes32 loggedParentReceiptHash,,) = abi.decode(
                    logs0[i].data,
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
                assert(loggedPlanId == planId);
                assert(loggedStepIndex == 0);
                assert(loggedParentReceiptHash == bytes32(0));
            }
        }
        assert(foundV2Log0);

        // Passo 1 (encadeado causalmente ao recibo do passo 0)
        ActionGate.ActionRequestV2 memory req1 = ActionGateMultiStepHelper.buildSignedStep(
            gate,
            ActionGateMultiStepHelper.StepParams({
                proposalHash: keccak256("proposal-htn-step-1"),
                modelId: MODEL_ID,
                nonce: 2,
                prompt: PROMPT,
                signerPk: EOA_PK,
                actionScope: validScope,
                capabilityFlags: 0,
                planId: planId,
                stepIndex: 1,
                parentReceiptHash: res0.receiptHash
            })
        );

        vm.recordLogs();
        ActionGate.GateResult memory res1 = gate.executeRequestV2(req1);
        Vm.Log[] memory logs1 = vm.getRecordedLogs();
        assert(res1.approved);
        assert(res1.reasonCode == ReasonCodes.APPROVED);
        assert(anchor.sequence() == 2);
        assert(anchor.getReceipt(2).parentHash == res0.receiptHash);

        bool foundV2Log1 = false;
        for (uint256 i = 0; i < logs1.length; i++) {
            if (logs1[i].emitter == address(gate) && logs1[i].topics[0] == v2Topic0) {
                foundV2Log1 = true;
                (,,,,,,,,,,,,,, bytes32 loggedPlanId, uint256 loggedStepIndex, bytes32 loggedParentReceiptHash,,) = abi.decode(
                    logs1[i].data,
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
                assert(loggedPlanId == planId);
                assert(loggedStepIndex == 1);
                assert(loggedParentReceiptHash == res0.receiptHash);
            }
        }
        assert(foundV2Log1);
    }

    /// 11. Enforcement on-chain de passos HTN (`CAP_HTN_STEP`): aprova cadeia causal válida e rejeita passo fora de ordem ou pai inexistente.
    function testStage3RejectsOutOfOrderHtnStep() public {
        bytes32 validScope = keccak256("scope:chat:governed");
        bytes32 planId = keccak256("htn-plan-stage3-001");
        bytes memory pubkey = abi.encodePacked(eoaSigner);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        WormGraphReceiptAnchor anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        // Ao todo, apenas os 2 passos válidos (passo 1 e passo 2) podem invocar mockModel.chat();
        // todas as 4 tentativas rejeitadas devem bloquear antes da execução do modelo.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);

        // Sem HtnStepVerifier vinculado, CAP_HTN_STEP falha fechado com REJECTED_HTN_VERIFIER_UNSET.
        ActionGate.ActionRequestV2 memory unsetReq =
            _buildSignedV2Request(1, validScope, gate.CAP_HTN_STEP(), planId, 1, bytes32(0));
        ActionGate.GateResult memory unsetRes = gate.executeRequestV2(unsetReq);
        assert(!unsetRes.approved);
        assert(unsetRes.reasonCode == ReasonCodes.REJECTED_HTN_VERIFIER_UNSET);
        assert(gate.lastNonce(signerKey) == 0);

        HtnStepVerifier htnVerifier = new HtnStepVerifier(address(gate), anchor);
        gate.setHtnStepVerifier(htnVerifier);

        // Passo inicial fora de ordem (stepIndex == 2 antes do 1) deve falhar fechado sem chamar chat() nem avançar nonce.
        ActionGate.ActionRequestV2 memory jumpReq =
            _buildSignedV2Request(1, validScope, gate.CAP_HTN_STEP(), planId, 2, bytes32(0));
        ActionGate.GateResult memory jumpRes = gate.executeRequestV2(jumpReq);
        assert(!jumpRes.approved);
        assert(jumpRes.reasonCode == ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER);
        assert(gate.lastNonce(signerKey) == 0);

        // Passo 1 válido (raiz do plano) aprova, ancora recibo e atualiza progresso do plano.
        ActionGate.ActionRequestV2 memory step1Req =
            _buildSignedV2Request(1, validScope, gate.CAP_HTN_STEP(), planId, 1, bytes32(0));
        ActionGate.GateResult memory step1Res = gate.executeRequestV2(step1Req);
        assert(step1Res.approved);
        assert(step1Res.reasonCode == ReasonCodes.APPROVED);
        assert(anchor.sequence() == 1);
        assert(anchor.sequenceByReceiptHash(step1Res.receiptHash) == 1);
        IHTNStepVerifier.PlanProgress memory prog1 = htnVerifier.getPlanProgress(planId);
        assert(prog1.initialized && prog1.lastStepIndex == 1 && prog1.lastReceiptHash == step1Res.receiptHash);

        // Passo 2 com parentReceiptHash inexistente no WormGraphReceiptAnchor falha fechado com REJECTED_HTN_PARENT_NOT_ANCHORED.
        ActionGate.ActionRequestV2 memory badParentReq = _buildSignedV2Request(
            2, validScope, gate.CAP_HTN_STEP(), planId, 2, keccak256("unanchored-parent-receipt")
        );
        ActionGate.GateResult memory badParentRes = gate.executeRequestV2(badParentReq);
        assert(!badParentRes.approved);
        assert(badParentRes.reasonCode == ReasonCodes.REJECTED_HTN_PARENT_NOT_ANCHORED);
        assert(gate.lastNonce(signerKey) == 1);

        // Passo 3 pulando passo 2 falha fechado com REJECTED_HTN_STEP_OUT_OF_ORDER.
        ActionGate.ActionRequestV2 memory skipReq =
            _buildSignedV2Request(2, validScope, gate.CAP_HTN_STEP(), planId, 3, step1Res.receiptHash);
        ActionGate.GateResult memory skipRes = gate.executeRequestV2(skipReq);
        assert(!skipRes.approved);
        assert(skipRes.reasonCode == ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER);
        assert(gate.lastNonce(signerKey) == 1);

        // Passo 2 encadeado ao parentReceiptHash ancorado do passo 1 aprova e avança o plano.
        ActionGate.ActionRequestV2 memory step2Req =
            _buildSignedV2Request(2, validScope, gate.CAP_HTN_STEP(), planId, 2, step1Res.receiptHash);
        ActionGate.GateResult memory step2Res = gate.executeRequestV2(step2Req);
        assert(step2Res.approved);
        assert(step2Res.reasonCode == ReasonCodes.APPROVED);
        assert(anchor.sequence() == 2);
        IHTNStepVerifier.PlanProgress memory prog2 = htnVerifier.getPlanProgress(planId);
        assert(prog2.initialized && prog2.lastStepIndex == 2 && prog2.lastReceiptHash == step2Res.receiptHash);
    }

    /// 12. Costura de deploy: `DeployStage3.s.sol` conecta `SignatureVerifierRouter`, `WormGraphReceiptAnchor` e `IChatModel`.
    function testStage3DeployScriptWiresRouterAnchorAndCustomChatModel() public {
        DeployStage3 deployScript = new DeployStage3();
        MockChatModel customModel =
            new MockChatModel("custom-chatevm-stage3", bytes("custom-reply"), keccak256("custom-salt"));

        DeployStage3.Deployment memory deployed =
            deployScript.run(address(customModel), address(ed25519Verifier), address(0), false);

        assert(address(deployed.gate.signatureVerifier()) == address(deployed.verifierRouter));
        assert(address(deployed.safetyPlane.signatureVerifier()) == address(deployed.verifierRouter));
        assert(address(deployed.gate.receiptAnchor()) == address(deployed.receiptAnchor));
        assert(deployed.receiptAnchor.actionGate() == address(deployed.gate));
        assert(deployed.safetyPlane.defaultMaxGas() == deployScript.DEFAULT_MAX_GAS());
        assert(deployed.registry.resolve(deployScript.DEFAULT_MODEL_ID()) == address(customModel));
        assert(deployed.verifierRouter.resolveVerifier(ReasonCodes.SCHEME_EIP1271) != address(0));
        assert(deployed.verifierRouter.resolveVerifier(ReasonCodes.SCHEME_P256_SECP256R1) != address(0));
        assert(deployed.verifierRouter.resolveVerifier(ReasonCodes.SCHEME_ED25519) == address(ed25519Verifier));
    }

    /// 13. Guardrail 1 (teste de consumidor Stage 3): bloqueia execução sem conjunção `S3 && S7`
    ///     e faz curto-circuito para `G_FAIL` com `chat_calls = 0` em falhas de G0-G4 ou S7.
    function test_seamS7_blocksExecutionWithoutConjunctionAndShortCircuitsToGFail() public {
        ActionGate ungatedS7 = new ActionGate(safetyPlane, router, modelRegistry, GATE_VERSION, POLICY_ID);
        safetyPlane.setAuthorizedGate(address(ungatedS7));

        bytes32 digest = ungatedS7.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 7, PROMPT, ungatedS7.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes memory sig = _signEcdsa(EOA_PK, digest);
        bytes memory pubkey = abi.encodePacked(eoaSigner);

        // Exatamente 1 chamada a IChatModel.chat no teste inteiro (0 em A, 0 em B, 0 em C, 1 em D).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        // A. Sem Seam S7 configurado: bloqueia com REJECTED_SEAM_S7_MISSING e estado terminal G_FAIL.
        ActionGate.GateResult memory resMissing = ungatedS7.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            7,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            ungatedS7.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!resMissing.approved);
        assert(resMissing.reasonCode == ReasonCodes.REJECTED_SEAM_S7_MISSING);
        assert(resMissing.reply.length == 0);
        assert(resMissing.chatSeed == bytes32(0));
        assert(ungatedS7.lastTerminalState() == ReasonCodes.G_FAIL);
        assert(ungatedS7.proposalTerminalState(PROPOSAL_HASH) == ReasonCodes.G_FAIL);
        assert(ungatedS7.proposalFailureCause(PROPOSAL_HASH) == ReasonCodes.REJECTED_SEAM_S7_MISSING);

        // B. Seam S7 configurado mas falhando ou revertendo -> curto-circuito para G_FAIL com chat_calls = 0.
        SeamS7Stub s7 = new SeamS7Stub();
        s7.setShouldRevert(true);
        ungatedS7.setSeamS7(s7);

        ActionGate.GateResult memory resRevert = ungatedS7.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            7,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            ungatedS7.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!resRevert.approved);
        assert(resRevert.reasonCode == ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assert(resRevert.reply.length == 0);
        assert(resRevert.chatSeed == bytes32(0));
        assert(ungatedS7.lastTerminalState() == ReasonCodes.G_FAIL);

        // C. Falha em G0-G4 (veto SafetyPlane) mesmo com S7 válido -> curto-circuito para G_FAIL com chat_calls = 0.
        s7.setShouldRevert(false);
        s7.setApproved(true);
        safetyPlane.tripCircuitBreaker();

        ActionGate.GateResult memory resCb = ungatedS7.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            7,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            ungatedS7.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!resCb.approved);
        assert(resCb.reasonCode == ReasonCodes.REJECTED_CIRCUIT_BREAKER);
        assert(resCb.reply.length == 0);
        assert(resCb.chatSeed == bytes32(0));
        assert(ungatedS7.lastTerminalState() == ReasonCodes.G_FAIL);
        assert(ungatedS7.proposalFailureCause(PROPOSAL_HASH) == ReasonCodes.REJECTED_CIRCUIT_BREAKER);

        // D. Restaurado G0-G4 via quórum 2-de-3 do Warden Triumvirate + conjunção válida S3 && S7 -> E_EXEC com 1 chamada a chat().
        uint256 warden1Pk = 0x2001;
        address warden1 = vm.addr(warden1Pk);
        address warden2 = address(0x2002);
        address warden3 = address(0x2003);
        safetyPlane.setSignatureVerifier(router);
        safetyPlane.configureWardenTriumvirate(warden1, warden2, warden3);
        bytes32 disarmHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(disarmHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(disarmHash);
        bytes32 envelopeDigest = keccak256("stage3-healthy-envelope");
        bytes32 evidenceDigest = keccak256("stage3-recovery-evidence");
        uint64 measuredAt = uint64(block.timestamp);
        bytes32 proofDigest = safetyPlane.computeRecoveryProofDigest(envelopeDigest, evidenceDigest, measuredAt);
        IGuardianHierarchy.EnvelopeRecoveryProof memory proof = IGuardianHierarchy.EnvelopeRecoveryProof({
            envelopeDigest: envelopeDigest,
            recoveryEvidenceDigest: evidenceDigest,
            measuredAt: measuredAt,
            signature: _signEcdsa(warden1Pk, proofDigest),
            pubkey: abi.encodePacked(warden1),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
        vm.prank(warden2);
        safetyPlane.disarmCircuitBreaker(proof);
        ActionGate.GateResult memory resOk = ungatedS7.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            7,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            ungatedS7.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(resOk.approved);
        assert(resOk.reasonCode == ReasonCodes.APPROVED);
        assert(ungatedS7.lastTerminalState() == ReasonCodes.APPROVED);
        assert(ungatedS7.receiptSeamS7Digest(resOk.receiptHash) != bytes32(0));
    }
}

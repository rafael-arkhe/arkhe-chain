// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IERC1271} from "../src/IERC1271.sol";
import {IP256StylusVerifier} from "../src/IP256StylusVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

interface VmStage3 {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function prank(address msgSender) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
    function warp(uint256 newTimestamp) external;
}

/// @notice Carteira EIP-1271 válida para testes.
contract MockEip1271Wallet is IERC1271 {
    bytes32 public expectedHash;
    bytes32 public expectedSigHash;

    function configure(bytes32 hash_, bytes calldata sig_) external {
        expectedHash = hash_;
        expectedSigHash = keccak256(sig_);
    }

    function isValidSignature(bytes32 hash, bytes memory signature) external view override returns (bytes4) {
        if (hash == expectedHash && keccak256(signature) == expectedSigHash) {
            return 0x1626ba7e;
        }
        return 0xffffffff;
    }
}

/// @notice Carteira EIP-1271 que retorna valor mágico inválido.
contract WrongMagicEip1271Wallet is IERC1271 {
    function isValidSignature(bytes32, bytes memory) external pure override returns (bytes4) {
        return 0xdeadbeef;
    }
}

/// @notice Carteira EIP-1271 que sempre reverte.
contract RevertingEip1271Wallet is IERC1271 {
    function isValidSignature(bytes32, bytes memory) external pure override returns (bytes4) {
        revert("eip1271-boom");
    }
}

/// @notice Carteira maliciosa que tenta escrever em storage durante isValidSignature.
contract StateWritingEip1271Wallet {
    uint256 public mutated;

    function isValidSignature(bytes32, bytes memory) external returns (bytes4) {
        mutated += 1;
        return 0x1626ba7e;
    }
}

/// @notice Carteira maliciosa que consome todo o gás disponível (gas griefing).
contract GasGriefingEip1271Wallet is IERC1271 {
    function isValidSignature(bytes32, bytes memory) external pure override returns (bytes4) {
        uint256 acc;
        while (true) {
            acc += 1;
        }
        return bytes4(uint32(acc));
    }
}

/// @notice Simulador determinístico do contrato Stylus P256StylusVerifier para testes Foundry.
contract MockP256StylusVerifier is IP256StylusVerifier {
    mapping(bytes32 => bool) public approvedDigests;
    bool public shouldRevert;

    function approveCall(bytes32 messageHash, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy) external {
        approvedDigests[keccak256(abi.encode(messageHash, r, s, qx, qy))] = true;
    }

    function setShouldRevert(bool revertFlag) external {
        shouldRevert = revertFlag;
    }

    function verify(bytes32 messageHash, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy)
        external
        view
        override
        returns (bool)
    {
        if (shouldRevert) revert("stylus-trap");
        return approvedDigests[keccak256(abi.encode(messageHash, r, s, qx, qy))];
    }
}

/// @notice Mock do pré-compilado RIP-7212 (0x0100) para testar o caminho rápido opcional.
contract MockRip7212Precompile {
    fallback(bytes calldata input) external returns (bytes memory) {
        if (input.length != 160) {
            return abi.encode(uint256(0));
        }
        return abi.encode(uint256(1));
    }
}

contract Stage3VerifiersTest {
    VmStage3 private constant vm = VmStage3(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PK = 0xA11CE;
    address private constant GUARDIAN = address(0x60A2D1A4);
    address private constant RIP7212_ADDR = address(0x0100);

    // Constantes NIST P-256 (secp256r1)
    uint256 private constant P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 private constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;

    // Vetor RFC 6979 NIST P-256 (chave pública e assinatura low-s canônica)
    bytes32 private constant P256_QX = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6;
    bytes32 private constant P256_QY = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299;
    bytes32 private constant P256_R = 0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367;
    bytes32 private constant P256_S_LOW = 0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 private constant POLICY_ID = keccak256("policy-aegis-stage3");
    bytes32 private constant MODEL_ID = keccak256("chatevm-stage3-v1");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-stage3-001");
    bytes private constant PROMPT = bytes("verificar assinaturas stage3");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage3-verificada");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage3-verificada");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private aegis;
    ECDSAVerifier private ecdsaVerifier;
    MockP256StylusVerifier private stylusVerifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    address private ecdsaSigner;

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

    function setUp() public {
        vm.warp(1_700_000_000);
        ecdsaSigner = vm.addr(SIGNER_PK);

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope-stage3-verifiers"),
            uint64(block.timestamp + 3600),
            keccak256("policy-stage3-doc")
        );
        aegis = new SafetyPlane(policyRegistry);
        aegis.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, GUARDIAN);
        aegis.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-stage3-doc"),
                activatedAt: 0
            })
        );
        aegis.setWindowConfig(60, 100);
        aegis.setModelWindowBudget(MODEL_ID, 100);
        ecdsaVerifier = new ECDSAVerifier();
        stylusVerifier = new MockP256StylusVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage3", DEFAULT_REPLY, keccak256("salt-s3"));
        mockModel.setFixedSeed(true, FIXED_SEED);

        registry.setModel(MODEL_ID, address(mockModel));
        aegis.setModelAllowed(MODEL_ID, true);

        gate = new ActionGate(aegis, ecdsaVerifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        gate.setP256StylusVerifier(address(stylusVerifier));
        aegis.setAuthorizedGate(address(gate));
    }

    function test_p256_stylus_selector_matches_rust_crate() public pure {
        // Deve coincidir byte-a-byte com VERIFY_SELECTOR no crate Rust agievm-p256-stylus-verifier.
        assert(IP256StylusVerifier.verify.selector == bytes4(0x7cd633d8));
    }

    function test_eip1271_valid_wallet_approves_and_emits_s3_receipt() public {
        MockEip1271Wallet wallet = new MockEip1271Wallet();
        bytes memory sig = bytes("dao-multisig-proof-01");
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        wallet.configure(digest, sig);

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
                ReasonCodes.SCHEME_EIP1271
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
            ReasonCodes.SCHEME_EIP1271
        );

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            abi.encodePacked(address(wallet)),
            ReasonCodes.SCHEME_EIP1271,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assert(res.approved);
        assert(res.reasonCode == ReasonCodes.APPROVED);
        assert(res.receiptHash == expectedReceiptHash);
        assert(res.chatSeed == FIXED_SEED);
    }

    function test_eip1271_rejects_wrong_magic_reverts_state_writes_gas_grief_and_eoa() public {
        WrongMagicEip1271Wallet wrongWallet = new WrongMagicEip1271Wallet();
        RevertingEip1271Wallet revertingWallet = new RevertingEip1271Wallet();
        StateWritingEip1271Wallet writingWallet = new StateWritingEip1271Wallet();
        GasGriefingEip1271Wallet griefWallet = new GasGriefingEip1271Wallet();

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        // 1. Magic value incorreto
        ActionGate.GateResult memory rWrong = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"01",
            abi.encodePacked(address(wrongWallet)),
            ReasonCodes.SCHEME_EIP1271,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rWrong.approved);
        assert(rWrong.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 2. Carteira que reverte
        ActionGate.GateResult memory rRev = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"01",
            abi.encodePacked(address(revertingWallet)),
            ReasonCodes.SCHEME_EIP1271,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rRev.approved);
        assert(rRev.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 3. Carteira que tenta escrever em storage (bloqueada por staticcall)
        ActionGate.GateResult memory rWrite = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"01",
            abi.encodePacked(address(writingWallet)),
            ReasonCodes.SCHEME_EIP1271,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rWrite.approved);
        assert(rWrite.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(writingWallet.mutated() == 0);

        // 4. Carteira com loop infinito (limitada por EIP1271_GAS_CAP, falha fechada sem reverter)
        ActionGate.GateResult memory rGas = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"01",
            abi.encodePacked(address(griefWallet)),
            ReasonCodes.SCHEME_EIP1271,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rGas.approved);
        assert(rGas.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // 5. EOA (sem bytecode) rejeitado para EIP-1271
        ActionGate.GateResult memory rEoa = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            hex"01",
            abi.encodePacked(ecdsaSigner),
            ReasonCodes.SCHEME_EIP1271,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rEoa.approved);
        assert(rEoa.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function test_p256_stylus_approves_valid_low_s_and_emits_s3_receipt() public {
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        stylusVerifier.approveCall(digest, P256_R, P256_S_LOW, P256_QX, P256_QY);

        bytes memory sig = abi.encodePacked(P256_R, P256_S_LOW);
        bytes memory pubkey = abi.encodePacked(P256_QX, P256_QY);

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
                ReasonCodes.SCHEME_P256_SECP256R1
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
            ReasonCodes.SCHEME_P256_SECP256R1
        );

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

        assert(res.approved);
        assert(res.reasonCode == ReasonCodes.APPROVED);
        assert(res.receiptHash == expectedReceiptHash);
        assert(res.chatSeed == FIXED_SEED);
    }

    function test_p256_rejects_high_s_invalid_points_and_reverting_stylus() public {
        bytes32 digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        bytes32 highS = bytes32(P256_N - uint256(P256_S_LOW));
        bytes memory validPubkey = abi.encodePacked(P256_QX, P256_QY);

        // Os 3 primeiros casos (high-s, infinito, qx >= P) nunca chamam stylusVerifier;
        // apenas o 4o caso (rTrap) chama stylusVerifier 1 vez (e falha fechado). chat() nunca é chamado.
        stylusVerifier.approveCall(digest, P256_R, highS, P256_QX, P256_QY);
        vm.expectCall(address(stylusVerifier), abi.encodeWithSelector(IP256StylusVerifier.verify.selector), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory rHighS = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            abi.encodePacked(P256_R, highS),
            validPubkey,
            ReasonCodes.SCHEME_P256_SECP256R1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rHighS.approved);
        assert(rHighS.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Ponto no infinito (0, 0) rejeitado antes do Stylus.
        ActionGate.GateResult memory rInf = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            abi.encodePacked(P256_R, P256_S_LOW),
            abi.encodePacked(bytes32(0), bytes32(0)),
            ReasonCodes.SCHEME_P256_SECP256R1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rInf.approved);
        assert(rInf.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Coordenada não canônica qx == P rejeitada.
        ActionGate.GateResult memory rNonCanon = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            abi.encodePacked(P256_R, P256_S_LOW),
            abi.encodePacked(bytes32(P256_P), P256_QY),
            ReasonCodes.SCHEME_P256_SECP256R1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rNonCanon.approved);
        assert(rNonCanon.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Verificador Stylus que reverte falha fechado com REJECTED_INVALID_SIGNATURE.
        stylusVerifier.setShouldRevert(true);
        ActionGate.GateResult memory rTrap = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            abi.encodePacked(P256_R, P256_S_LOW),
            validPubkey,
            ReasonCodes.SCHEME_P256_SECP256R1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(!rTrap.approved);
        assert(rTrap.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function test_p256_optional_rip7212_fast_path_and_stylus_fallback() public {
        bytes memory sig = abi.encodePacked(P256_R, P256_S_LOW);
        bytes memory pubkey = abi.encodePacked(P256_QX, P256_QY);

        // Habilita RIP-7212, mas sem código em 0x0100 -> deve cair no fallback Stylus.
        gate.setRip7212Enabled(true);
        bytes32 digest1 = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        stylusVerifier.approveCall(digest1, P256_R, P256_S_LOW, P256_QX, P256_QY);

        vm.expectCall(address(stylusVerifier), abi.encodeWithSelector(IP256StylusVerifier.verify.selector), 1);
        ActionGate.GateResult memory rFallback = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_P256_SECP256R1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(rFallback.approved);

        // Agora instala o pré-compilado mock em 0x0100 -> caminho rápido aprova sem nova chamada ao Stylus
        // (o expectCall(..., 1) acima garante que o total permanece exatamente 1).
        MockRip7212Precompile precompileImpl = new MockRip7212Precompile();
        vm.etch(RIP7212_ADDR, address(precompileImpl).code);

        ActionGate.GateResult memory rFast = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            sig,
            pubkey,
            ReasonCodes.SCHEME_P256_SECP256R1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(rFast.approved);
    }

    function test_s3_receipt_format_parity_across_ecdsa_eip1271_and_p256() public {
        bytes32 receiptTopic0 =
            keccak256("ReceiptAnchored(bytes32,bytes32,bytes32,bytes32,uint256,bytes32,bytes32,bytes32,bytes32)");

        // 1. ECDSA
        bytes32 ecdsaDigest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, ecdsaDigest);
        vm.recordLogs();
        ActionGate.GateResult memory rEcdsa = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            abi.encodePacked(r, s, v),
            abi.encodePacked(ecdsaSigner),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(rEcdsa.approved);
        VmStage3.Log[] memory logs1 = vm.getRecordedLogs();
        // Último log emitido pelo gate é ReceiptAnchored.
        VmStage3.Log memory rec1 = logs1[logs1.length - 1];
        assert(rec1.emitter == address(gate));
        assert(rec1.topics[0] == receiptTopic0);
        assert(rec1.topics[1] == rEcdsa.receiptHash);

        // 2. EIP-1271
        MockEip1271Wallet wallet = new MockEip1271Wallet();
        bytes memory wSig = bytes("multisig-s3-parity");
        wallet.configure(
            gate.computeMessageHash(
                PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
            ),
            wSig
        );
        vm.recordLogs();
        ActionGate.GateResult memory r1271 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            wSig,
            abi.encodePacked(address(wallet)),
            ReasonCodes.SCHEME_EIP1271,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(r1271.approved);
        VmStage3.Log[] memory logs2 = vm.getRecordedLogs();
        VmStage3.Log memory rec2 = logs2[logs2.length - 1];
        assert(rec2.emitter == address(gate));
        assert(rec2.topics[0] == receiptTopic0);
        assert(rec2.topics[1] == r1271.receiptHash);

        // 3. P-256 Stylus
        bytes32 p256Digest = gate.computeMessageHash(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        stylusVerifier.approveCall(p256Digest, P256_R, P256_S_LOW, P256_QX, P256_QY);
        vm.recordLogs();
        ActionGate.GateResult memory rP256 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            abi.encodePacked(P256_R, P256_S_LOW),
            abi.encodePacked(P256_QX, P256_QY),
            ReasonCodes.SCHEME_P256_SECP256R1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(rP256.approved);
        VmStage3.Log[] memory logs3 = vm.getRecordedLogs();
        VmStage3.Log memory rec3 = logs3[logs3.length - 1];
        assert(rec3.emitter == address(gate));
        assert(rec3.topics[0] == receiptTopic0);
        assert(rec3.topics[1] == rP256.receiptHash);
    }
}

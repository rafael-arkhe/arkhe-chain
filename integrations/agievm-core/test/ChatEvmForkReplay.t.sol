// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IModelRegistry} from "../src/IModelRegistry.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {IVerifier} from "../src/IVerifier.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";

interface VmFork {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function envOr(string calldata name, string calldata defaultValue) external returns (string memory value);
    function envOr(string calldata name, uint256 defaultValue) external returns (uint256 value);
    function envOr(string calldata name, address defaultValue) external returns (address value);
    function envOr(string calldata name, bytes32 defaultValue) external returns (bytes32 value);
    function createSelectFork(string calldata urlOrAlias, uint256 blockNumber) external returns (uint256 forkId);
}

/// @title ChatEvmForkReplayTest
/// @notice Harness M4 de teste fork Foundry contra o front door ChatEVM na Arbitrum Sepolia (`0x3165ad...`).
/// @dev Opt-in: quando RPC_URL não está definido no ambiente, o teste retorna imediatamente para manter o CI offline
///      rápido e determinístico. Quando RPC_URL, PINNED_BLOCK e CHATEVM_MODEL_ADDRESS são informados, cria o fork
///      no bloco fixado e valida IChatModel.replay(prompt, chatSeed) sobre um recibo capturado.
contract ChatEvmForkReplayTest {
    VmFork private constant vm = VmFork(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PK = 0xA11CE;
    bytes32 private constant GATE_VERSION = keccak256("agievm-core-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-m4-fork");
    bytes32 private constant MODEL_ID = keccak256("chatevm-arbitrum-sepolia");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-m4-replay");

    /// @notice Executa o teste fork M4 contra o contrato ChatEVM na Arbitrum Sepolia em bloco fixado.
    function test_m4_arbitrum_sepolia_replay_over_captured_receipt() public {
        string memory rpcUrl = vm.envOr("RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            // Opt-in quando RPC_URL está ausente (execução offline determinística em CI).
            return;
        }

        uint256 pinnedBlock = vm.envOr("PINNED_BLOCK", uint256(0));
        require(pinnedBlock > 0, "PINNED_BLOCK obrigatorio quando RPC_URL esta definido");

        address chatEvmAddress = vm.envOr("CHATEVM_MODEL_ADDRESS", address(0));
        require(chatEvmAddress != address(0), "CHATEVM_MODEL_ADDRESS obrigatorio quando RPC_URL esta definido");

        vm.createSelectFork(rpcUrl, pinnedBlock);

        string memory promptStr = vm.envOr("M4_PROMPT", string("hello"));
        bytes memory prompt = bytes(promptStr);

        // Se um recibo previamente capturado foi fornecido via ambiente, valida replay() diretamente contra ele.
        bytes32 envSeed = vm.envOr("M4_CHAT_SEED", bytes32(0));
        bytes32 envExpectedReplyHash = vm.envOr("M4_EXPECTED_REPLY_HASH", bytes32(0));
        if (envSeed != bytes32(0) && envExpectedReplyHash != bytes32(0)) {
            IChatModel.Answer memory audited = IChatModel(chatEvmAddress).replay(prompt, envSeed);
            assert(audited.seed == envSeed);
            assert(keccak256(audited.reply) == envExpectedReplyHash);
            return;
        }

        // Caso contrário, executa o pipeline completo Stage 0 via ActionGate para capturar o recibo no fork
        // e em seguida confirma que IChatModel.replay(prompt, chatSeed) reproduz exatamente a resposta.
        SafetyPlaneStub safetyPlane = new SafetyPlaneStub();
        ECDSAVerifier verifier = new ECDSAVerifier();
        ModelRegistry registry = new ModelRegistry();
        registry.registerModel(MODEL_ID, chatEvmAddress);

        ActionGate gate = new ActionGate(
            ISafetyPlane(address(safetyPlane)),
            IVerifier(address(verifier)),
            IModelRegistry(address(registry)),
            GATE_VERSION,
            POLICY_ID
        );

        address signer = vm.addr(SIGNER_PK);
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        bytes memory pubkey = abi.encodePacked(signer);

        ActionGate.GateResult memory captured = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            prompt,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(captured.approved);
        assert(captured.reasonCode == ReasonCodes.APPROVED);

        IChatModel.Answer memory replayed = IChatModel(chatEvmAddress).replay(prompt, captured.chatSeed);
        assert(replayed.seed == captured.chatSeed);
        assert(keccak256(replayed.reply) == captured.replyHash);
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";

interface VmFork {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function createSelectFork(string calldata urlOrAlias, uint256 blockNumber) external returns (uint256);
    function envOr(string calldata name, string calldata defaultValue) external returns (string memory);
    function envOr(string calldata name, uint256 defaultValue) external returns (uint256);
    function envOr(string calldata name, address defaultValue) external returns (address);
    function skip(bool) external;
}

/// @notice Modelo determinístico local para validar a invariante M4 de replay offline no CI.
contract LocalReplayChatModel is IChatModel {
    function chat(bytes calldata prompt) external pure override returns (Answer memory) {
        bytes32 seed = keccak256(abi.encodePacked("agievm-m4-seed:", prompt));
        bytes memory reply = abi.encodePacked("replay-ok:", keccak256(abi.encodePacked(prompt, seed)));
        return Answer({read: prompt, reply: reply, seed: seed});
    }

    function replay(bytes calldata prompt, bytes32 seed) external pure override returns (Answer memory) {
        bytes memory reply = abi.encodePacked("replay-ok:", keccak256(abi.encodePacked(prompt, seed)));
        return Answer({read: prompt, reply: reply, seed: seed});
    }

    function card() external pure override returns (string memory) {
        return "local-m4-replay-model";
    }
}

/// @title M4ArbitrumSepoliaReplayTest
/// @notice Harness de fork M4 na Arbitrum Sepolia para validar replay determinístico de recibos S3.
/// @dev Quando ARBITRUM_SEPOLIA_RPC_URL não está definida (ex.: CI offline), o teste de fork é ignorado
///      de forma explícita via vm.skip(true). Para executar o fork real em bloco fixado:
///      ARBITRUM_SEPOLIA_RPC_URL=<rpc> CHATEVM_PINNED_BLOCK=<bloco> CHATEVM_MODEL_ADDRESS=<0x3165ad...> \
///      forge test --match-contract M4ArbitrumSepoliaReplayTest -vv
contract M4ArbitrumSepoliaReplayTest {
    VmFork private constant vm = VmFork(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice Endereço padrão de referência do contrato ChatEVM na Arbitrum Sepolia (prefixo 0x3165ad...).
    /// @dev Sobrescreva com CHATEVM_MODEL_ADDRESS para apontar para o endereço completo exato do deploy alvo.
    address private constant DEFAULT_CHATEVM_MODEL = 0x3165Ad0000000000000000000000000000000000;
    uint256 private constant DEFAULT_PINNED_BLOCK = 100_000_000;

    uint256 private constant AUDITOR_PK = 0xA11CE;
    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-monolithic-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-m4-replay");
    bytes32 private constant MODEL_ID = keccak256("chatevm-arbitrum-sepolia");
    bytes32 private constant PROPOSAL_HASH = keccak256("m4-replay-proposal");
    bytes private constant DEFAULT_PROMPT = bytes("hello");

    /// @notice Verifica a invariante M4 de ponta a ponta em modo local (sempre executada no CI offline).
    function test_m4_receipt_replay_invariants_local() public {
        LocalReplayChatModel localModel = new LocalReplayChatModel();
        SafetyPlaneStub safetyPlane = new SafetyPlaneStub();

        bytes32[] memory modelIds = new bytes32[](1);
        address[] memory modelAddresses = new address[](1);
        modelIds[0] = MODEL_ID;
        modelAddresses[0] = address(localModel);

        ActionGate gate = new ActionGate(safetyPlane, GATE_VERSION, POLICY_ID, modelIds, modelAddresses);

        address auditor = vm.addr(AUDITOR_PK);
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, DEFAULT_PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AUDITOR_PK, digest);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            DEFAULT_PROMPT,
            abi.encodePacked(r, s, v),
            abi.encodePacked(auditor),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(res.approved);
        assert(res.chatSeed != bytes32(0));

        IChatModel.Answer memory replayed = IChatModel(address(localModel)).replay(DEFAULT_PROMPT, res.chatSeed);
        assert(keccak256(replayed.reply) == res.replyHash);
        assert(keccak256(replayed.reply) == keccak256(res.reply));
        assert(replayed.seed == res.chatSeed);
    }

    /// @notice Harness M4 em fork fixado da Arbitrum Sepolia contra o contrato ChatEVM (0x3165ad...).
    function test_m4_arbitrum_sepolia_fork_replay() public {
        string memory rpcUrl = vm.envOr("ARBITRUM_SEPOLIA_RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
            return;
        }

        uint256 pinnedBlock = vm.envOr("CHATEVM_PINNED_BLOCK", DEFAULT_PINNED_BLOCK);
        address chatModelAddr = vm.envOr("CHATEVM_MODEL_ADDRESS", DEFAULT_CHATEVM_MODEL);
        bytes memory prompt = bytes(vm.envOr("CHATEVM_PROMPT", string("hello")));

        vm.createSelectFork(rpcUrl, pinnedBlock);
        assert(chatModelAddr.code.length > 0);

        SafetyPlaneStub safetyPlane = new SafetyPlaneStub();
        bytes32[] memory modelIds = new bytes32[](1);
        address[] memory modelAddresses = new address[](1);
        modelIds[0] = MODEL_ID;
        modelAddresses[0] = chatModelAddr;

        ActionGate gate = new ActionGate(safetyPlane, GATE_VERSION, POLICY_ID, modelIds, modelAddresses);

        address auditor = vm.addr(AUDITOR_PK);
        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, prompt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(AUDITOR_PK, digest);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            prompt,
            abi.encodePacked(r, s, v),
            abi.encodePacked(auditor),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assert(res.approved);
        assert(res.reasonCode == ReasonCodes.APPROVED);

        IChatModel.Answer memory replayed = IChatModel(chatModelAddr).replay(prompt, res.chatSeed);
        assert(keccak256(replayed.reply) == res.replyHash);
        assert(keccak256(replayed.reply) == keccak256(res.reply));
        assert(replayed.seed == res.chatSeed);
    }
}

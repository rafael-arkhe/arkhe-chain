// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IChatModel} from "../../src/IChatModel.sol";
import {MockChatModel} from "../../src/MockChatModel.sol";

/// @title ChatEvmForkTest
/// @notice Harness M4 de verificação fork contra o front door ChatEVM na Arbitrum Sepolia.
/// @dev Executa vm.createSelectFork(RPC_URL, PINNED_BLOCK) quando RPC_URL está configurado no ambiente.
///      Quando RPC_URL está ausente (por exemplo, PRs de forks externos sem secrets), o teste fork é pulado com segurança.
contract ChatEvmForkTest is Test {
    uint256 private constant ARBITRUM_SEPOLIA_CHAIN_ID = 421614;
    bytes private constant DEFAULT_FORK_PROMPT = bytes("agievm-m4-replay-check");

    /// @notice Verifica o invariante de compatibilidade de replay() localmente com MockChatModel.
    function test_replay_compatibility_invariant_local() public {
        MockChatModel localModel =
            new MockChatModel("mock-chatevm-m4-local", bytes("resposta-deterministica"), keccak256("m4-local-salt"));
        _assertChatModelReplayCompatible(IChatModel(address(localModel)), DEFAULT_FORK_PROMPT);
    }

    /// @notice Teste fork M4 em bloco fixado na Arbitrum Sepolia contra o contrato ChatEVM (0x3165ad...).
    function testFork_chatModelReplayOnArbitrumSepolia() public {
        string memory rpcUrl = vm.envOr("RPC_URL", string(""));
        if (bytes(rpcUrl).length == 0) {
            vm.skip(true);
            return;
        }

        uint256 pinnedBlock = vm.envOr("PINNED_BLOCK", uint256(0));
        address chatModelAddress = vm.envAddress("CHATEVM_ADDRESS");
        require(chatModelAddress != address(0), "CHATEVM_ADDRESS obrigatorio para teste fork M4");

        if (pinnedBlock > 0) {
            vm.createSelectFork(rpcUrl, pinnedBlock);
            assertEq(block.number, pinnedBlock, "numero do bloco fork deve corresponder a PINNED_BLOCK");
        } else {
            vm.createSelectFork(rpcUrl);
        }

        assertEq(block.chainid, ARBITRUM_SEPOLIA_CHAIN_ID, "fork deve apontar para Arbitrum Sepolia (chainId 421614)");
        assertGt(chatModelAddress.code.length, 0, "CHATEVM_ADDRESS deve possuir bytecode implantado");

        bytes memory prompt = bytes(vm.envOr("FORK_PROMPT", string("agievm-m4-replay-check")));
        _assertChatModelReplayCompatible(IChatModel(chatModelAddress), prompt);
    }

    function _assertChatModelReplayCompatible(IChatModel model, bytes memory prompt) internal view {
        string memory modelCard = model.card();
        assertGt(bytes(modelCard).length, 0, "card() deve retornar metadados nao vazios");

        IChatModel.Answer memory initialAnswer = model.chat(prompt);
        IChatModel.Answer memory replayedAnswer = model.replay(prompt, initialAnswer.seed);

        assertEq(keccak256(replayedAnswer.read), keccak256(initialAnswer.read), "replay().read deve coincidir com chat().read");
        assertEq(
            keccak256(replayedAnswer.reply),
            keccak256(initialAnswer.reply),
            "replay().reply deve coincidir com chat().reply"
        );
        assertEq(replayedAnswer.seed, initialAnswer.seed, "replay().seed deve coincidir com chat().seed");
    }
}

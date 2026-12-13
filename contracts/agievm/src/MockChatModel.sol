// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IChatModel} from "./IChatModel.sol";

/// @title MockChatModel
/// @notice Implementação determinística de IChatModel para testes Stage 0 e deploy local no Anvil.
contract MockChatModel is IChatModel {
    error Unauthorized();

    address public immutable deployer;
    string private _card;
    bytes private _defaultReply;
    bytes32 private _seedSalt;
    bool private _useFixedSeed;
    bytes32 private _fixedSeed;

    constructor(string memory modelCard, bytes memory defaultReply, bytes32 seedSalt) {
        deployer = msg.sender;
        _card = modelCard;
        _defaultReply = defaultReply;
        _seedSalt = seedSalt;
    }

    /// @notice Configura uma seed fixa opcional para asserções determinísticas em testes.
    function setFixedSeed(bool enabled, bytes32 seed) external {
        if (msg.sender != deployer) revert Unauthorized();
        _useFixedSeed = enabled;
        _fixedSeed = seed;
    }

    /// @notice Atualiza a resposta padrão retornada por chat() e replay() em testes.
    function setDefaultReply(bytes calldata reply) external {
        if (msg.sender != deployer) revert Unauthorized();
        _defaultReply = reply;
    }

    /// @inheritdoc IChatModel
    function chat(bytes calldata prompt) external view override returns (Answer memory) {
        bytes32 seed = _useFixedSeed ? _fixedSeed : keccak256(abi.encodePacked(_seedSalt, prompt));
        return Answer({read: prompt, reply: _defaultReply, seed: seed});
    }

    /// @inheritdoc IChatModel
    function replay(bytes calldata prompt, bytes32 seed) external view override returns (Answer memory) {
        return Answer({read: prompt, reply: _defaultReply, seed: seed});
    }

    /// @inheritdoc IChatModel
    function card() external view override returns (string memory) {
        return _card;
    }
}

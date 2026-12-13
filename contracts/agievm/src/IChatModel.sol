// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IChatModel
/// @notice Interface canônica ChatEVM conforme o whitepaper (Stage 0).
interface IChatModel {
    struct Answer {
        bytes read;
        bytes reply;
        bytes32 seed;
    }

    function chat(bytes calldata prompt) external view returns (Answer memory);

    function replay(bytes calldata prompt, bytes32 seed) external view returns (Answer memory);

    function card() external view returns (string memory);
}

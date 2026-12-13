// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IVerifier
/// @notice Interface modular de verificação criptográfica para o ActionGate (Stage 0).
interface IVerifier {
    function verify(
        bytes32 messageHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external view returns (bool valid, bytes32 reasonCode);
}

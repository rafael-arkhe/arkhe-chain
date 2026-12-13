// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title ISignatureVerifier
/// @notice Interface desacoplada de verificação criptográfica para o ActionGate (Stage 0).
interface ISignatureVerifier {
    function verify(
        bytes32 messageHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external view returns (bool valid, bytes32 reasonCode);
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "./ISignatureVerifier.sol";

/// @title IEd25519Verifier
/// @notice Interface Solidity correspondente ao contrato Arbitrum Stylus `arkhe-stylus-ed25519`.
interface IEd25519Verifier is ISignatureVerifier {
    function verifyEd25519(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey)
        external
        view
        returns (bool);

    function verifyMessage(bytes calldata message, bytes calldata signature, bytes calldata pubkey)
        external
        view
        returns (bool);

    function supportedScheme() external view returns (bytes32);
}

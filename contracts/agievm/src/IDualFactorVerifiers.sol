// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IDualFactorGroth16Verifier
/// @notice Interface ABI-compatível com `contracts/Groth16Verifier.sol` para verificação BN254 Groth16.
interface IDualFactorGroth16Verifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[2] calldata input
    ) external view returns (bool);
}

/// @title IDualFactorTeeVerifier
/// @notice Interface ABI-compatível com `contracts/WavsSgxTeeVerifier.sol` para verificação TEE WAVS/SGX.
interface IDualFactorTeeVerifier {
    function verifyAttestation(bytes32 expectedDigest, bytes calldata attestation)
        external
        view
        returns (bool);
}

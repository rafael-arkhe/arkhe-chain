// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title IZkVerifier
 * @notice Shared SNARK verifier interface compatible with SP1 / RISC Zero guest programs
 *         and versioned program verification keys (vkeys).
 */
interface IZkVerifier {
    /**
     * @notice Verifies a SNARK proof for a guest program identified by `programVKey`
     *         over ABI-encoded `publicValues`.
     * @param programVKey Verification key digest (BN254 scalar field element) of the zkVM guest program.
     * @param publicValues ABI-encoded public outputs committed by the zkVM guest program.
     * @param proofBytes Serialized Groth16 proof bytes (A, B, C on BN254).
     * @return valid True if the SNARK proof is cryptographically valid.
     */
    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view returns (bool valid);

    /**
     * @notice Returns the currently active verification key for a named program ID.
     */
    function activeVKeys(bytes32 programId) external view returns (bytes32);

    /**
     * @notice Returns the current monotonic version number for a named program ID.
     */
    function vkeyVersions(bytes32 programId) external view returns (uint256);

    /**
     * @notice Rotates the active verification key for `programId` (governance-only).
     */
    function rotateProgramVKey(bytes32 programId, bytes32 newVKey) external;
}

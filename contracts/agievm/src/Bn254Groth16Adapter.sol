// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IBoundProofSchemeVerifier, IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

interface IGroth16Verifier {
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[2] calldata input
    ) external view returns (bool);
}

/// @title Bn254Groth16Adapter
/// @notice Adaptador plugável `IBoundProofSchemeVerifier` para o verificador Groth16 BN254 transicional
///         (Juno v30/v31, ~187k gas) sob o identificador `PROOF_SCHEME_BN254_GROTH16`.
contract Bn254Groth16Adapter is IBoundProofSchemeVerifier {
    /// @notice Ordem do subgrupo escalar F_r de BN254 (alt_bn128).
    uint256 public constant BN254_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    error ZeroAddress();

    IGroth16Verifier public immutable verifier;

    constructor(address verifier_) {
        if (verifier_ == address(0)) revert ZeroAddress();
        verifier = IGroth16Verifier(verifier_);
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` deve ser `abi.encode(uint256[2] a, uint256[2][2] b, uint256[2] c)`.
    ///      `publicInputs` deve conter exatamente 2 elementos (`[stateRootModR, blockNumberOrNonce]`).
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return _verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
    }

    /// @inheritdoc IBoundProofSchemeVerifier
    function verifyBoundProofEnvelope(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 modelId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BN254_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (
            publicInputs.length != 2 || uint256(publicInputs[0]) != uint256(actionDigest) % BN254_SCALAR_FIELD
                || uint256(publicInputs[1]) != uint256(modelId) % BN254_SCALAR_FIELD
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return _verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
    }

    function _verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BN254_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (publicInputs.length != 2 || proofEnvelope.length != 256) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) =
            abi.decode(proofEnvelope, (uint256[2], uint256[2][2], uint256[2]));
        uint256[2] memory inputs = [uint256(publicInputs[0]), uint256(publicInputs[1])];

        bool ok = verifier.verifyProof(a, b, c, inputs);
        if (!ok) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return (true, ReasonCodes.APPROVED);
    }
}

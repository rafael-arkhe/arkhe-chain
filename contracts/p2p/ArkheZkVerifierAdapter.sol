// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSchemeVerifier} from "@agievm/IProofSchemeVerifier.sol";
import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title ArkheZkVerifierAdapter
 * @notice Adaptador plugável `IProofSchemeVerifier` para o verificador Groth16 BN254 legado
 *         (`ArkheZkVerifier` / `IZkVerifier`), usado exclusivamente na ratificação BFT padrão
 *         enquanto a governança não promove um esquema pós-quântico.
 * @dev Contrato de entrada:
 *      - `proofSchemeId`: deve corresponder a `supportedSchemeId` (padrão `PROOF_SCHEME_BN254_GROTH16`).
 *      - `publicInputs`: exatamente 2 elementos `[programVKey, sha256(publicValues)]`.
 *      - `proofEnvelope`: `abi.encode(bytes publicValues, bytes proofBytes)`.
 */
contract ArkheZkVerifierAdapter is IProofSchemeVerifier {
    bytes32 public constant APPROVED = keccak256("APPROVED");
    bytes32 public constant REJECTED_UNSUPPORTED_PROOF_SCHEME =
        keccak256("REJECTED_UNSUPPORTED_PROOF_SCHEME");
    bytes32 public constant REJECTED_INVALID_PROOF = keccak256("REJECTED_INVALID_PROOF");

    error ZeroAddress();
    error InvalidProofScheme();

    IZkVerifier public immutable zkVerifier;
    bytes32 public immutable supportedSchemeId;

    constructor(IZkVerifier _zkVerifier, bytes32 _supportedSchemeId) {
        if (address(_zkVerifier) == address(0)) revert ZeroAddress();
        if (_supportedSchemeId == bytes32(0)) revert InvalidProofScheme();
        zkVerifier = _zkVerifier;
        supportedSchemeId = _supportedSchemeId;
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(
        bytes32 proofSchemeId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (proofSchemeId != supportedSchemeId) {
            return (false, REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (publicInputs.length != 2 || proofEnvelope.length < 64) {
            return (false, REJECTED_INVALID_PROOF);
        }

        bytes memory publicValues;
        bytes memory proofBytes;
        try this.decodeEnvelope(proofEnvelope) returns (bytes memory pv, bytes memory proof) {
            publicValues = pv;
            proofBytes = proof;
        } catch {
            return (false, REJECTED_INVALID_PROOF);
        }

        if (sha256(publicValues) != publicInputs[1]) {
            return (false, REJECTED_INVALID_PROOF);
        }

        bool ok = zkVerifier.verifyProof(publicInputs[0], publicValues, proofBytes);
        if (!ok) {
            return (false, REJECTED_INVALID_PROOF);
        }
        return (true, APPROVED);
    }

    function decodeEnvelope(bytes calldata proofEnvelope)
        external
        pure
        returns (bytes memory publicValues, bytes memory proofBytes)
    {
        return abi.decode(proofEnvelope, (bytes, bytes));
    }
}

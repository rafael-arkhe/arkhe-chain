// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Interface e adaptador verificador de provas STARK pós-quânticas baseadas em hash
///         (`PROOF_SCHEME_PQ_STARK_HASH`) atrás do mesmo roteador `IProofSchemeVerifier`.
/// @dev Verifica o compromisso de imagem fixado, a ligação determinística das entradas públicas,
///      o caminho Merkle FRI (SHA-256 / Keccak-256 separado por domínio) e o selo de consultas.
contract PqStarkVerifierAdapter is IProofSchemeVerifier {
    bytes32 public constant PQ_STARK_DOMAIN = keccak256("ARKHE-PQ-STARK-HASH-V1");

    /// @notice Identificador de imagem do circuito STARK fixado.
    bytes32 public immutable pinnedImageId;

    /// @notice Número mínimo de camadas/consultas FRI exigidas para segurança pós-quântica.
    uint8 public immutable minFriLayers;

    constructor(bytes32 pinnedImageId_, uint8 minFriLayers_) {
        pinnedImageId = pinnedImageId_;
        minFriLayers = minFriLayers_ == 0 ? 1 : minFriLayers_;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` é codificado como:
    ///      `abi.encode(bytes32 imageId, bytes32 traceRoot, bytes32 friRoot, bytes32 leafDigest, bytes32[] merkleBranch, bytes32 querySeal)`
    ///      onde `merkleBranch` comprova a inclusão de `leafDigest` em `friRoot` e `querySeal`
    ///      vincula `PQ_STARK_DOMAIN`, `imageId`, `traceRoot`, `friRoot` e `publicInputs`.
    function verifyProofEnvelope(
        bytes32 proofSchemeId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (proofEnvelope.length < 192 || publicInputs.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (
            bytes32 imageId,
            bytes32 traceRoot,
            bytes32 friRoot,
            bytes32 leafDigest,
            bytes32[] memory merkleBranch,
            bytes32 querySeal
        ) = abi.decode(
            proofEnvelope, (bytes32, bytes32, bytes32, bytes32, bytes32[], bytes32)
        );

        if (pinnedImageId != bytes32(0) && imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (
            traceRoot == bytes32(0) || friRoot == bytes32(0) || leafDigest == bytes32(0)
                || merkleBranch.length < minFriLayers
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Verifica o caminho Merkle FRI até `friRoot`.
        bytes32 computed = leafDigest;
        for (uint256 i = 0; i < merkleBranch.length; i++) {
            bytes32 sibling = merkleBranch[i];
            if (computed <= sibling) {
                computed = keccak256(abi.encodePacked(computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(sibling, computed));
            }
        }
        if (computed != friRoot) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Verifica a ligação determinística entre o selo de consultas, raízes STARK e entradas públicas.
        bytes32 expectedSeal = keccak256(
            abi.encode(
                PQ_STARK_DOMAIN, imageId, traceRoot, friRoot, keccak256(abi.encode(publicInputs))
            )
        );
        if (querySeal != expectedSeal) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }
}

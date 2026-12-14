// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Adaptador fail-closed para `PROOF_SCHEME_PQ_STARK_HASH` até que um verificador STARK
///         pós-quântico auditado (AIR + FRI) substitua o placeholder anterior.
contract PqStarkVerifierAdapter is IProofSchemeVerifier {
    /// @notice Identificador de imagem reservado para futura migração PQ STARK auditada.
    bytes32 public immutable pinnedImageId;

    /// @notice Número mínimo de camadas FRI reservado para futura migração PQ STARK auditada.
    uint8 public immutable minFriLayers;

    constructor(bytes32 pinnedImageId_, uint8 minFriLayers_) {
        pinnedImageId = pinnedImageId_;
        minFriLayers = minFriLayers_ == 0 ? 1 : minFriLayers_;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev Opera estritamente em modo fail-closed: retorna `REJECTED_UNSUPPORTED_PROOF_SCHEME`
    ///      para toda e qualquer chamada até que um verificador STARK auditado seja implantado.
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }
}

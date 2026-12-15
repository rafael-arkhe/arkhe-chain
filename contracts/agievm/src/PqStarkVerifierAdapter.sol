// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Adaptador fail-closed para `PROOF_SCHEME_PQ_STARK_HASH` atrás do roteador
///         `IProofSchemeVerifier`.
/// @dev Enquanto um verificador STARK AIR + FRI criptograficamente completo não estiver
///      implantado on-chain, qualquer chamada falha fechado com
///      `REJECTED_UNSUPPORTED_PROOF_SCHEME` para impedir falsificação baseada apenas em hash.
contract PqStarkVerifierAdapter is IProofSchemeVerifier {
    /// @notice Identificador de imagem do circuito STARK reservado para futura ativação.
    bytes32 public immutable pinnedImageId;

    /// @notice Número mínimo de camadas FRI reservado para futura ativação.
    uint8 public immutable minFriLayers;

    constructor(bytes32 pinnedImageId_, uint8 minFriLayers_) {
        pinnedImageId = pinnedImageId_;
        minFriLayers = minFriLayers_ == 0 ? 1 : minFriLayers_;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev Falha fechado incondicionalmente até a substituição por verificador STARK AIR + FRI real.
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }
}

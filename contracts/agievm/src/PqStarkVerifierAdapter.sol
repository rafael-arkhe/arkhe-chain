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
    /// @dev QUARANTINED: este adaptador falha fechado incondicionalmente até que um verificador
    ///      STARK criptográfico completo seja implantado.
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }
}

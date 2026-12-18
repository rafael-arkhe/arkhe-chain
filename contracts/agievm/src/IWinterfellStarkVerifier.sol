// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.20 <0.9.0;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";

/// @title IWinterfellStarkVerifier
/// @notice Contrato ABI canônico entre o hub Solidity (`PqStarkVerifierAdapter`) e o verificador
///         de produção Winterfell em Arbitrum Stylus (`contracts/agievm/stylus-winterfell/`).
/// @dev Reutiliza `winter-verifier = "0.13"` com a mesma AIR/FRI BLAKE3-256 de
///      `contracts/cosmwasm/proof-scheme-router/src/verifiers.rs` (`num_queries = 32`,
///      `blowup_factor = 16`, `grinding_factor = 12`, `minSecurityBits() >= 96`).
///
///      Assinaturas ABI fixadas entre Solidity e Stylus:
///      - `verifyProofEnvelope(bytes32,bytes,bytes32[])` (herdada de `IProofSchemeVerifier`)
///      - `minSecurityBits()`
///      - `pinnedImageId()`
///
///      Layout do envelope canônico (`PROOF_SCHEME_PQ_STARK_HASH`):
///      `image_id (32 bytes) || final_state_be (16 bytes) || winterfell_proof_bytes (...)`.
///      Qualquer violação de `minSecurityBits < 96`, `imageId` divergente ou esquema não
///      suportado deve falhar fechado (`REJECTED_UNSUPPORTED_PROOF_SCHEME` /
///      `REJECTED_INVALID_PROOF`).
interface IWinterfellStarkVerifier is IProofSchemeVerifier {
    /// @notice Retorna o piso mínimo de bits de segurança conjecturados imposto pelo verificador
    ///         Winterfell (`>= 96` obrigatório em produção).
    function minSecurityBits() external view returns (uint32);

    /// @notice Retorna o identificador de imagem AIR fixado no verificador externo Winterfell.
    function pinnedImageId() external view returns (bytes32);
}

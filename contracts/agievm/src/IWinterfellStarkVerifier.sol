// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.20 <0.9.0;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";

/// @title IWinterfellStarkVerifier
/// @notice Interface mínima de verificação externa compatível com `IProofSchemeVerifier` para o
///         verificador Winterfell (Arbitrum Stylus / WASM) que reutiliza `winter-verifier-0.13`
///         e impõe o piso mínimo de `minSecurityBits() >= 96` (`num_queries = 32`,
///         `blowup_factor = 16`, `grinding_factor = 12`), em paridade com
///         `contracts/cosmwasm/proof-scheme-router/src/verifiers.rs`.
interface IWinterfellStarkVerifier is IProofSchemeVerifier {
    /// @notice Retorna o piso mínimo de bits de segurança conjecturados imposto pelo verificador Winterfell.
    function minSecurityBits() external view returns (uint32);

    /// @notice Retorna o identificador de imagem AIR fixado no verificador externo.
    function pinnedImageId() external view returns (bytes32);
}

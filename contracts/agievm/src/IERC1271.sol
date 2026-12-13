// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IERC1271
/// @notice Interface padrão EIP-1271 para validação de assinaturas de carteiras de contrato inteligente.
interface IERC1271 {
    /// @notice Deve retornar o valor mágico 0x1626ba7e quando a assinatura for válida para o hash informado.
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

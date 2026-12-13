// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IERC1271
/// @notice Interface padrão EIP-1271 para validação de assinaturas por carteiras de contrato inteligente.
interface IERC1271 {
    /// @notice Verifica se uma assinatura é válida para o digest informado.
    /// @param hash Digest de 32 bytes da mensagem assinada.
    /// @param signature Dados da assinatura associados ao digest.
    /// @return magicValue Deve retornar o seletor 0x1626ba7e quando a assinatura for válida.
    function isValidSignature(bytes32 hash, bytes memory signature) external view returns (bytes4 magicValue);
}

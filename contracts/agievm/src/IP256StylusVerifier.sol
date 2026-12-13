// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IP256StylusVerifier
/// @notice Interface EVM do contrato Arbitrum Stylus (WASM) para verificação secp256r1 (NIST P-256).
interface IP256StylusVerifier {
    /// @notice Verifica uma assinatura ECDSA P-256 canônica com normalização low-s sobre messageHash.
    /// @param messageHash Digest de 32 bytes previamente calculado pelo ActionGate.
    /// @param r Componente r da assinatura (1 <= r < n).
    /// @param s Componente s normalizado na metade inferior (1 <= s <= n/2).
    /// @param qx Coordenada afim X da chave pública na curva P-256.
    /// @param qy Coordenada afim Y da chave pública na curva P-256.
    /// @return valid true apenas se o ponto for canônico, s for low-s e a assinatura for válida.
    function verify(bytes32 messageHash, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy)
        external
        view
        returns (bool valid);
}

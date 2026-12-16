// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IStylusMetacognitiveGate
/// @notice Interface Solidity gerada em paridade exata com o coprocessador Arbitrum Stylus sem estado
///         (`contracts/agievm/stylus-metacognitive-gate`, via `cargo stylus export-abi`).
/// @dev Todo o estado de governança, signatários autorizados, anti-replay e ledger append-only
///      residem exclusivamente no hub de governança EVM (`contracts/agievm/src/`).
interface IStylusMetacognitiveGate {
    /// @notice Verificação Ed25519 stateless compatível com `ISignatureVerifier.verify(...)` do `ActionGate.sol`.
    function verify(bytes32 message_hash, bytes calldata signature, bytes calldata pubkey, bytes32 signature_scheme)
        external
        view
        returns (bool, bytes32);

    /// @notice Verifica de forma stateless a assinatura Ed25519 e os invariantes numéricos em ponto fixo
    ///         de uma proposta de transição usando a política fornecida pelo hub EVM.
    /// @param ids_and_predecessor `[proposalId, modelIdAfter, modelHashBefore]`.
    /// @param target_model_address Endereço do novo contrato `IChatModel` proposto.
    /// @param target_scope Escopo-alvo em bytes UTF-8.
    /// @param metrics_fp `[declaredDeltaNormFp, budgetRatioFp, forgettingEstimateFp, nonce]`.
    /// @param policy_fp `[maxDeltaNormFp, maxBudgetRatioFp, maxForgettingToleranceFp, maxCumulativeDeltaNormFp, deltaToleranceFp]`.
    /// @param current_cumulative_delta_fp Acumulador atual de norma L2 mantido pelo hub EVM.
    /// @param weights_before_packed Pesos quantizados anteriores (`i64` big-endian empacotado).
    /// @param weights_after_packed Pesos quantizados posteriores (`i64` big-endian empacotado).
    /// @param signer_pubkey Chave pública Ed25519 do signatário (32 bytes).
    /// @param signature Assinatura Ed25519 (64 bytes).
    function verifyTransitionInvariants(
        bytes32[3] calldata ids_and_predecessor,
        address target_model_address,
        bytes calldata target_scope,
        uint64[4] calldata metrics_fp,
        uint64[5] calldata policy_fp,
        uint64 current_cumulative_delta_fp,
        bytes calldata weights_before_packed,
        bytes calldata weights_after_packed,
        bytes32 signer_pubkey,
        bytes calldata signature
    )
        external
        view
        returns (
            bool approved,
            uint8 statusCode,
            uint64 recomputedDeltaNormFp,
            bytes32 modelHashAfter,
            bytes32 signingDigest
        );

    /// @notice Verifica de forma stateless os compromissos `CompactHash32` e recomputa a norma L2 em ponto fixo
    ///         (escala `1e6`) sobre vetores `i64` big-endian empacotados, compatível com `IL2NormVerifier.verifyL2Delta`.
    /// @param model_hash_before Compromisso `CompactHash32` dos pesos anteriores.
    /// @param model_hash_after Compromisso `CompactHash32` dos pesos posteriores.
    /// @param weights_before_packed Pesos quantizados anteriores (`i64` big-endian empacotado).
    /// @param weights_after_packed Pesos quantizados posteriores (`i64` big-endian empacotado).
    function verifyL2Delta(
        bytes32 model_hash_before,
        bytes32 model_hash_after,
        bytes calldata weights_before_packed,
        bytes calldata weights_after_packed
    ) external view returns (bool valid, uint256 recomputedDeltaNormFp);
}

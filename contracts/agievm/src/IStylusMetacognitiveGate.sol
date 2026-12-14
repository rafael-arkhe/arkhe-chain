// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IStylusMetacognitiveGate
/// @notice Interface Solidity gerada em paridade exata com o contrato Arbitrum Stylus
///         (`contracts/agievm/stylus-metacognitive-gate`, via `cargo stylus export-abi`).
interface IStylusMetacognitiveGate {
    /// @notice Inicializa a política imutável em ponto fixo (MG-6), endereço do `ModelRegistry` e chave pública Ed25519 autorizada.
    /// @param model_registry Endereço do contrato `ModelRegistry.sol`.
    /// @param init_hashes `[authorizedSigner, initialModelHash, initialModelId]`.
    /// @param policy_fp `[maxDeltaNormFp, maxBudgetRatioFp, maxForgettingToleranceFp, maxCumulativeDeltaNormFp, deltaToleranceFp]`.
    /// @param allowed_scope_hashes_packed Hashes de 32 bytes concatenados dos escopos permitidos.
    function initialize(
        address model_registry,
        bytes32[3] calldata init_hashes,
        uint64[5] calldata policy_fp,
        bytes calldata allowed_scope_hashes_packed
    ) external;

    /// @notice Verificação Ed25519 compatível com `ISignatureVerifier.verify(...)` do `ActionGate.sol`.
    function verify(bytes32 message_hash, bytes calldata signature, bytes calldata pubkey, bytes32 signature_scheme)
        external
        view
        returns (bool, bytes32);

    /// @notice Avalia e aplica uma proposta de transição assinada via Ed25519 em aritmética inteira de ponto fixo.
    /// @param ids_and_predecessor `[proposalId, modelIdAfter, modelHashBefore]`.
    /// @param target_model_address Endereço do novo contrato `IChatModel` a registrar em `ModelRegistry`.
    /// @param target_scope Escopo-alvo em bytes UTF-8.
    /// @param metrics_fp `[declaredDeltaNormFp, budgetRatioFp, forgettingEstimateFp, nonce]`.
    /// @param weights_before_packed Pesos quantizados anteriores (`i64` big-endian empacotado).
    /// @param weights_after_packed Pesos quantizados posteriores (`i64` big-endian empacotado).
    /// @param signer_pubkey Chave pública Ed25519 do signatário (32 bytes).
    /// @param signature Assinatura Ed25519 (64 bytes).
    function submitTransition(
        bytes32[3] calldata ids_and_predecessor,
        address target_model_address,
        bytes calldata target_scope,
        uint64[4] calldata metrics_fp,
        bytes calldata weights_before_packed,
        bytes calldata weights_after_packed,
        bytes32 signer_pubkey,
        bytes calldata signature
    )
        external
        returns (
            bool approved,
            uint8 statusCode,
            uint64 recomputedDeltaNormFp,
            bytes32 modelHashAfter,
            bytes32 proofHash
        );

    /// @notice Retorna `([activeModelHash, activeModelId, authorizedSigner], [cumulativeDeltaNormFp, ledgerLength], modelRegistry)`.
    function getState() external view returns (bytes32[3] memory, uint64[2] memory, address);

    /// @notice Retorna a entrada append-only do ledger na sequência informada.
    function getLedgerEntry(uint64 sequence)
        external
        view
        returns (
            bool approved,
            uint8 statusCode,
            uint64 recomputedDeltaNormFp,
            bytes32 modelHashAfter,
            bytes32 proofHash
        );
}

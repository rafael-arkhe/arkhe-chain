// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PqcTransitionPolicy
/// @notice Constantes canônicas da janela de transição pós-quântica (PQC) do AGIEVM.
/// @dev Corte normativo alinhado ao catálogo NIST PQC: algoritmos clássicos isolados
///      (ECDSA secp256k1, P-256/secp256r1, Ed25519) são classificados como legados/depreciados
///      até 2027-12-31 e bloqueados em modo fail-closed a partir de 2028-01-01T00:00:00Z.
library PqcTransitionPolicy {
    /// @notice Timestamp Unix de corte padrão: 2028-01-01T00:00:00Z.
    uint64 internal constant DEFAULT_PQC_CUTOFF_TIMESTAMP = 1_830_297_600;

    /// @notice Esquema híbrido/PQC que exige verificação STARK via `PqStarkVerifierAdapter`.
    bytes32 internal constant SCHEME_PQ_STARK_HYBRID = keccak256("PQ_STARK_HYBRID");

    /// @notice Código de rejeição fail-closed para algoritmo clássico isolado em modo PQC ou pós-corte.
    bytes32 internal constant REJECTED_CLASSICAL_ALGORITHM_DISALLOWED =
        keccak256("REJECTED_CLASSICAL_ALGORITHM_DISALLOWED");

    /// @notice Estado do verificador: ativo (PQC/híbrido ou sem restrição de corte).
    uint8 internal constant STATUS_ACTIVE = 0;

    /// @notice Estado do verificador: legado/depreciado dentro da janela de transição pré-corte.
    uint8 internal constant STATUS_LEGACY_DEPRECATED = 1;

    /// @notice Estado do verificador: proibido pós-corte (exige rota híbrida/PQC).
    uint8 internal constant STATUS_DISALLOWED_POST_CUTOFF = 2;
}

/// @title IPqcTransitionAware
/// @notice Interface de introspecção de janela de transição PQC implementada pelos verificadores AGIEVM.
interface IPqcTransitionAware {
    /// @notice Indica se o verificador opera sobre algoritmo clássico sujeito a depreciação pós-corte.
    function isClassicalLegacyVerifier() external pure returns (bool);

    /// @notice Retorna o timestamp Unix de corte PQC configurado para este verificador.
    function pqcCutoffTimestamp() external view returns (uint64);

    /// @notice Classifica o estado de transição PQC do verificador no timestamp informado.
    function pqcTransitionStatus(uint64 evaluationTimestamp) external view returns (uint8);
}

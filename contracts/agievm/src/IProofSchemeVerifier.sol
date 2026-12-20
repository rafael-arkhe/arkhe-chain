// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.20 <0.9.0;

/// @title IProofSchemeVerifier
/// @notice Interface plugável para verificação de provas multi-esquema (BN254, BLS12-381 e PQ STARK).
interface IProofSchemeVerifier {
    /// @notice Verifica um envelope de prova para `proofSchemeId` e entradas públicas fornecidas.
    /// @param proofSchemeId Identificador canônico do esquema de prova (ex.: `PROOF_SCHEME_BN254_GROTH16`).
    /// @param proofEnvelope Envelope codificado da prova específica do esquema.
    /// @param publicInputs Entradas públicas canônicas da prova.
    /// @return valid Verdadeiro somente se a prova for criptograficamente válida.
    /// @return reasonCode Código de decisão canônico (`APPROVED` ou `REJECTED_*`).
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        returns (bool valid, bytes32 reasonCode);
}

/// @title ITeeAttestationVerifier
/// @notice Interface plugável para verificação de co-atestação WAVS/SGX/TDX TEE vinculada por domínio.
interface ITeeAttestationVerifier {
    /// @notice Verifica uma atestação TEE WAVS/SGX vinculada a `proofSchemeId`, `actionDigest`, `proofDigest` e `workloadId`.
    /// @param proofSchemeId Identificador canônico do esquema de prova associado.
    /// @param actionDigest Resumo criptográfico da ação ou liquidação sendo atestada.
    /// @param proofDigest Resumo criptográfico do envelope de prova ZK/PQ.
    /// @param workloadId Identificador canônico de carga de trabalho (não nulo) vinculado simultaneamente à prova ZK e ao TEE.
    /// @param teeAttestation Pacote de atestação WAVS/SGX codificado.
    /// @return valid Verdadeiro somente se a atestação TEE for válida, fresca e vinculada ao domínio e `workloadId`.
    /// @return reasonCode Código de decisão canônico (`APPROVED`, `REJECTED_MISSING_TEE_ATTESTATION`, `REJECTED_WORKLOAD_ID_MISMATCH` ou `REJECTED_INVALID_TEE_ATTESTATION`).
    function verifyTeeAttestation(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes32 workloadId,
        bytes calldata teeAttestation
    ) external view returns (bool valid, bytes32 reasonCode);

    /// @notice Verifica se `attestation` é uma atestação TEE WAVS/SGX válida com quórum DCAP
    ///         vinculada ao `expectedDigest` exato (digest da ação ou liquidação de bloco).
    function verifyAttestation(bytes32 expectedDigest, bytes calldata attestation) external view returns (bool);
}

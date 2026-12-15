// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IDcapQuoteVerifier
/// @notice Interface plugável para verificação on-chain de citações (quotes) Intel SGX/TDX DCAP.
interface IDcapQuoteVerifier {
    /// @notice Verifica uma citação Intel DCAP bruta contra `expectedReportDataHead`, `expectedMrEnclave` e `expectedMrSigner`.
    /// @param rawQuote Bytes brutos da citação Intel DCAP.
    /// @param expectedReportDataHead Primeiros 32 bytes esperados de `reportData`.
    /// @param expectedMrEnclave Medição MRENCLAVE esperada do enclave.
    /// @param expectedMrSigner Medição MRSIGNER esperada do assinante do enclave.
    /// @return valid Verdadeiro somente se a citação DCAP for válida e vinculada aos parâmetros esperados.
    /// @return tcbStatusHash Resumo `keccak256` do status TCB verificado na citação DCAP.
    function verifyQuote(
        bytes calldata rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) external view returns (bool valid, bytes32 tcbStatusHash);
}

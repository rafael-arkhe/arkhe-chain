// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IAutomataDcapAttestation
/// @notice Interface mínima compatível com o contrato auditado Automata DCAP Attestation (Intel SGX/TDX V3/V4).
interface IAutomataDcapAttestation {
    /// @notice Verifica on-chain uma citação Intel SGX/TDX DCAP bruta contra colateral PCS/TCB fixado.
    /// @param rawQuote Bytes brutos da citação Intel DCAP.
    /// @return success Verdadeiro somente quando a verificação criptográfica PCK/QE e de TCB é aprovada.
    /// @return output Corpo verificado serializado pelo contrato Automata DCAP (ou mensagem de erro quando `success == false`).
    function verifyAndAttestOnChain(bytes calldata rawQuote) external view returns (bool success, bytes memory output);
}

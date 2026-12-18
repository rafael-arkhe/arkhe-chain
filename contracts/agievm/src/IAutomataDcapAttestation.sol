// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IAutomataDcapAttestation
/// @notice Interface externa mínima para o verificador auditado `AutomataDcapAttestationFee`
///         (Intel SGX DCAP v3 e TDX DCAP v4 on-chain).
/// @dev Quando `success` é verdadeiro, `output` contém o payload canônico serializado pela Automata:
///      `uint16 quoteVersion (BE) || bytes4 tee || uint8 tcbStatus || bytes6 fmspc || bytes quoteBody [|| advisoryIDs]`.
interface IAutomataDcapAttestation {
    /// @notice Verifica uma citação Intel DCAP bruta on-chain usando o PCCS Router configurado na Automata.
    /// @param rawQuote Bytes brutos da citação Intel SGX v3 ou TDX v4.
    /// @return success Verdadeiro somente se a citação, cadeia X.509, CRLs, QE Identity e TCB forem válidos.
    /// @return output Payload verificado serializado pela Automata (ou motivo de erro quando `success == false`).
    function verifyAndAttestOnChain(bytes calldata rawQuote) external view returns (bool success, bytes memory output);
}

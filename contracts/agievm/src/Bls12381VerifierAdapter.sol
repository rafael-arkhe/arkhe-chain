// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Adaptador `IProofSchemeVerifier` reservado para provas BLS12-381 (~128 bits de segurança)
///         em modo estritamente fail-closed até a implantação de um verificador Groth16 BLS12-381
///         auditado e vinculado à chave de verificação.
/// @dev Retorna incondicionalmente `(false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME)` para
///      impedir aceitação de envelopes forjados em produção.
contract Bls12381VerifierAdapter is IProofSchemeVerifier {
    /// @notice Endereço canônico do pré-compilado EIP-2537 BLS12_PAIRING_CHECK.
    address public constant EIP2537_PAIRING_PRECOMPILE = address(0x0f);

    /// @notice Endereço efetivo do verificador de pareamento BLS12-381 (0x0f em Pectra ou adaptador).
    address public immutable pairingPrecompile;

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    constructor(address pairingPrecompile_, bytes32 pinnedImageId_) {
        pairingPrecompile = pairingPrecompile_ == address(0) ? EIP2537_PAIRING_PRECOMPILE : pairingPrecompile_;
        pinnedImageId = pinnedImageId_;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev QUARANTINED: este adaptador falha fechado incondicionalmente até que um verificador
    ///      criptográfico auditado BLS12-381 com chave de verificação vinculada seja implantado.
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }
}

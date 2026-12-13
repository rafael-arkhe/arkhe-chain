// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ECDSAVerifier
/// @notice Biblioteca Solidity interna de verificação ECDSA secp256k1 (Stage 0).
/// @dev Envolve o OpenZeppelin ECDSA.sol vendorizado, exigindo s na metade inferior
///      da ordem da curva e v em {27, 28}; nunca invoca ecrecover diretamente.
library ECDSAVerifier {
    /// @notice Verifica uma assinatura ECDSA secp256k1 contra o digest e o signatário esperados.
    /// @param messageHash Digest canônico separado por domínio.
    /// @param signature Assinatura compactada de 65 bytes (r || s || v).
    /// @param pubkey Endereço do signatário codificado em 20 bytes.
    /// @param signatureScheme Identificador do esquema de assinatura solicitado.
    /// @return valid Verdadeiro quando o esquema, o formato e a assinatura são válidos.
    /// @return reasonCode Código canônico de decisão (APPROVED ou REJECTED_*).
    function verify(
        bytes32 messageHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) internal pure returns (bool valid, bytes32 reasonCode) {
        if (signatureScheme != ReasonCodes.SCHEME_ECDSA_SECP256K1) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }

        if (pubkey.length != 20) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // Conversão segura para bytes20 porque pubkey.length == 20 foi validado acima.
        // forge-lint: disable-next-line(unsafe-typecast)
        address expectedSigner = address(bytes20(pubkey));
        if (expectedSigner == address(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        if (signature.length != 65) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        uint8 v = uint8(signature[64]);
        if (v != 27 && v != 28) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(messageHash, signature);
        if (err != ECDSA.RecoverError.NoError || recovered != expectedSigner) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        return (true, ReasonCodes.APPROVED);
    }
}

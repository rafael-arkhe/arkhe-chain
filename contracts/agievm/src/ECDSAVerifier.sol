// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {IPqcTransitionAware, PqcTransitionPolicy} from "./IPqcTransitionPolicy.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ECDSAVerifier
/// @notice Verificador ECDSA secp256k1 (Stage 0) baseado em OpenZeppelin ECDSA.
/// @dev Exige s na metade inferior da ordem da curva e v em {27, 28}; nunca usa ecrecover direto.
///      Classificado como verificador clássico legado na janela de transição PQC (corte 2028-01-01).
contract ECDSAVerifier is ISignatureVerifier, IPqcTransitionAware {
    /// @inheritdoc IPqcTransitionAware
    function isClassicalLegacyVerifier() external pure override returns (bool) {
        return true;
    }

    /// @inheritdoc IPqcTransitionAware
    function pqcCutoffTimestamp() external pure override returns (uint64) {
        return PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP;
    }

    /// @inheritdoc IPqcTransitionAware
    function pqcTransitionStatus(uint64 evaluationTimestamp) external pure override returns (uint8) {
        if (evaluationTimestamp >= PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP) {
            return PqcTransitionPolicy.STATUS_DISALLOWED_POST_CUTOFF;
        }
        return PqcTransitionPolicy.STATUS_LEGACY_DEPRECATED;
    }

    /// @inheritdoc ISignatureVerifier
    function verify(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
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

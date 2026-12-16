// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SignatureVerifierRouter
/// @notice Roteador determinístico de verificadores de assinatura (Stage 3) atrás de ISignatureVerifier.
/// @dev Despacha por tag de esquema para ECDSAVerifier (Stage 0), EIP1271Verifier (Stage 3),
///      P256Verifier (Stage 3) e verificador Ed25519 Stylus (Stage 2/3).
contract SignatureVerifierRouter is ISignatureVerifier {
    error ZeroAddress();

    ISignatureVerifier public immutable ecdsaVerifier;
    ISignatureVerifier public immutable eip1271Verifier;
    ISignatureVerifier public immutable p256Verifier;
    ISignatureVerifier public immutable ed25519Verifier;

    constructor(
        ISignatureVerifier ecdsaVerifier_,
        ISignatureVerifier eip1271Verifier_,
        ISignatureVerifier p256Verifier_,
        ISignatureVerifier ed25519Verifier_
    ) {
        if (
            address(ecdsaVerifier_) == address(0) || address(eip1271Verifier_) == address(0)
                || address(p256Verifier_) == address(0) || address(ed25519Verifier_) == address(0)
        ) {
            revert ZeroAddress();
        }
        ecdsaVerifier = ecdsaVerifier_;
        eip1271Verifier = eip1271Verifier_;
        p256Verifier = p256Verifier_;
        ed25519Verifier = ed25519Verifier_;
    }

    /// @notice Resolve o endereço do verificador configurado para a tag de esquema informada.
    function resolveVerifier(bytes32 signatureScheme) public view returns (address) {
        if (signatureScheme == ReasonCodes.SCHEME_ECDSA_SECP256K1) {
            return address(ecdsaVerifier);
        }
        if (signatureScheme == ReasonCodes.SCHEME_EIP1271) {
            return address(eip1271Verifier);
        }
        if (signatureScheme == ReasonCodes.SCHEME_P256_SECP256R1) {
            return address(p256Verifier);
        }
        if (signatureScheme == ReasonCodes.SCHEME_ED25519) {
            return address(ed25519Verifier);
        }
        return address(0);
    }

    /// @inheritdoc ISignatureVerifier
    function verify(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        address target = resolveVerifier(signatureScheme);
        if (target == address(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        return ISignatureVerifier(target).verify(messageHash, signature, pubkey, signatureScheme);
    }
}

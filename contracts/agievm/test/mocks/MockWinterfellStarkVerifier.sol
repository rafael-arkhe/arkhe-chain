// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "../../src/IProofSchemeVerifier.sol";
import {IWinterfellStarkVerifier} from "../../src/IWinterfellStarkVerifier.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

/// @title MockWinterfellStarkVerifier
/// @notice Mock exclusivo para testes (`IS_TEST_ONLY_MOCK = true`) que simula um verificador
///         externo auditado `IWinterfellStarkVerifier` (ex.: contrato Stylus/WASM `winter-verifier`).
/// @dev Nunca deve ser implantado em produção; valida apenas envelopes canônicos previamente
///      registrados no ambiente de teste junto com suas entradas públicas e `imageId` fixado.
contract MockWinterfellStarkVerifier is IWinterfellStarkVerifier {
    /// @notice Marca explícita de contrato exclusivo para testes.
    bool public constant IS_TEST_ONLY_MOCK = true;

    /// @dev Erro usado para exercitar o comportamento fail-closed em caso de reversão do verificador externo.
    error MockExternalVerifierReverted();

    bytes32 private immutable _PINNED_IMAGE_ID;
    uint32 private immutable _MIN_SECURITY_BITS;
    bool public shouldRevert;
    mapping(bytes32 => bool) private _canonicalBindings;

    constructor(bytes32 imageId_, uint32 securityBits_) {
        _PINNED_IMAGE_ID = imageId_;
        _MIN_SECURITY_BITS = securityBits_;
    }

    /// @notice Registra um par canônico `(envelope Winterfell, publicInputs)` para aceitação em testes.
    function registerCanonicalProof(bytes calldata winterfellProofEnvelope, bytes32[] calldata publicInputs) external {
        _canonicalBindings[_bindingKey(winterfellProofEnvelope, publicInputs)] = true;
    }

    /// @notice Configura reversão simulada para validar proteção fail-closed no adaptador.
    function setShouldRevert(bool revert_) external {
        shouldRevert = revert_;
    }

    /// @inheritdoc IWinterfellStarkVerifier
    function minSecurityBits() external view override returns (uint32) {
        return _MIN_SECURITY_BITS;
    }

    /// @inheritdoc IWinterfellStarkVerifier
    function pinnedImageId() external view override returns (bytes32) {
        return _PINNED_IMAGE_ID;
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool, bytes32)
    {
        if (shouldRevert) {
            revert MockExternalVerifierReverted();
        }
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (publicInputs.length != 2 || proofEnvelope.length < 48) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        bytes32 envelopeImageId;
        assembly {
            envelopeImageId := calldataload(proofEnvelope.offset)
        }
        if (envelopeImageId != _PINNED_IMAGE_ID) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (!_canonicalBindings[_bindingKey(proofEnvelope, publicInputs)]) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return (true, ReasonCodes.APPROVED);
    }

    function _bindingKey(bytes calldata winterfellProofEnvelope, bytes32[] calldata publicInputs)
        private
        pure
        returns (bytes32)
    {
        return keccak256(abi.encode(keccak256(winterfellProofEnvelope), keccak256(abi.encode(publicInputs))));
    }
}

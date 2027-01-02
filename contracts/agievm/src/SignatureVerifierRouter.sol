// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IPqcTransitionAware, PqcTransitionPolicy} from "./IPqcTransitionPolicy.sol";
import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SignatureVerifierRouter
/// @notice Roteador determinístico de verificadores de assinatura (Stage 3) atrás de ISignatureVerifier,
///         com janela de transição pós-quântica (corte padrão 2028-01-01) e preferência fail-closed
///         por `PqStarkVerifierAdapter` (`SCHEME_PQ_STARK_HYBRID`).
/// @dev Despacha por tag de esquema para ECDSAVerifier (Stage 0), EIP1271Verifier (Stage 3),
///      P256Verifier (Stage 3), verificador Ed25519 Stylus (Stage 2/3) e adaptador PQ STARK.
contract SignatureVerifierRouter is ISignatureVerifier, IPqcTransitionAware {
    error ZeroAddress();
    error Unauthorized();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event PqStarkVerifierAdapterUpdated(address indexed previousAdapter, address indexed newAdapter);
    event PqcCutoffTimestampUpdated(uint64 previousCutoff, uint64 newCutoff);
    event PqcStrictModeUpdated(bool previousStrictMode, bool newStrictMode);

    ISignatureVerifier public immutable ecdsaVerifier;
    ISignatureVerifier public immutable eip1271Verifier;
    ISignatureVerifier public immutable p256Verifier;
    ISignatureVerifier public immutable ed25519Verifier;

    address public governance;
    IProofSchemeVerifier public pqStarkAdapter;
    uint64 public pqcCutoffTimestamp;
    bool public pqcStrictMode;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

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
        governance = msg.sender;
        pqcCutoffTimestamp = PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP;
        pqcStrictMode = false;
    }

    /// @notice Transfere a governança do roteador de assinaturas.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Configura ou remove (fail-closed com `address(0)`) o `PqStarkVerifierAdapter`.
    function setPqStarkVerifierAdapter(IProofSchemeVerifier newAdapter) external onlyGovernance {
        address previous = address(pqStarkAdapter);
        pqStarkAdapter = newAdapter;
        emit PqStarkVerifierAdapterUpdated(previous, address(newAdapter));
    }

    /// @notice Atualiza o timestamp Unix de corte PQC (padrão `1830297600` = `2028-01-01T00:00:00Z`).
    function setPqcCutoffTimestamp(uint64 newCutoffTimestamp) external onlyGovernance {
        uint64 previous = pqcCutoffTimestamp;
        pqcCutoffTimestamp = newCutoffTimestamp;
        emit PqcCutoffTimestampUpdated(previous, newCutoffTimestamp);
    }

    /// @notice Ativa ou desativa o modo PQC estrito (bloqueio imediato de algoritmos clássicos isolados).
    function setPqcStrictMode(bool strictMode) external onlyGovernance {
        bool previous = pqcStrictMode;
        pqcStrictMode = strictMode;
        emit PqcStrictModeUpdated(previous, strictMode);
    }

    /// @inheritdoc IPqcTransitionAware
    function isClassicalLegacyVerifier() external pure override returns (bool) {
        return false;
    }

    /// @inheritdoc IPqcTransitionAware
    function pqcTransitionStatus(uint64 evaluationTimestamp) external view override returns (uint8) {
        if (pqcStrictMode || (pqcCutoffTimestamp != 0 && evaluationTimestamp >= pqcCutoffTimestamp)) {
            return PqcTransitionPolicy.STATUS_DISALLOWED_POST_CUTOFF;
        }
        return PqcTransitionPolicy.STATUS_LEGACY_DEPRECATED;
    }

    /// @notice Indica se a tag de esquema representa um algoritmo clássico sujeito ao corte PQC.
    function isClassicalLegacyScheme(bytes32 signatureScheme) public pure returns (bool) {
        return signatureScheme == ReasonCodes.SCHEME_ECDSA_SECP256K1
            || signatureScheme == ReasonCodes.SCHEME_P256_SECP256R1 || signatureScheme == ReasonCodes.SCHEME_ED25519;
    }

    /// @notice Indica se o esquema clássico informado está proibido no timestamp atual ou em modo `pqcStrictMode`.
    function isClassicalSchemeDisallowed(bytes32 signatureScheme) public view returns (bool) {
        if (!isClassicalLegacyScheme(signatureScheme)) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        return pqcStrictMode || (pqcCutoffTimestamp != 0 && block.timestamp >= pqcCutoffTimestamp);
    }

    /// @notice Resolve o endereço do verificador configurado para a tag de esquema informada.
    function resolveVerifier(bytes32 signatureScheme) public view returns (address) {
        if (signatureScheme == PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID) {
            return address(pqStarkAdapter);
        }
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
        if (signatureScheme == PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID) {
            return _verifyPqStarkHybrid(messageHash, signature, pubkey);
        }
        if (isClassicalSchemeDisallowed(signatureScheme)) {
            return (false, PqcTransitionPolicy.REJECTED_CLASSICAL_ALGORITHM_DISALLOWED);
        }
        address target = resolveVerifier(signatureScheme);
        if (target == address(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        return ISignatureVerifier(target).verify(messageHash, signature, pubkey, signatureScheme);
    }

    /// @dev Verifica envelope híbrido/PQC: prova STARK obrigatória via `PqStarkVerifierAdapter`
    ///      vinculada a `publicInputs[0] == messageHash` e co-assinatura clássica opcional (quando
    ///      `classicalScheme != bytes32(0)`). Falha fechada em qualquer divergência ou erro.
    function _verifyPqStarkHybrid(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        address adapter = address(pqStarkAdapter);
        if (adapter == address(0) || adapter.code.length == 0) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (signature.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        (bytes32 classicalScheme, bytes memory classicalSig, bytes memory proofEnvelope, bytes32[] memory publicInputs)
        = abi.decode(signature, (bytes32, bytes, bytes, bytes32[]));

        if (publicInputs.length != 2 || publicInputs[0] != messageHash) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        try IProofSchemeVerifier(adapter).verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, proofEnvelope, publicInputs
        ) returns (bool proofOk, bytes32 proofReason) {
            if (!proofOk) {
                return (false, proofReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_PROOF : proofReason);
            }
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (classicalScheme != bytes32(0)) {
            if (classicalScheme == PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID) {
                return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
            }
            address classicalTarget = resolveVerifier(classicalScheme);
            if (classicalTarget == address(0)) {
                return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
            }
            return ISignatureVerifier(classicalTarget).verify(messageHash, classicalSig, pubkey, classicalScheme);
        }

        return (true, ReasonCodes.APPROVED);
    }
}

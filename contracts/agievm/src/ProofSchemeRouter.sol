// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IBoundProofSchemeVerifier, IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ProofSchemeRouter
/// @notice Roteador plugável que despacha envelopes de prova por `proofSchemeId` canônico
///         (`keccak256`) para verificadores específicos (BN254 Groth16, BLS12-381 EIP-2537
///         e PQ STARK baseado em hash) em modo fail-closed, com política de ciclo de vida
///         alinhada ao roteador CosmWasm (`Active`/`Deprecated`/`Revoked`, `sunsetTimestamp`,
///         `requiresTeeCoAttestation`).
contract ProofSchemeRouter is IBoundProofSchemeVerifier {
    enum ProofSchemeStatus {
        UNREGISTERED,
        ACTIVE,
        DEPRECATED,
        REVOKED
    }

    struct ProofSchemePolicy {
        ProofSchemeStatus status;
        uint64 sunsetTimestamp;
        bool requiresTeeCoAttestation;
    }

    error Unauthorized();
    error ZeroAddress();
    error InvalidProofScheme();
    error Bn254RequiresTeeCoAttestation();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event SchemeVerifierRegistered(bytes32 indexed proofSchemeId, address indexed verifier);
    event SchemeVerifierRemoved(bytes32 indexed proofSchemeId, address indexed previousVerifier);
    event SchemePolicyUpdated(
        bytes32 indexed proofSchemeId, ProofSchemeStatus status, uint64 sunsetTimestamp, bool requiresTeeCoAttestation
    );

    address public governance;
    mapping(bytes32 => address) private _verifiers;
    mapping(bytes32 => ProofSchemePolicy) private _policies;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_) {
        if (governance_ == address(0)) revert ZeroAddress();
        governance = governance_;
    }

    /// @notice Transfere a autoridade de governança do roteador.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Registra ou atualiza o verificador associado a um `proofSchemeId`.
    function registerSchemeVerifier(bytes32 proofSchemeId, address verifier) external onlyGovernance {
        if (proofSchemeId == bytes32(0)) revert InvalidProofScheme();
        if (verifier == address(0) || verifier.code.length == 0) revert ZeroAddress();
        _verifiers[proofSchemeId] = verifier;
        emit SchemeVerifierRegistered(proofSchemeId, verifier);
    }

    /// @notice Remove o verificador de um `proofSchemeId`, fazendo chamadas futuras falharem fechadas.
    function removeSchemeVerifier(bytes32 proofSchemeId) external onlyGovernance {
        if (proofSchemeId == bytes32(0)) revert InvalidProofScheme();
        address previous = _verifiers[proofSchemeId];
        delete _verifiers[proofSchemeId];
        emit SchemeVerifierRemoved(proofSchemeId, previous);
    }

    /// @notice Configura a política de ciclo de vida de um `proofSchemeId` em paridade com CosmWasm.
    /// @dev Impõe imutavelmente `requiresTeeCoAttestation == true` para esquemas BN254.
    function setSchemePolicy(
        bytes32 proofSchemeId,
        ProofSchemeStatus status,
        uint64 sunsetTimestamp,
        bool requiresTeeCoAttestation
    ) external onlyGovernance {
        if (proofSchemeId == bytes32(0) || status == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        if (
            (proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                    || proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1) && !requiresTeeCoAttestation
        ) {
            revert Bn254RequiresTeeCoAttestation();
        }
        _policies[proofSchemeId] = ProofSchemePolicy({
            status: status, sunsetTimestamp: sunsetTimestamp, requiresTeeCoAttestation: requiresTeeCoAttestation
        });
        emit SchemePolicyUpdated(proofSchemeId, status, sunsetTimestamp, requiresTeeCoAttestation);
    }

    /// @notice Deprecia um esquema de prova previamente configurado.
    function deprecateScheme(bytes32 proofSchemeId) external onlyGovernance {
        ProofSchemePolicy storage policy = _policies[proofSchemeId];
        if (proofSchemeId == bytes32(0) || policy.status == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        policy.status = ProofSchemeStatus.DEPRECATED;
        emit SchemePolicyUpdated(proofSchemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation);
    }

    /// @notice Revoga imediatamente um esquema de prova previamente configurado.
    function revokeScheme(bytes32 proofSchemeId) external onlyGovernance {
        ProofSchemePolicy storage policy = _policies[proofSchemeId];
        if (proofSchemeId == bytes32(0) || policy.status == ProofSchemeStatus.UNREGISTERED) {
            revert InvalidProofScheme();
        }
        policy.status = ProofSchemeStatus.REVOKED;
        emit SchemePolicyUpdated(proofSchemeId, policy.status, policy.sunsetTimestamp, policy.requiresTeeCoAttestation);
    }

    /// @notice Retorna a política de ciclo de vida armazenada para `proofSchemeId`.
    function getSchemePolicy(bytes32 proofSchemeId) external view returns (ProofSchemePolicy memory) {
        return _policies[proofSchemeId];
    }

    /// @notice Avalia a política de ciclo de vida de `proofSchemeId` no timestamp atual em modo fail-closed.
    function evaluateSchemePolicy(bytes32 proofSchemeId)
        public
        view
        returns (bool active, bytes32 reasonCode, bool requiresTeeCoAttestation)
    {
        ProofSchemePolicy memory policy = _policies[proofSchemeId];
        if (policy.status == ProofSchemeStatus.UNREGISTERED) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, true);
        }
        if (policy.status == ProofSchemeStatus.DEPRECATED || policy.status == ProofSchemeStatus.REVOKED) {
            return (false, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME, policy.requiresTeeCoAttestation);
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (policy.sunsetTimestamp != 0 && block.timestamp >= policy.sunsetTimestamp) {
            return (false, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME, policy.requiresTeeCoAttestation);
        }
        return (true, ReasonCodes.APPROVED, policy.requiresTeeCoAttestation);
    }

    /// @notice Retorna o endereço do verificador registrado para `proofSchemeId` (ou `address(0)` se ausente).
    function resolveSchemeVerifier(bytes32 proofSchemeId) external view returns (address) {
        return _verifiers[proofSchemeId];
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        (bool resolved, bytes32 resolveReason, address verifier) = _resolveActiveVerifier(proofSchemeId, proofEnvelope);
        if (!resolved) {
            return (false, resolveReason);
        }

        try IProofSchemeVerifier(verifier).verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs) returns (
            bool ok, bytes32 code
        ) {
            if (!ok) {
                return (false, code == bytes32(0) ? ReasonCodes.REJECTED_INVALID_PROOF : code);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
    }

    /// @inheritdoc IBoundProofSchemeVerifier
    function verifyBoundProofEnvelope(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 modelId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        (bool resolved, bytes32 resolveReason, address verifier) = _resolveActiveVerifier(proofSchemeId, proofEnvelope);
        if (!resolved) {
            return (false, resolveReason);
        }

        try IBoundProofSchemeVerifier(verifier)
            .verifyBoundProofEnvelope(proofSchemeId, actionDigest, modelId, proofEnvelope, publicInputs) returns (
            bool ok, bytes32 code
        ) {
            if (!ok) {
                return (false, code == bytes32(0) ? ReasonCodes.REJECTED_INVALID_PROOF : code);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
    }

    function _resolveActiveVerifier(bytes32 proofSchemeId, bytes calldata proofEnvelope)
        internal
        view
        returns (bool ok, bytes32 reasonCode, address verifier)
    {
        if (proofSchemeId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, address(0));
        }
        (bool policyActive, bytes32 policyReason,) = evaluateSchemePolicy(proofSchemeId);
        if (!policyActive) {
            return (false, policyReason, address(0));
        }
        verifier = _verifiers[proofSchemeId];
        if (verifier == address(0) || verifier.code.length == 0) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, address(0));
        }
        if (proofEnvelope.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF, address(0));
        }
        return (true, ReasonCodes.APPROVED, verifier);
    }
}

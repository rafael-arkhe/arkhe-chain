// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ProofSchemeRouter
/// @notice Roteador plugável que despacha envelopes de prova por `proofSchemeId` para verificadores específicos
///         (BN254 Groth16, BLS12-381 EIP-2537 e PQ STARK baseado em hash) em modo fail-closed.
contract ProofSchemeRouter is IProofSchemeVerifier {
    error Unauthorized();
    error ZeroAddress();
    error InvalidProofScheme();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event SchemeVerifierRegistered(bytes32 indexed proofSchemeId, address indexed verifier);
    event SchemeVerifierRemoved(bytes32 indexed proofSchemeId, address indexed previousVerifier);

    address public governance;
    mapping(bytes32 => address) private _verifiers;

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
        if (proofSchemeId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        address verifier = _verifiers[proofSchemeId];
        if (verifier == address(0) || verifier.code.length == 0) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (proofEnvelope.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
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
}

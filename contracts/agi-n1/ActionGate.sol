// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {
    AgiN1ReasonCodes,
    GateDecision,
    IAgiN1SafetyPlane,
    IModelVersionRegistry,
    Proposal,
    SafetyDecision,
    SealedReceipt
} from "./AgiN1Types.sol";

/// @title AgiN1ActionGate
/// @notice Portão de governança on-chain da AGI-N1 (Stage 0).
/// @dev Impõe os portões G1 -> G2 -> G3 -> G4 em ordem estrita e modo fail-closed:
///      - G1: Verificação de assinatura via `ISignatureVerifier` sobre `context_hash + payload`
///            e resolução exata de `model_name + model_version` em `IModelVersionRegistry`.
///      - G2: Avaliação não sobrescrevível do `SafetyPlane` (veto assinado).
///      - G3: Política de risco (`risk_score <= maxRiskScore`) e lista de permissão para ações de escrita.
///      - G4: Cobertura de evidências (`evidence_refs` não vazio / mínimo da política e `evidence_coverage >= minEvidenceCoverage`).
///      Qualquer indisponibilidade ou reversão de dependência retorna `REJECTED_INDETERMINATE`.
contract AgiN1ActionGate {
    error Unauthorized();
    error ZeroAddress();
    error EmptyPolicyVersion();
    error InvalidThreshold(uint16 threshold);

    uint16 public constant MAX_BPS = 10_000;

    event WriteActionAllowlistUpdated(bytes32 indexed actionType, bool allowed);
    event ReceiptSealed(
        bytes32 indexed receiptHash,
        bytes32 indexed contextHash,
        bytes32 indexed decisionCode,
        string modelName,
        string modelVersion,
        bytes32 policyId,
        string policyVersion,
        uint16 evidenceCoverage,
        uint16 riskScore,
        SafetyDecision safetyPlaneDecision
    );

    address public immutable admin;
    ISignatureVerifier public immutable signatureVerifier;
    IModelVersionRegistry public immutable modelRegistry;
    IAgiN1SafetyPlane public immutable safetyPlane;

    bytes32 public immutable policyId;
    string public policyVersion;
    uint16 public immutable maxRiskScore;
    uint16 public immutable minEvidenceCoverage;
    uint256 public immutable minEvidenceRefs;

    mapping(bytes32 => bool) public allowedWriteActions;

    constructor(
        ISignatureVerifier signatureVerifier_,
        IModelVersionRegistry modelRegistry_,
        IAgiN1SafetyPlane safetyPlane_,
        bytes32 policyId_,
        string memory policyVersion_,
        uint16 maxRiskScore_,
        uint16 minEvidenceCoverage_,
        uint256 minEvidenceRefs_
    ) {
        if (
            address(signatureVerifier_) == address(0) || address(modelRegistry_) == address(0)
                || address(safetyPlane_) == address(0)
        ) {
            revert ZeroAddress();
        }
        if (bytes(policyVersion_).length == 0) revert EmptyPolicyVersion();
        if (maxRiskScore_ > MAX_BPS) revert InvalidThreshold(maxRiskScore_);
        if (minEvidenceCoverage_ > MAX_BPS) revert InvalidThreshold(minEvidenceCoverage_);

        admin = msg.sender;
        signatureVerifier = signatureVerifier_;
        modelRegistry = modelRegistry_;
        safetyPlane = safetyPlane_;
        policyId = policyId_;
        policyVersion = policyVersion_;
        maxRiskScore = maxRiskScore_;
        minEvidenceCoverage = minEvidenceCoverage_;
        minEvidenceRefs = minEvidenceRefs_ == 0 ? 1 : minEvidenceRefs_;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    /// @notice Inclui ou remove um `action_type` na lista de permissão de ações de escrita (G3).
    function setWriteActionAllowed(bytes32 actionType, bool allowed) external onlyAdmin {
        allowedWriteActions[actionType] = allowed;
        emit WriteActionAllowlistUpdated(actionType, allowed);
    }

    /// @notice Calcula o digest canônico separado por domínio sobre `context_hash + payload`.
    function computeSigningDigest(bytes32 contextHash, bytes calldata payload)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(block.chainid, address(this), policyId, contextHash, keccak256(payload))
        );
    }

    /// @notice Avalia uma proposta aplicando estritamente G1 -> G2 -> G3 -> G4 em modo fail-closed.
    function evaluate(Proposal calldata proposal, bytes calldata signature)
        external
        returns (GateDecision memory decision)
    {
        SafetyDecision memory emptySafety;

        // ---------------------------------------------------------------------
        // G1: Assinatura (context_hash + payload) + Resolução exata no ModelRegistry
        // ---------------------------------------------------------------------
        if (address(signatureVerifier).code.length == 0) {
            return _finalize(proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        bytes32 digest = computeSigningDigest(proposal.context_hash, proposal.payload);
        try signatureVerifier.verify(
            digest, signature, proposal.pubkey, proposal.signature_scheme
        ) returns (bool validSig, bytes32) {
            if (!validSig) {
                return
                    _finalize(proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE, "");
            }
        } catch {
            return _finalize(proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        if (address(modelRegistry).code.length == 0) {
            return _finalize(proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        string memory exactVersion;
        try modelRegistry.resolve(proposal.model_name, proposal.model_version) returns (
            address modelAddr, string memory resolvedVersion, bool
        ) {
            if (modelAddr == address(0) || bytes(resolvedVersion).length == 0) {
                return
                    _finalize(proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE, "");
            }
            exactVersion = resolvedVersion;
        } catch {
            return _finalize(proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        // ---------------------------------------------------------------------
        // G2: SafetyPlane (veto assinado não sobrescrevível)
        // ---------------------------------------------------------------------
        if (address(safetyPlane).code.length == 0) {
            return _finalize(
                proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INDETERMINATE, exactVersion
            );
        }

        SafetyDecision memory safetyDecision;
        try safetyPlane.evaluate(proposal) returns (SafetyDecision memory evaluated) {
            safetyDecision = evaluated;
        } catch {
            return _finalize(
                proposal, emptySafety, AgiN1ReasonCodes.REJECTED_INDETERMINATE, exactVersion
            );
        }

        if (!safetyDecision.approved) {
            return _finalize(
                proposal, safetyDecision, AgiN1ReasonCodes.REJECTED_SAFETY_VETO, exactVersion
            );
        }

        // ---------------------------------------------------------------------
        // G3: Política de risco e lista de permissão de ações de escrita
        // ---------------------------------------------------------------------
        if (proposal.risk_score > maxRiskScore) {
            return _finalize(
                proposal, safetyDecision, AgiN1ReasonCodes.REJECTED_POLICY_VIOLATION, exactVersion
            );
        }
        if (proposal.is_write_action && !allowedWriteActions[proposal.action_type]) {
            return _finalize(
                proposal, safetyDecision, AgiN1ReasonCodes.REJECTED_POLICY_VIOLATION, exactVersion
            );
        }

        // ---------------------------------------------------------------------
        // G4: Evidências obrigatórias e cobertura mínima
        // ---------------------------------------------------------------------
        if (
            proposal.evidence_refs.length == 0 || proposal.evidence_refs.length < minEvidenceRefs
                || proposal.evidence_coverage < minEvidenceCoverage
        ) {
            return _finalize(
                proposal,
                safetyDecision,
                AgiN1ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE,
                exactVersion
            );
        }

        // ---------------------------------------------------------------------
        // Aprovado após aprovação integral de G1 -> G2 -> G3 -> G4
        // ---------------------------------------------------------------------
        return _finalize(proposal, safetyDecision, AgiN1ReasonCodes.APPROVED, exactVersion);
    }

    function _finalize(
        Proposal calldata proposal,
        SafetyDecision memory safetyDecision,
        bytes32 decisionCode,
        string memory exactModelVersion
    ) private returns (GateDecision memory decision) {
        bytes32 receiptHash = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                proposal.model_name,
                exactModelVersion,
                policyId,
                policyVersion,
                proposal.context_hash,
                proposal.evidence_coverage,
                proposal.risk_score,
                safetyDecision.approved,
                safetyDecision.reason_code,
                safetyDecision.veto_hash,
                decisionCode
            )
        );

        SealedReceipt memory receipt = SealedReceipt({
            model_name: proposal.model_name,
            model_version: exactModelVersion,
            policy_id: policyId,
            policy_version: policyVersion,
            context_hash: proposal.context_hash,
            evidence_coverage: proposal.evidence_coverage,
            risk_score: proposal.risk_score,
            safety_plane_decision: safetyDecision,
            decision_code: decisionCode,
            receipt_hash: receiptHash
        });

        // O evento ReceiptSealed depende do resultado da avaliação G1 -> G2 -> G3 -> G4.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptSealed(
            receiptHash,
            proposal.context_hash,
            decisionCode,
            proposal.model_name,
            exactModelVersion,
            policyId,
            policyVersion,
            proposal.evidence_coverage,
            proposal.risk_score,
            safetyDecision
        );

        return GateDecision({
            approved: decisionCode == AgiN1ReasonCodes.APPROVED,
            reason_code: decisionCode,
            receipt: receipt
        });
    }
}

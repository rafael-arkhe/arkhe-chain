// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {
    AgiN1ReasonCodes,
    ComplianceContext,
    GateDecision,
    IAgiN1SafetyPlane,
    IAgiN1SafetyPlaneCompliance,
    IModelVersionRegistry,
    Proposal,
    SafetyDecision,
    SealedReceipt
} from "@agi-n1/AgiN1Types.sol";

/// @title AgiN1ActionGate
/// @notice Portão de governança on-chain da AGI-N1 (Stage 0..3 + M6).
/// @dev Impõe os portões G1 -> G2 -> G3 -> G4 em ordem estrita e modo fail-closed:
///      - G1: Verificação de assinatura via `ISignatureVerifier` sobre `context_hash + payload`
///            e resolução exata de `model_name + model_version` em `IModelVersionRegistry` (respeitando `pin`).
///      - G2: Avaliação não sobrescrevível do `SafetyPlane` (veto assinado, guarda de PII e `consent_scope`).
///      - G3: Política de risco (`risk_score <= maxRiskScore`) e lista de permissão para ações de escrita.
///      - G4: Cobertura de evidências (`evidence_refs` não vazio / mínimo da política e `evidence_coverage >= minEvidenceCoverage`).
///      Qualquer indisponibilidade ou reversão de dependência retorna `REJECTED_INDETERMINATE`.
///      Todos os recibos selados já carregam vínculo imutável a `consent_scope`, `pii_commitment`,
///      `regulatory_trail_hash` (LGPD + Decreto 13.135/2026) e `pinned_model_id`.
contract AgiN1ActionGate {
    error Unauthorized();
    error ZeroAddress();
    error EmptyPolicyVersion();
    error InvalidThreshold(uint16 threshold);

    uint16 public constant MAX_BPS = 10_000;
    bytes32 public constant DEFAULT_DECREE_13135_POLICY_DOMAIN =
        keccak256("LGPD_13709_2018::DECRETO_13135_2026::HUMAN_OVERSIGHT_REQUIRED");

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
    event ReceiptComplianceSealed(
        bytes32 indexed receiptHash,
        bytes32 indexed consentScope,
        bytes32 indexed pinnedModelId,
        bytes32 piiCommitment,
        bytes32 regulatoryTrailHash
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
        bytes32 defaultPiiCommitment = keccak256(
            abi.encode(
                "AGI_N1_SANITIZED_PII_COMMITMENT",
                proposal.context_hash,
                proposal.pii_exposed,
                proposal.consent_scope
            )
        );
        bytes32 defaultRegulatoryTrail = keccak256(
            abi.encode(
                DEFAULT_DECREE_13135_POLICY_DOMAIN,
                policyId,
                policyVersion,
                proposal.consent_scope
            )
        );
        return _evaluatePipeline(
            proposal,
            signature,
            false,
            ComplianceContext({
                pii_commitment: defaultPiiCommitment,
                regulatory_trail_hash: defaultRegulatoryTrail,
                pii_sanitized: true,
                decree_13135_human_oversight: true,
                lgpd_anonymization_opinion: false
            })
        );
    }

    /// @notice Avalia uma proposta com contexto explícito de conformidade M6 (LGPD + Decreto 13.135/2026).
    function evaluateWithCompliance(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bytes calldata signature
    ) external returns (GateDecision memory decision) {
        return _evaluatePipeline(proposal, signature, true, compliance);
    }

    function _evaluatePipeline(
        Proposal calldata proposal,
        bytes calldata signature,
        bool enforceComplianceContext,
        ComplianceContext memory compliance
    ) private returns (GateDecision memory decision) {
        SafetyDecision memory emptySafety;

        // ---------------------------------------------------------------------
        // G1: Assinatura (context_hash + payload) + Resolução exata no ModelRegistry
        // ---------------------------------------------------------------------
        if (address(signatureVerifier).code.length == 0) {
            return _finalize(
                proposal,
                emptySafety,
                AgiN1ReasonCodes.REJECTED_INDETERMINATE,
                "",
                bytes32(0),
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }

        bytes32 digest = computeSigningDigest(proposal.context_hash, proposal.payload);
        try signatureVerifier.verify(
            digest, signature, proposal.pubkey, proposal.signature_scheme
        ) returns (bool validSig, bytes32) {
            if (!validSig) {
                return _finalize(
                    proposal,
                    emptySafety,
                    AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE,
                    "",
                    bytes32(0),
                    compliance.pii_commitment,
                    compliance.regulatory_trail_hash
                );
            }
        } catch {
            return _finalize(
                proposal,
                emptySafety,
                AgiN1ReasonCodes.REJECTED_INDETERMINATE,
                "",
                bytes32(0),
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }

        if (address(modelRegistry).code.length == 0) {
            return _finalize(
                proposal,
                emptySafety,
                AgiN1ReasonCodes.REJECTED_INDETERMINATE,
                "",
                bytes32(0),
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }

        string memory exactVersion;
        bytes32 pinnedModelId = bytes32(0);
        try modelRegistry.resolve(proposal.model_name, proposal.model_version) returns (
            address modelAddr, string memory resolvedVersion, bool
        ) {
            if (modelAddr == address(0) || bytes(resolvedVersion).length == 0) {
                return _finalize(
                    proposal,
                    emptySafety,
                    AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE,
                    "",
                    bytes32(0),
                    compliance.pii_commitment,
                    compliance.regulatory_trail_hash
                );
            }
            exactVersion = resolvedVersion;
            pinnedModelId = keccak256(abi.encode(proposal.model_name, resolvedVersion));
        } catch {
            return _finalize(
                proposal,
                emptySafety,
                AgiN1ReasonCodes.REJECTED_INDETERMINATE,
                "",
                bytes32(0),
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }

        // ---------------------------------------------------------------------
        // G2: SafetyPlane (veto assinado não sobrescrevível, PII e consent_scope)
        // ---------------------------------------------------------------------
        if (address(safetyPlane).code.length == 0) {
            return _finalize(
                proposal,
                emptySafety,
                AgiN1ReasonCodes.REJECTED_INDETERMINATE,
                exactVersion,
                pinnedModelId,
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }

        SafetyDecision memory safetyDecision;
        if (enforceComplianceContext) {
            try IAgiN1SafetyPlaneCompliance(address(safetyPlane)).evaluateCompliance(
                proposal, compliance
            ) returns (SafetyDecision memory evaluated) {
                safetyDecision = evaluated;
            } catch {
                return _finalize(
                    proposal,
                    emptySafety,
                    AgiN1ReasonCodes.REJECTED_INDETERMINATE,
                    exactVersion,
                    pinnedModelId,
                    compliance.pii_commitment,
                    compliance.regulatory_trail_hash
                );
            }
        } else {
            try safetyPlane.evaluate(proposal) returns (SafetyDecision memory evaluated) {
                safetyDecision = evaluated;
            } catch {
                return _finalize(
                    proposal,
                    emptySafety,
                    AgiN1ReasonCodes.REJECTED_INDETERMINATE,
                    exactVersion,
                    pinnedModelId,
                    compliance.pii_commitment,
                    compliance.regulatory_trail_hash
                );
            }
        }

        if (!safetyDecision.approved) {
            return _finalize(
                proposal,
                safetyDecision,
                AgiN1ReasonCodes.REJECTED_SAFETY_VETO,
                exactVersion,
                pinnedModelId,
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }

        // ---------------------------------------------------------------------
        // G3: Política de risco e lista de permissão de ações de escrita
        // ---------------------------------------------------------------------
        if (proposal.risk_score > maxRiskScore) {
            return _finalize(
                proposal,
                safetyDecision,
                AgiN1ReasonCodes.REJECTED_POLICY_VIOLATION,
                exactVersion,
                pinnedModelId,
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }
        if (proposal.is_write_action && !allowedWriteActions[proposal.action_type]) {
            return _finalize(
                proposal,
                safetyDecision,
                AgiN1ReasonCodes.REJECTED_POLICY_VIOLATION,
                exactVersion,
                pinnedModelId,
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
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
                exactVersion,
                pinnedModelId,
                compliance.pii_commitment,
                compliance.regulatory_trail_hash
            );
        }

        // ---------------------------------------------------------------------
        // Aprovado após aprovação integral de G1 -> G2 -> G3 -> G4
        // ---------------------------------------------------------------------
        return _finalize(
            proposal,
            safetyDecision,
            AgiN1ReasonCodes.APPROVED,
            exactVersion,
            pinnedModelId,
            compliance.pii_commitment,
            compliance.regulatory_trail_hash
        );
    }

    function _finalize(
        Proposal calldata proposal,
        SafetyDecision memory safetyDecision,
        bytes32 decisionCode,
        string memory exactModelVersion,
        bytes32 pinnedModelId,
        bytes32 piiCommitment,
        bytes32 regulatoryTrailHash
    ) private returns (GateDecision memory decision) {
        bytes32 receiptHash = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                proposal.model_name,
                exactModelVersion,
                pinnedModelId,
                policyId,
                policyVersion,
                proposal.context_hash,
                proposal.consent_scope,
                piiCommitment,
                regulatoryTrailHash,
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
            receipt_hash: receiptHash,
            consent_scope: proposal.consent_scope,
            pii_commitment: piiCommitment,
            regulatory_trail_hash: regulatoryTrailHash,
            pinned_model_id: pinnedModelId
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

        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptComplianceSealed(
            receiptHash,
            proposal.consent_scope,
            pinnedModelId,
            piiCommitment,
            regulatoryTrailHash
        );

        return GateDecision({
            approved: decisionCode == AgiN1ReasonCodes.APPROVED,
            reason_code: decisionCode,
            receipt: receipt
        });
    }
}

// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IBitLlmReceiptValidator} from "./IBitLlmReceiptValidator.sol";
import {ISafetyPlane} from "./ISafetyPlane.sol";
import {ISeamS7} from "./ISeamS7.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {IWormGraphN1Anchor} from "./IWormGraphN1Anchor.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {SafetyPlane} from "./SafetyPlane.sol";

/// @title AgiN1GateFacade
/// @notice Fachada on-chain do Estágio 0 da AGI-N1 em `contracts/agievm/src/`.
/// @dev Reutiliza `ISignatureVerifier`, `ModelRegistry` e `SafetyPlane`/`ISafetyPlane` da pilha AGIEVM.
///      Impõe a sequência estrita e fail-closed G1 -> G2 -> G3 -> G4:
///      - G1: Verificação de assinatura via `ISignatureVerifier` e resolução exata de modelo no `ModelRegistry`.
///      - G2: Avaliação não-sobrescrevível no `SafetyPlane` (com suporte a `SAFETY_VETO` assinado irreversível).
///      - G3: Política de risco (`riskScore <= maxRiskScore`) e allowlist de ações de escrita (`isWriteAction`).
///      - G4: Evidências obrigatórias (`evidenceRefs.length >= minEvidenceRefs` e `evidenceCoverage >= minEvidenceCoverage`).
///      Qualquer reversão ou indisponibilidade (sem bytecode) de dependência externa retorna `REJECTED_INDETERMINATE`.
contract AgiN1GateFacade {
    error Unauthorized();
    error ZeroAddress();
    error EmptyPolicyVersion();
    error InvalidThreshold(uint16 threshold);
    error InvalidSigner();
    error WormGraphN1AnchorAlreadySet();
    error WormGraphN1AnchorNotSet();
    error ReentrancyDetected();

    uint16 public constant MAX_BPS = 10_000;
    bytes32 public constant COMPLIANCE_PROPOSAL_DIGEST_DOMAIN = keccak256("AGI_N1_COMPLIANCE_PROPOSAL_V2");

    struct Proposal {
        bytes32 proposalHash;
        bytes32 modelId;
        string modelName;
        string modelVersion;
        bytes32 contextHash;
        bytes payload;
        bytes32 actionType;
        uint16 riskScore;
        bool isWriteAction;
        bytes32[] evidenceRefs;
        uint16 evidenceCoverage;
        bytes pubkey;
        bytes32 signatureScheme;
        uint256 nonce;
    }

    struct ComplianceContext {
        bytes32 consentScope;
        bytes32 piiCommitment;
        bytes32 regulatoryTrailHash;
        bool piiExposed;
        bool piiSanitized;
        bool decree13135HumanOversight;
        bool lgpdAnonymizationOpinion;
    }

    struct SealedReceipt {
        bytes32 proposalHash;
        bytes32 modelId;
        string modelName;
        string modelVersion;
        bytes32 policyId;
        string policyVersion;
        bytes32 contextHash;
        uint16 evidenceCoverage;
        uint16 riskScore;
        bool safetyApproved;
        bytes32 safetyReasonCode;
        bytes32 safetyVetoHash;
        bytes32 decisionCode;
        bytes32 receiptHash;
        bytes32 consentScope;
        bytes32 piiCommitment;
        bytes32 regulatoryTrailHash;
        bytes32 pinnedModelId;
    }

    struct FacadeDecision {
        bool approved;
        bytes32 reasonCode;
        SealedReceipt receipt;
    }

    event WriteActionAllowlistUpdated(bytes32 indexed actionType, bool allowed);
    event AuthorizedSignerUpdated(
        bytes32 indexed signerKey, bytes32 indexed signatureScheme, bytes pubkey, bool allowed
    );
    event WormGraphN1AnchorConfigured(address indexed anchor);
    event BitLlmReceiptValidatorConfigured(address indexed validator);
    event BitLlmInferenceEvidenceVerified(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 bitLlmReceiptDigest,
        bytes32 weightsClaim,
        uint64 accountedTokens
    );
    event SeamS7Updated(address indexed previousVerifier, address indexed newVerifier);
    event SeamS7Verified(
        bytes32 indexed receiptHash, bytes32 indexed proposalHash, bytes32 indexed modelId, bytes32 seamDigest
    );
    event GateShortCircuited(
        bytes32 indexed terminalState, bytes32 indexed causeCode, bytes32 indexed proposalHash, bytes32 modelId
    );
    event AgiN1ReceiptSealed(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed decisionCode,
        bytes32 modelId,
        string modelName,
        string modelVersion,
        bytes32 policyId,
        string policyVersion,
        uint16 evidenceCoverage,
        uint16 riskScore,
        bytes32 safetyReasonCode,
        bytes32 safetyVetoHash,
        bytes32 consentScope,
        bytes32 piiCommitment,
        bytes32 regulatoryTrailHash,
        bytes32 pinnedModelId
    );

    address public immutable admin;
    ISignatureVerifier public immutable signatureVerifier;
    ModelRegistry public immutable modelRegistry;
    ISafetyPlane public immutable safetyPlane;

    bytes32 public immutable policyId;
    string public policyVersion;
    uint16 public immutable maxRiskScore;
    uint16 public immutable minEvidenceCoverage;
    uint256 public immutable minEvidenceRefs;

    mapping(bytes32 => bool) public allowedWriteActions;
    mapping(bytes32 => bool) public authorizedSigners;
    mapping(bytes32 => uint256) public lastNonce;
    mapping(bytes32 => bool) private _sealedReceiptExists;
    mapping(bytes32 => SealedReceipt) private _sealedReceipts;
    IWormGraphN1Anchor public wormGraphN1Anchor;
    IBitLlmReceiptValidator public bitLlmReceiptValidator;
    ISeamS7 public seamS7;
    bytes32 public lastTerminalState;
    bytes32 public lastFailureCause;
    mapping(bytes32 => bytes32) public proposalTerminalState;
    mapping(bytes32 => bytes32) public proposalFailureCause;
    mapping(bytes32 => bytes32) public receiptSeamS7Digest;
    bool private _anchoring;

    constructor(
        ISignatureVerifier signatureVerifier_,
        ModelRegistry modelRegistry_,
        ISafetyPlane safetyPlane_,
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

    /// @notice Inclui ou remove um `actionType` na lista de permissão de ações de escrita (G3).
    function setWriteActionAllowed(bytes32 actionType, bool allowed) external onlyAdmin {
        allowedWriteActions[actionType] = allowed;
        emit WriteActionAllowlistUpdated(actionType, allowed);
    }

    /// @notice Calcula a chave canônica do signatário combinando esquema de assinatura e chave pública.
    function computeSignerKey(bytes32 signatureScheme, bytes calldata pubkey) public pure returns (bytes32) {
        return keccak256(abi.encode(signatureScheme, pubkey));
    }

    /// @notice Autoriza ou revoga um signatário na lista de permissão administrada da fachada (G1).
    function setAuthorizedSigner(bytes32 signatureScheme, bytes calldata pubkey, bool allowed) external onlyAdmin {
        if (signatureScheme == bytes32(0) || pubkey.length == 0) {
            revert InvalidSigner();
        }
        bytes32 signerKey = computeSignerKey(signatureScheme, pubkey);
        authorizedSigners[signerKey] = allowed;
        emit AuthorizedSignerUpdated(signerKey, signatureScheme, pubkey, allowed);
    }

    /// @notice Vincula de forma única o `WormGraphN1Anchor` autorizado para ancoragem atômica de recibos N1.
    function setWormGraphN1Anchor(IWormGraphN1Anchor anchor) external onlyAdmin {
        if (address(anchor) == address(0)) revert ZeroAddress();
        if (address(wormGraphN1Anchor) != address(0)) revert WormGraphN1AnchorAlreadySet();
        wormGraphN1Anchor = anchor;
        emit WormGraphN1AnchorConfigured(address(anchor));
    }

    /// @notice Configura o validador fail-closed de recibos de inferência BitLLM para a camada G4.
    function setBitLlmReceiptValidator(IBitLlmReceiptValidator validator) external onlyAdmin {
        if (address(validator) == address(0)) revert ZeroAddress();
        bitLlmReceiptValidator = validator;
        emit BitLlmReceiptValidatorConfigured(address(validator));
    }

    /// @notice Configura o verificador canônico do Seam S7 (`ISeamS7`) exigido antes de aprovar a proposta.
    function setSeamS7(ISeamS7 verifier_) external onlyAdmin {
        address previous = address(seamS7);
        seamS7 = verifier_;
        emit SeamS7Updated(previous, address(verifier_));
    }

    /// @notice Calcula o digest canônico separado por domínio vinculando todos os campos da proposta AGI-N1
    ///         e os 7 campos de `ComplianceContext`.
    function computeSigningDigest(Proposal calldata proposal, ComplianceContext calldata compliance)
        public
        view
        returns (bytes32)
    {
        bytes32 proposalFieldsHash = keccak256(
            abi.encode(
                proposal.proposalHash,
                proposal.modelId,
                keccak256(bytes(proposal.modelName)),
                keccak256(bytes(proposal.modelVersion)),
                proposal.contextHash,
                keccak256(proposal.payload),
                proposal.actionType,
                proposal.riskScore,
                proposal.isWriteAction,
                keccak256(abi.encodePacked(proposal.evidenceRefs)),
                proposal.evidenceCoverage,
                keccak256(proposal.pubkey),
                proposal.signatureScheme,
                proposal.nonce
            )
        );
        bytes32 complianceFieldsHash = keccak256(
            abi.encode(
                compliance.consentScope,
                compliance.piiCommitment,
                compliance.regulatoryTrailHash,
                compliance.piiExposed,
                compliance.piiSanitized,
                compliance.decree13135HumanOversight,
                compliance.lgpdAnonymizationOpinion
            )
        );
        return keccak256(
            abi.encode(
                COMPLIANCE_PROPOSAL_DIGEST_DOMAIN,
                block.chainid,
                address(this),
                policyId,
                proposalFieldsHash,
                complianceFieldsHash
            )
        );
    }

    /// @notice Executa o pipeline fail-closed G1 -> G2 -> G3 -> G4 com contexto de conformidade M6 obrigatório
    ///         (LGPD, `consentScope`, compromisso de PII sanitizado e Decreto 13.135/2026).
    function evaluateProposalWithCompliance(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bytes calldata signature
    ) external returns (FacadeDecision memory decision) {
        return _evaluateProposalInternal(proposal, compliance, signature);
    }

    /// @notice Retorna verdadeiro se o `receiptHash` corresponder a um recibo aprovado e selado por esta fachada.
    function isReceiptSealed(bytes32 receiptHash) external view returns (bool) {
        return _sealedReceiptExists[receiptHash];
    }

    /// @notice Retorna o `SealedReceipt` persistido on-chain para um `receiptHash` aprovado por esta fachada.
    function getSealedReceipt(bytes32 receiptHash) external view returns (SealedReceipt memory) {
        return _sealedReceipts[receiptHash];
    }

    /// @notice Executa o pipeline fail-closed G1 -> G2 -> G3 -> G4 com conformidade M6 e, ao aprovar,
    ///         ancora atomicamente o recibo selado no `WormGraphN1Anchor` vinculado.
    /// @dev Falhas na ancoragem revertem atomicamente a transação inteira, preservando nonce e MMR.
    function evaluateAndAnchorWithCompliance(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bytes calldata signature,
        bytes32 chatSeed
    ) external returns (FacadeDecision memory decision, uint64 sequence, bytes32 parentHash, bytes32 mmrRoot) {
        if (_anchoring) revert ReentrancyDetected();
        if (address(wormGraphN1Anchor) == address(0)) revert WormGraphN1AnchorNotSet();
        _anchoring = true;
        decision = _evaluateProposalInternal(proposal, compliance, signature);
        if (decision.approved) {
            (sequence, parentHash, mmrRoot) = wormGraphN1Anchor.anchorProposalReceipt(decision.receipt, chatSeed);
        }
        _anchoring = false;
    }

    /// @notice Executa o pipeline fail-closed G1 -> G2 -> G3 -> G4 com conformidade M6 obrigatória,
    ///         validando um recibo de inferência BitLLM em G4 e, opcionalmente (`anchorReceipt == true`),
    ///         ancorando atomicamente o recibo selado no `WormGraphN1Anchor`.
    function evaluateWithBitLlmReceipt(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bytes calldata signature,
        IBitLlmReceiptValidator.BitLlmInferenceReceipt calldata bitLlmReceipt,
        bool anchorReceipt,
        bytes32 chatSeed
    ) external returns (FacadeDecision memory decision, uint64 sequence, bytes32 parentHash, bytes32 mmrRoot) {
        if (anchorReceipt) {
            if (_anchoring) revert ReentrancyDetected();
            if (address(wormGraphN1Anchor) == address(0)) revert WormGraphN1AnchorNotSet();
            _anchoring = true;
        }

        decision = _evaluateProposalWithBitLlmInternal(proposal, compliance, signature, bitLlmReceipt);

        if (anchorReceipt) {
            if (decision.approved) {
                (sequence, parentHash, mmrRoot) = wormGraphN1Anchor.anchorProposalReceipt(decision.receipt, chatSeed);
            }
            _anchoring = false;
        }
    }

    struct G3Eval {
        bool passed;
        bool safetyApproved;
        bytes32 safetyReason;
        bytes32 vetoHash;
        bytes32 decisionCode;
        string exactVersion;
        bytes32 pinnedModelId;
        bytes32 digest;
        bytes32 signerKey;
    }

    function _evaluateProposalInternal(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bytes calldata signature
    ) private returns (FacadeDecision memory decision) {
        G3Eval memory g3 = _evaluateG1ToG3(proposal, compliance, signature);
        if (!g3.passed) {
            return _finalizeG3Failure(proposal, compliance, g3);
        }

        bytes32 decisionCode = (proposal.evidenceRefs.length == 0 || proposal.evidenceRefs.length < minEvidenceRefs
                || proposal.evidenceCoverage < minEvidenceCoverage)
            ? ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE
            : ReasonCodes.APPROVED;

        return _completeEvaluation(proposal, compliance, g3, decisionCode);
    }

    function _evaluateProposalWithBitLlmInternal(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bytes calldata signature,
        IBitLlmReceiptValidator.BitLlmInferenceReceipt calldata bitLlmReceipt
    ) private returns (FacadeDecision memory decision) {
        G3Eval memory g3 = _evaluateG1ToG3(proposal, compliance, signature);
        if (!g3.passed) {
            return _finalizeG3Failure(proposal, compliance, g3);
        }

        bytes32 decisionCode = ReasonCodes.APPROVED;
        bytes32 bitLlmReceiptDigest = bytes32(0);
        bytes32 effectiveModelId = g3.pinnedModelId != bytes32(0) ? g3.pinnedModelId : proposal.modelId;

        if (proposal.evidenceRefs.length + 1 < minEvidenceRefs || proposal.evidenceCoverage < minEvidenceCoverage) {
            decisionCode = ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE;
        } else {
            (bool bitLlmOk, bytes32 bitLlmReason, bytes32 computedDigest) =
                _validateBitLlmReceiptG4(proposal.proposalHash, effectiveModelId, bitLlmReceipt);
            if (!bitLlmOk) {
                decisionCode = bitLlmReason;
            } else {
                bitLlmReceiptDigest = computedDigest;
            }
        }

        decision = _completeEvaluation(proposal, compliance, g3, decisionCode);
        if (decision.approved) {
            // forge-lint: disable-next-line(reentrancy-events)
            emit BitLlmInferenceEvidenceVerified(
                decision.receipt.receiptHash,
                proposal.proposalHash,
                effectiveModelId,
                bitLlmReceiptDigest,
                bitLlmReceipt.weights,
                bitLlmReceipt.accountedTokens
            );
        }
        return decision;
    }

    function _finalizeG3Failure(Proposal calldata proposal, ComplianceContext calldata compliance, G3Eval memory g3)
        private
        returns (FacadeDecision memory)
    {
        return _finalize(
            proposal,
            compliance,
            g3.safetyApproved,
            g3.safetyReason,
            g3.vetoHash,
            g3.decisionCode,
            g3.exactVersion,
            g3.pinnedModelId
        );
    }

    function _completeEvaluation(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        G3Eval memory g3,
        bytes32 decisionCode
    ) private returns (FacadeDecision memory decision) {
        bool safetyApproved = true;
        bytes32 safetyReason = g3.safetyReason;
        bytes32 seamS7Digest = bytes32(0);

        if (decisionCode == ReasonCodes.APPROVED) {
            (bool s7Ok, bytes32 s7Reason, bytes32 computedS7Digest) =
                _verifySeamS7(proposal.proposalHash, g3.pinnedModelId, g3.digest, g3.signerKey);
            if (!s7Ok) {
                decisionCode = s7Reason;
            } else {
                seamS7Digest = computedS7Digest;
            }
        }

        if (decisionCode == ReasonCodes.APPROVED) {
            (bool budgetOk, bool budgetSafetyApproved, bytes32 budgetSafetyReason, bytes32 budgetDecisionCode) =
                _consumeActionBudget(proposal.proposalHash, g3.pinnedModelId, g3.signerKey);
            if (!budgetOk) {
                safetyApproved = budgetSafetyApproved;
                safetyReason = budgetSafetyReason;
                decisionCode = budgetDecisionCode;
            }
        }

        decision = _finalize(
            proposal,
            compliance,
            safetyApproved,
            safetyReason,
            bytes32(0),
            decisionCode,
            g3.exactVersion,
            g3.pinnedModelId
        );
        if (decision.approved) {
            receiptSeamS7Digest[decision.receipt.receiptHash] = seamS7Digest;
            // forge-lint: disable-next-line(reentrancy-events)
            emit SeamS7Verified(decision.receipt.receiptHash, proposal.proposalHash, proposal.modelId, seamS7Digest);
        }
    }

    function _consumeActionBudget(bytes32 proposalHash, bytes32 pinnedModelId, bytes32 signerKey)
        private
        returns (bool allowed, bool safetyApproved, bytes32 safetyReason, bytes32 decisionCode)
    {
        try safetyPlane.consumeActionBudget(proposalHash, pinnedModelId, signerKey) returns (
            bool budgetAllowed, bytes32 budgetReason
        ) {
            if (!budgetAllowed) {
                bytes32 code = budgetReason == bytes32(0) ? ReasonCodes.REJECTED_RATE_LIMIT : budgetReason;
                return (false, false, code, code);
            }
            return (true, true, bytes32(0), ReasonCodes.APPROVED);
        } catch {
            return (false, false, bytes32(0), ReasonCodes.REJECTED_INDETERMINATE);
        }
    }

    function _evaluateG1ToG3(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bytes calldata signature
    ) private returns (G3Eval memory g3) {
        if (address(signatureVerifier).code.length == 0) {
            g3.decisionCode = ReasonCodes.REJECTED_INDETERMINATE;
            return g3;
        }

        bytes32 signerKey = computeSignerKey(proposal.signatureScheme, proposal.pubkey);
        g3.signerKey = signerKey;
        if (!authorizedSigners[signerKey]) {
            g3.decisionCode = ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER;
            return g3;
        }
        if (proposal.nonce <= lastNonce[signerKey]) {
            g3.decisionCode = ReasonCodes.REJECTED_REPLAY_NONCE;
            return g3;
        }

        bytes32 digest = computeSigningDigest(proposal, compliance);
        g3.digest = digest;
        try signatureVerifier.verify(digest, signature, proposal.pubkey, proposal.signatureScheme) returns (
            bool validSig, bytes32 verifyReason
        ) {
            if (!validSig) {
                g3.decisionCode = verifyReason == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
                    ? ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
                    : ReasonCodes.REJECTED_INVALID_SIGNATURE;
                return g3;
            }
        } catch {
            g3.decisionCode = ReasonCodes.REJECTED_INDETERMINATE;
            return g3;
        }

        lastNonce[signerKey] = proposal.nonce;

        if (bytes(proposal.modelName).length == 0 || !_isValidExactVersion(proposal.modelVersion)) {
            g3.decisionCode = ReasonCodes.REJECTED_INVALID_SIGNATURE;
            return g3;
        }

        (bool modelOk, bytes32 modelFailCode, string memory exactVersion, bytes32 pinnedModelId) =
            _resolveModelG1(proposal);
        if (!modelOk) {
            g3.decisionCode = modelFailCode;
            return g3;
        }
        g3.exactVersion = exactVersion;
        g3.pinnedModelId = pinnedModelId;

        // ---------------------------------------------------------------------
        // G2: Avaliação fail-closed no SafetyPlane (veto assinado + conformidade M6 obrigatória)
        // ---------------------------------------------------------------------
        (bool safetyAllowed, bytes32 safetyReason, bytes32 vetoHash, bool safetyIndeterminate) =
            _evaluateSafetyG2(proposal, compliance);
        if (safetyIndeterminate) {
            g3.decisionCode = ReasonCodes.REJECTED_INDETERMINATE;
            return g3;
        }
        if (!safetyAllowed) {
            bytes32 decisionCode = safetyReason == bytes32(0) ? ReasonCodes.REJECTED_SAFETY_PLANE : safetyReason;
            g3.safetyReason = decisionCode;
            g3.vetoHash = vetoHash;
            g3.decisionCode = decisionCode;
            return g3;
        }

        g3.safetyApproved = true;
        g3.safetyReason = safetyReason;

        if (proposal.riskScore > maxRiskScore || (proposal.isWriteAction && !allowedWriteActions[proposal.actionType]))
        {
            g3.decisionCode = ReasonCodes.REJECTED_POLICY_VIOLATION;
            return g3;
        }

        g3.passed = true;
        return g3;
    }

    function _validateBitLlmReceiptG4(
        bytes32 proposalHash,
        bytes32 modelId,
        IBitLlmReceiptValidator.BitLlmInferenceReceipt calldata bitLlmReceipt
    ) private view returns (bool ok, bytes32 reasonCode, bytes32 receiptDigest) {
        if (address(bitLlmReceiptValidator) == address(0) || address(bitLlmReceiptValidator).code.length == 0) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
        }

        try bitLlmReceiptValidator.validateInferenceReceipt(
            modelRegistry, proposalHash, modelId, bitLlmReceipt
        ) returns (
            bool valid, bytes32 validatorReason, bytes32 digest
        ) {
            if (!valid) {
                return (
                    false,
                    validatorReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT : validatorReason,
                    bytes32(0)
                );
            }
            return (true, ReasonCodes.APPROVED, digest);
        } catch {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
        }
    }

    function _verifySeamS7(bytes32 proposalHash, bytes32 pinnedModelId, bytes32 messageHash, bytes32 signerKey)
        private
        view
        returns (bool ok, bytes32 reasonCode, bytes32 seamDigest)
    {
        address verifierAddr = address(seamS7);
        if (verifierAddr == address(0) || verifierAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_MISSING, bytes32(0));
        }
        try seamS7.verifySeamS7(proposalHash, pinnedModelId, messageHash, signerKey) returns (
            bool approved, bytes32 reason, bytes32 digest
        ) {
            if (!approved) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_SEAM_S7_FAILED : reason, bytes32(0));
            }
            return (true, ReasonCodes.APPROVED, digest);
        } catch {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
    }

    function _resolveModelG1(Proposal calldata proposal)
        private
        view
        returns (bool ok, bytes32 failCode, string memory exactVersion, bytes32 pinnedModelId)
    {
        if (address(modelRegistry).code.length == 0) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, "", bytes32(0));
        }

        string memory pinnedVer;
        try modelRegistry.pinnedVersion(proposal.modelName) returns (string memory pv) {
            pinnedVer = pv;
        } catch {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, "", bytes32(0));
        }

        if (bytes(pinnedVer).length == 0) {
            return (false, ReasonCodes.REJECTED_MODEL_NOT_PINNED, "", bytes32(0));
        }
        if (keccak256(bytes(pinnedVer)) != keccak256(bytes(proposal.modelVersion))) {
            return (false, ReasonCodes.REJECTED_MODEL_NOT_PINNED, "", bytes32(0));
        }
        try modelRegistry.resolveVersion(proposal.modelName, proposal.modelVersion) returns (
            address verAddr, string memory resolvedVer, bool isPinnedVer
        ) {
            if (verAddr == address(0) || !isPinnedVer) {
                return (false, ReasonCodes.REJECTED_MODEL_NOT_PINNED, "", bytes32(0));
            }
            bytes32 computedId = modelRegistry.computeModelId(proposal.modelName, resolvedVer);
            if (proposal.modelId != bytes32(0) && proposal.modelId != computedId) {
                return (false, ReasonCodes.REJECTED_MODEL_NOT_PINNED, "", bytes32(0));
            }
            return (true, ReasonCodes.APPROVED, resolvedVer, computedId);
        } catch {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, "", bytes32(0));
        }
    }

    function _evaluateSafetyG2(Proposal calldata proposal, ComplianceContext calldata compliance)
        private
        view
        returns (bool allowed, bytes32 reasonCode, bytes32 vetoHash, bool indeterminate)
    {
        if (address(safetyPlane).code.length == 0) {
            return (false, bytes32(0), bytes32(0), true);
        }

        ISafetyPlane.ComplianceContext memory planeCompliance = ISafetyPlane.ComplianceContext({
            consentScope: compliance.consentScope,
            piiCommitment: compliance.piiCommitment,
            regulatoryTrailHash: compliance.regulatoryTrailHash,
            piiExposed: compliance.piiExposed,
            piiSanitized: compliance.piiSanitized,
            decree13135HumanOversight: compliance.decree13135HumanOversight,
            lgpdAnonymizationOpinion: compliance.lgpdAnonymizationOpinion
        });

        try safetyPlane.evaluateCompliance(
            proposal.proposalHash, proposal.modelId, proposal.actionType, proposal.payload, planeCompliance
        ) returns (
            bool compAllowed, bytes32 compReason, bytes32 vetoReason
        ) {
            if (!compAllowed) {
                bytes32 computedVetoHash = compReason == ReasonCodes.SAFETY_VETO
                    ? _readSignedVetoHash(proposal.proposalHash, compReason)
                    : _computeComplianceVetoHash(proposal.proposalHash, compReason, vetoReason);
                return (false, compReason, computedVetoHash, false);
            }
            return (true, compReason, bytes32(0), false);
        } catch {
            return (false, bytes32(0), bytes32(0), true);
        }
    }

    function _computeComplianceVetoHash(bytes32 proposalHash, bytes32 reasonCode, bytes32 vetoReason)
        private
        view
        returns (bytes32)
    {
        try SafetyPlane(address(safetyPlane)).computeComplianceVetoHash(proposalHash, reasonCode, vetoReason) returns (
            bytes32 h
        ) {
            return h;
        } catch {
            return keccak256(
                abi.encode(
                    "SAFETY_COMPLIANCE_VETO", block.chainid, address(safetyPlane), proposalHash, reasonCode, vetoReason
                )
            );
        }
    }

    function _readSignedVetoHash(bytes32 proposalHash, bytes32 safetyReason) private view returns (bytes32 vetoHash) {
        try SafetyPlane(address(safetyPlane)).getSignedSafetyVeto(proposalHash) returns (
            SafetyPlane.SignedSafetyVeto memory signedVeto
        ) {
            if (signedVeto.active && signedVeto.vetoHash != bytes32(0)) {
                return signedVeto.vetoHash;
            }
        } catch {
            // Fallback determinístico quando o ISafetyPlane configurado não expõe getSignedSafetyVeto.
        }

        if (safetyReason == ReasonCodes.SAFETY_VETO) {
            return keccak256(abi.encode("SAFETY_VETO", block.chainid, address(safetyPlane), proposalHash, safetyReason));
        }
        return bytes32(0);
    }

    function _isValidExactVersion(string calldata version) private pure returns (bool) {
        bytes memory raw = bytes(version);
        if (raw.length == 0) {
            return false;
        }
        bytes32 lowerHash = keccak256(_toLowerAscii(raw));
        if (
            lowerHash == keccak256("latest") || lowerHash == keccak256("current") || lowerHash == keccak256("stable")
                || lowerHash == keccak256("prod") || lowerHash == keccak256("production")
                || lowerHash == keccak256("default") || lowerHash == keccak256("canary")
                || lowerHash == keccak256("staging") || lowerHash == keccak256("head") || lowerHash == keccak256("main")
        ) {
            return false;
        }
        return true;
    }

    function _toLowerAscii(bytes memory input) private pure returns (bytes memory output) {
        output = new bytes(input.length);
        for (uint256 i = 0; i < input.length; i++) {
            bytes1 c = input[i];
            if (c >= 0x41 && c <= 0x5A) {
                output[i] = bytes1(uint8(c) + 32);
            } else {
                output[i] = c;
            }
        }
    }

    function _finalize(
        Proposal calldata proposal,
        ComplianceContext calldata compliance,
        bool safetyApproved,
        bytes32 safetyReasonCode,
        bytes32 safetyVetoHash,
        bytes32 decisionCode,
        string memory exactModelVersion,
        bytes32 pinnedModelId
    ) private returns (FacadeDecision memory decision) {
        bytes32 receiptHash = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                proposal.proposalHash,
                proposal.modelId,
                proposal.modelName,
                exactModelVersion,
                policyId,
                policyVersion,
                proposal.contextHash,
                proposal.evidenceCoverage,
                proposal.riskScore,
                safetyApproved,
                safetyReasonCode,
                safetyVetoHash,
                decisionCode,
                compliance.consentScope,
                compliance.piiCommitment,
                compliance.regulatoryTrailHash,
                pinnedModelId
            )
        );

        SealedReceipt memory receipt = SealedReceipt({
            proposalHash: proposal.proposalHash,
            modelId: proposal.modelId,
            modelName: proposal.modelName,
            modelVersion: exactModelVersion,
            policyId: policyId,
            policyVersion: policyVersion,
            contextHash: proposal.contextHash,
            evidenceCoverage: proposal.evidenceCoverage,
            riskScore: proposal.riskScore,
            safetyApproved: safetyApproved,
            safetyReasonCode: safetyReasonCode,
            safetyVetoHash: safetyVetoHash,
            decisionCode: decisionCode,
            receiptHash: receiptHash,
            consentScope: compliance.consentScope,
            piiCommitment: compliance.piiCommitment,
            regulatoryTrailHash: compliance.regulatoryTrailHash,
            pinnedModelId: pinnedModelId
        });

        if (decisionCode == ReasonCodes.APPROVED && safetyApproved) {
            _sealedReceiptExists[receiptHash] = true;
            _sealedReceipts[receiptHash] = receipt;
            lastTerminalState = ReasonCodes.APPROVED;
            lastFailureCause = bytes32(0);
            proposalTerminalState[proposal.proposalHash] = ReasonCodes.APPROVED;
            proposalFailureCause[proposal.proposalHash] = bytes32(0);
        } else {
            lastTerminalState = ReasonCodes.G_FAIL;
            lastFailureCause = decisionCode;
            proposalTerminalState[proposal.proposalHash] = ReasonCodes.G_FAIL;
            proposalFailureCause[proposal.proposalHash] = decisionCode;
            // forge-lint: disable-next-line(reentrancy-events)
            emit GateShortCircuited(ReasonCodes.G_FAIL, decisionCode, proposal.proposalHash, proposal.modelId);
        }

        // O evento AgiN1ReceiptSealed depende do resultado da avaliação fail-closed G1 -> G2 -> G3 -> G4.
        // forge-lint: disable-next-line(reentrancy-events)
        emit AgiN1ReceiptSealed(
            receiptHash,
            proposal.proposalHash,
            decisionCode,
            proposal.modelId,
            proposal.modelName,
            exactModelVersion,
            policyId,
            policyVersion,
            proposal.evidenceCoverage,
            proposal.riskScore,
            safetyReasonCode,
            safetyVetoHash,
            compliance.consentScope,
            compliance.piiCommitment,
            compliance.regulatoryTrailHash,
            pinnedModelId
        );

        return
            FacadeDecision({approved: decisionCode == ReasonCodes.APPROVED, reasonCode: decisionCode, receipt: receipt});
    }
}

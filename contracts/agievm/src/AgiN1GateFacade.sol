// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISafetyPlane} from "./ISafetyPlane.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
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

    uint16 public constant MAX_BPS = 10_000;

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
        bytes32 safetyVetoHash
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

    /// @notice Calcula o digest canônico separado por domínio vinculando todos os campos de segurança da proposta AGI-N1.
    function computeSigningDigest(Proposal calldata proposal) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                policyId,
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
    }

    /// @notice Executa o pipeline fail-closed G1 -> G2 -> G3 -> G4 sobre a proposta AGI-N1.
    function evaluateProposal(Proposal calldata proposal, bytes calldata signature)
        external
        returns (FacadeDecision memory decision)
    {
        // ---------------------------------------------------------------------
        // G1: Signatário autorizado, nonce monotônico, assinatura e ModelRegistry
        // ---------------------------------------------------------------------
        if (address(signatureVerifier).code.length == 0) {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        bytes32 signerKey = computeSignerKey(proposal.signatureScheme, proposal.pubkey);
        if (!authorizedSigners[signerKey]) {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER, "");
        }
        if (proposal.nonce <= lastNonce[signerKey]) {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_REPLAY_NONCE, "");
        }

        bytes32 digest = computeSigningDigest(proposal);
        try signatureVerifier.verify(digest, signature, proposal.pubkey, proposal.signatureScheme) returns (
            bool validSig, bytes32 verifyReason
        ) {
            if (!validSig) {
                bytes32 failCode = verifyReason == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
                    ? ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME
                    : ReasonCodes.REJECTED_INVALID_SIGNATURE;
                return _finalize(proposal, false, bytes32(0), bytes32(0), failCode, "");
            }
        } catch {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        lastNonce[signerKey] = proposal.nonce;

        if (bytes(proposal.modelName).length == 0 || !_isValidExactVersion(proposal.modelVersion)) {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INVALID_SIGNATURE, "");
        }

        if (address(modelRegistry).code.length == 0) {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        address resolvedModelAddr;
        try modelRegistry.resolve(proposal.modelId) returns (address modelAddr) {
            if (modelAddr == address(0)) {
                return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_UNKNOWN_MODEL, "");
            }
            resolvedModelAddr = modelAddr;
        } catch {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        try modelRegistry.getVersionRecord(proposal.modelName, proposal.modelVersion) returns (
            ModelRegistry.VersionRecord memory versionRecord
        ) {
            if (versionRecord.registered) {
                try modelRegistry.computeModelId(proposal.modelName, proposal.modelVersion) returns (
                    bytes32 expectedModelId
                ) {
                    if (expectedModelId != proposal.modelId) {
                        return
                            _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_UNKNOWN_MODEL, "");
                    }
                } catch {
                    return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, "");
                }

                try modelRegistry.resolveVersion(proposal.modelName, proposal.modelVersion) returns (
                    address versionAddr, string memory resolvedVersion, bool
                ) {
                    if (
                        versionAddr == address(0) || versionAddr != resolvedModelAddr
                            || keccak256(bytes(resolvedVersion)) != keccak256(bytes(proposal.modelVersion))
                    ) {
                        return _finalize(
                            proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_UNKNOWN_MODEL, ""
                        );
                    }
                } catch {
                    return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, "");
                }
            }
        } catch {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, "");
        }

        string memory exactVersion = proposal.modelVersion;

        // ---------------------------------------------------------------------
        // G2: Avaliação fail-closed no SafetyPlane (veto assinado irreversível)
        // ---------------------------------------------------------------------
        if (address(safetyPlane).code.length == 0) {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, exactVersion);
        }

        bool safetyAllowed = false;
        bytes32 safetyReason = bytes32(0);
        try safetyPlane.isActionAllowed(proposal.proposalHash, proposal.modelId) returns (
            bool allowed, bytes32 reasonCode
        ) {
            safetyAllowed = allowed;
            safetyReason = reasonCode;
        } catch {
            return _finalize(proposal, false, bytes32(0), bytes32(0), ReasonCodes.REJECTED_INDETERMINATE, exactVersion);
        }

        if (!safetyAllowed) {
            bytes32 vetoHash = _readSignedVetoHash(proposal.proposalHash, safetyReason);
            bytes32 decisionCode = safetyReason == bytes32(0) ? ReasonCodes.REJECTED_SAFETY_PLANE : safetyReason;
            return _finalize(proposal, false, decisionCode, vetoHash, decisionCode, exactVersion);
        }

        // ---------------------------------------------------------------------
        // G3: Política de risco e allowlist de ações de escrita
        // ---------------------------------------------------------------------
        if (proposal.riskScore > maxRiskScore) {
            return
                _finalize(proposal, true, safetyReason, bytes32(0), ReasonCodes.REJECTED_POLICY_VIOLATION, exactVersion);
        }
        if (proposal.isWriteAction && !allowedWriteActions[proposal.actionType]) {
            return
                _finalize(proposal, true, safetyReason, bytes32(0), ReasonCodes.REJECTED_POLICY_VIOLATION, exactVersion);
        }

        // ---------------------------------------------------------------------
        // G4: Evidências obrigatórias e cobertura mínima
        // ---------------------------------------------------------------------
        if (
            proposal.evidenceRefs.length == 0 || proposal.evidenceRefs.length < minEvidenceRefs
                || proposal.evidenceCoverage < minEvidenceCoverage
        ) {
            return _finalize(
                proposal, true, safetyReason, bytes32(0), ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE, exactVersion
            );
        }

        // ---------------------------------------------------------------------
        // Aprovado após aprovação integral de G1 -> G2 -> G3 -> G4
        // ---------------------------------------------------------------------
        return _finalize(proposal, true, safetyReason, bytes32(0), ReasonCodes.APPROVED, exactVersion);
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
        bool safetyApproved,
        bytes32 safetyReasonCode,
        bytes32 safetyVetoHash,
        bytes32 decisionCode,
        string memory exactModelVersion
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
                decisionCode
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
            receiptHash: receiptHash
        });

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
            safetyVetoHash
        );

        return
            FacadeDecision({approved: decisionCode == ReasonCodes.APPROVED, reasonCode: decisionCode, receipt: receipt});
    }
}

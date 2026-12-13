// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "@agievm/WormGraphReceiptAnchor.sol";
import {
    AgiN1ReasonCodes,
    HumanDecisionRecord,
    IAgiN1SafetyPlaneCompliance,
    SealedReceipt
} from "@agi-n1/AgiN1Types.sol";

/// @title WormGraphN1Anchor
/// @notice Camada de ancoragem episódica N1 sobre o `WormGraphReceiptAnchor` canônico da AGIEVM.
/// @dev Compõe `WormGraphReceiptAnchor` sem duplicá-lo, garantindo que:
///      1) Apenas recibos N1 aprovados (`APPROVED` e `safety_plane_decision.approved == true`)
///         com `pinned_model_id != 0` e `consent_scope` não revogado podem ser ancorados;
///      2) Episódios `HumanDecision` só podem ser registrados para recibos previamente ancorados
///         e aprovados, mediante assinatura verificável de um atendente humano via `ISignatureVerifier`;
///      3) O copiloto nunca possui autoridade sobre o efeito final.
contract WormGraphN1Anchor {
    error Unauthorized();
    error ZeroAddress();
    error ReceiptNotApproved();
    error InvalidReceiptMetadata();
    error ConsentScopeRevokedOrInactive(bytes32 consentScope);
    error ProposalNotAnchored(bytes32 receiptHash);
    error HumanDecisionAlreadyRecorded(bytes32 receiptHash);
    error InvalidAttendantSignature();
    error InvalidDecisionKind();

    struct N1AnchoredProposal {
        bytes32 receiptHash;
        bytes32 modelId;
        string modelVersion;
        bytes32 consentScope;
        bytes32 piiCommitment;
        bytes32 regulatoryTrailHash;
        bytes32 contextHash;
        uint64 sequence;
        bytes32 parentHash;
        bytes32 mmrRoot;
        bool anchored;
    }

    event N1ProposalAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed modelId,
        bytes32 indexed consentScope,
        bytes32 piiCommitment,
        bytes32 regulatoryTrailHash,
        uint64 sequence,
        bytes32 mmrRoot
    );

    event HumanDecisionAnchored(
        bytes32 indexed decisionHash,
        bytes32 indexed receiptHash,
        address indexed attendant,
        bytes32 decisionKind,
        bytes32 finalActionHash,
        uint32 handleTimeMs,
        uint64 sequence,
        bytes32 mmrRoot
    );

    address public immutable admin;
    WormGraphReceiptAnchor public immutable receiptAnchor;
    ISignatureVerifier public immutable signatureVerifier;
    IAgiN1SafetyPlaneCompliance public immutable safetyPlane;

    mapping(bytes32 => N1AnchoredProposal) private _proposals;
    mapping(bytes32 => HumanDecisionRecord) private _humanDecisions;
    mapping(bytes32 => bool) public hasHumanDecision;

    constructor(
        WormGraphReceiptAnchor receiptAnchor_,
        ISignatureVerifier signatureVerifier_,
        IAgiN1SafetyPlaneCompliance safetyPlane_
    ) {
        if (
            address(receiptAnchor_) == address(0) || address(signatureVerifier_) == address(0)
                || address(safetyPlane_) == address(0)
        ) {
            revert ZeroAddress();
        }
        admin = msg.sender;
        receiptAnchor = receiptAnchor_;
        signatureVerifier = signatureVerifier_;
        safetyPlane = safetyPlane_;
    }

    /// @notice Ancora um `SealedReceipt` N1 aprovado na MMR do `WormGraphReceiptAnchor`.
    /// @dev Rejeita em modo fail-closed qualquer recibo vetado, sem versão fixada ou com consentimento revogado.
    function anchorProposalReceipt(SealedReceipt calldata receipt, bytes32 chatSeed)
        external
        returns (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot)
    {
        if (
            receipt.decision_code != AgiN1ReasonCodes.APPROVED
                || !receipt.safety_plane_decision.approved
        ) {
            revert ReceiptNotApproved();
        }
        if (
            receipt.receipt_hash == bytes32(0) || receipt.pinned_model_id == bytes32(0)
                || bytes(receipt.model_version).length == 0 || receipt.pii_commitment == bytes32(0)
                || receipt.regulatory_trail_hash == bytes32(0)
        ) {
            revert InvalidReceiptMetadata();
        }
        if (
            receipt.consent_scope != bytes32(0)
                && !safetyPlane.isConsentScopeActive(receipt.consent_scope)
        ) {
            revert ConsentScopeRevokedOrInactive(receipt.consent_scope);
        }

        (sequence, parentHash, mmrRoot) =
            receiptAnchor.anchorReceipt(receipt.receipt_hash, receipt.pinned_model_id, chatSeed);

        _proposals[receipt.receipt_hash] = N1AnchoredProposal({
            receiptHash: receipt.receipt_hash,
            modelId: receipt.pinned_model_id,
            modelVersion: receipt.model_version,
            consentScope: receipt.consent_scope,
            piiCommitment: receipt.pii_commitment,
            regulatoryTrailHash: receipt.regulatory_trail_hash,
            contextHash: receipt.context_hash,
            sequence: sequence,
            parentHash: parentHash,
            mmrRoot: mmrRoot,
            anchored: true
        });

        // forge-lint: disable-next-line(reentrancy-events)
        emit N1ProposalAnchored(
            receipt.receipt_hash,
            receipt.pinned_model_id,
            receipt.consent_scope,
            receipt.pii_commitment,
            receipt.regulatory_trail_hash,
            sequence,
            mmrRoot
        );
    }

    /// @notice Calcula o digest canônico que o atendente humano deve assinar para emitir `HumanDecision`.
    function computeHumanDecisionDigest(
        bytes32 receiptHash,
        address attendant,
        bytes32 decisionKind,
        bytes32 finalActionHash,
        uint32 handleTimeMs
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "AGI_N1_HUMAN_DECISION",
                block.chainid,
                address(this),
                receiptHash,
                attendant,
                decisionKind,
                finalActionHash,
                handleTimeMs
            )
        );
    }

    /// @notice Registra e ancora uma decisão humana (`HumanDecision`) sobre uma proposta N1 aprovada.
    /// @dev Garante que propostas vetadas (PII proibido ou consentimento revogado) nunca geram `HumanDecision`.
    function recordHumanDecision(
        bytes32 receiptHash,
        address attendant,
        bytes32 decisionKind,
        bytes32 finalActionHash,
        uint32 handleTimeMs,
        bytes calldata attendantSignature
    ) external returns (HumanDecisionRecord memory record) {
        if (attendant == address(0)) revert ZeroAddress();
        if (decisionKind == bytes32(0) || finalActionHash == bytes32(0)) {
            revert InvalidDecisionKind();
        }

        N1AnchoredProposal storage proposal = _proposals[receiptHash];
        if (!proposal.anchored) {
            revert ProposalNotAnchored(receiptHash);
        }
        if (hasHumanDecision[receiptHash]) {
            revert HumanDecisionAlreadyRecorded(receiptHash);
        }
        if (
            proposal.consentScope != bytes32(0)
                && !safetyPlane.isConsentScopeActive(proposal.consentScope)
        ) {
            revert ConsentScopeRevokedOrInactive(proposal.consentScope);
        }

        bytes32 decisionHash = computeHumanDecisionDigest(
            receiptHash, attendant, decisionKind, finalActionHash, handleTimeMs
        );
        (bool validSig, bytes32 sigReason) = signatureVerifier.verify(
            decisionHash,
            attendantSignature,
            abi.encodePacked(attendant),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        if (!validSig || sigReason != ReasonCodes.APPROVED) {
            revert InvalidAttendantSignature();
        }

        hasHumanDecision[receiptHash] = true;

        (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot) =
            receiptAnchor.anchorReceipt(decisionHash, proposal.modelId, finalActionHash);
        // Garante que o encadeamento MMR preservou a raiz anterior do recibo.
        if (parentHash == bytes32(0)) {
            revert ProposalNotAnchored(receiptHash);
        }

        record = HumanDecisionRecord({
            decision_hash: decisionHash,
            receipt_hash: receiptHash,
            attendant: attendant,
            decision_kind: decisionKind,
            final_action_hash: finalActionHash,
            handle_time_ms: handleTimeMs,
            sequence: sequence,
            mmr_root: mmrRoot
        });

        _humanDecisions[receiptHash] = record;

        // forge-lint: disable-next-line(reentrancy-events)
        emit HumanDecisionAnchored(
            decisionHash,
            receiptHash,
            attendant,
            decisionKind,
            finalActionHash,
            handleTimeMs,
            sequence,
            mmrRoot
        );
    }

    function getAnchoredProposal(bytes32 receiptHash)
        external
        view
        returns (N1AnchoredProposal memory)
    {
        return _proposals[receiptHash];
    }

    function getHumanDecision(bytes32 receiptHash)
        external
        view
        returns (HumanDecisionRecord memory)
    {
        return _humanDecisions[receiptHash];
    }
}

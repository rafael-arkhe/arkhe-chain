// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {ISafetyPlane} from "@agievm/ISafetyPlane.sol";
import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {IWormGraphN1Anchor} from "@agievm/IWormGraphN1Anchor.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "@agievm/WormGraphReceiptAnchor.sol";
import {HumanDecisionRecord} from "@agi-n1/AgiN1Types.sol";

/// @title WormGraphN1Anchor
/// @notice Camada de ancoragem episódica N1 sobre o `WormGraphReceiptAnchor` canônico da AGIEVM.
/// @dev Compõe `WormGraphReceiptAnchor` sem duplicá-lo, garantindo que:
///      1) Apenas o `AgiN1GateFacade` autorizado (`onlyGate`) pode ancorar recibos N1 aprovados
///         (`APPROVED` e `safetyApproved == true`) e selados on-chain pelo `AgiN1GateFacade`, com
///         `pinnedModelId != 0`, `consentScope` válido (respeitando `strictConsentRegistry`) e fora
///         de `prohibitedPiiScopes`;
///      2) Episódios `HumanDecision` só podem ser registrados por atendentes humanos autorizados
///         (`authorizedAttendants`) para recibos previamente ancorados e aprovados, com `consentScope`
///         em conformidade e assinatura verificável via `ISignatureVerifier`;
///      3) O copiloto nunca possui autoridade sobre o efeito final.
contract WormGraphN1Anchor is IWormGraphN1Anchor {
    error Unauthorized();
    error UnauthorizedAttendant(address attendant);
    error ZeroAddress();
    error ReceiptNotApproved();
    error ReceiptNotSealedByGate(bytes32 receiptHash);
    error ReceiptMetadataMismatch(bytes32 receiptHash);
    error InvalidReceiptMetadata();
    error ConsentScopeRevokedOrInactive(bytes32 consentScope);
    error ProhibitedPiiScope(bytes32 consentScope);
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

    event AuthorizedAttendantUpdated(address indexed attendant, bool allowed);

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
    AgiN1GateFacade public immutable gateFacade;
    WormGraphReceiptAnchor public immutable receiptAnchor;
    ISignatureVerifier public immutable signatureVerifier;
    ISafetyPlane public immutable safetyPlane;

    mapping(address => bool) public authorizedAttendants;
    mapping(bytes32 => N1AnchoredProposal) private _proposals;
    mapping(bytes32 => HumanDecisionRecord) private _humanDecisions;
    mapping(bytes32 => bool) public hasHumanDecision;

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyGate() {
        if (msg.sender != address(gateFacade)) revert Unauthorized();
        _;
    }

    constructor(
        WormGraphReceiptAnchor receiptAnchor_,
        ISignatureVerifier signatureVerifier_,
        ISafetyPlane safetyPlane_,
        AgiN1GateFacade gateFacade_
    ) {
        if (
            address(receiptAnchor_) == address(0) || address(signatureVerifier_) == address(0)
                || address(safetyPlane_) == address(0) || address(gateFacade_) == address(0)
        ) {
            revert ZeroAddress();
        }
        admin = msg.sender;
        gateFacade = gateFacade_;
        receiptAnchor = receiptAnchor_;
        signatureVerifier = signatureVerifier_;
        safetyPlane = safetyPlane_;
    }

    /// @notice Autoriza ou revoga um atendente humano na lista de permissão para `recordHumanDecision`.
    function setAuthorizedAttendant(address attendant, bool allowed) external onlyAdmin {
        if (attendant == address(0)) revert ZeroAddress();
        authorizedAttendants[attendant] = allowed;
        emit AuthorizedAttendantUpdated(attendant, allowed);
    }

    /// @inheritdoc IWormGraphN1Anchor
    /// @dev Restrito ao `AgiN1GateFacade` autorizado (`onlyGate`). Exige recibo selado on-chain no gate sem
    ///      divergência de metadados e rejeita em modo fail-closed qualquer recibo vetado, sem versão fixada,
    ///      com escopo proibido para PII ou com consentimento ausente/inativo.
    function anchorProposalReceipt(AgiN1GateFacade.SealedReceipt calldata receipt, bytes32 chatSeed)
        external
        override
        onlyGate
        returns (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot)
    {
        if (receipt.decisionCode != ReasonCodes.APPROVED || !receipt.safetyApproved) {
            revert ReceiptNotApproved();
        }
        if (!gateFacade.isReceiptSealed(receipt.receiptHash)) {
            revert ReceiptNotSealedByGate(receipt.receiptHash);
        }

        AgiN1GateFacade.SealedReceipt memory sealedReceipt = gateFacade.getSealedReceipt(receipt.receiptHash);
        if (sealedReceipt.decisionCode != ReasonCodes.APPROVED || !sealedReceipt.safetyApproved) {
            revert ReceiptNotApproved();
        }
        if (keccak256(abi.encode(receipt)) != keccak256(abi.encode(sealedReceipt))) {
            revert ReceiptMetadataMismatch(receipt.receiptHash);
        }
        if (
            sealedReceipt.receiptHash == bytes32(0) || sealedReceipt.pinnedModelId == bytes32(0)
                || bytes(sealedReceipt.modelVersion).length == 0 || sealedReceipt.piiCommitment == bytes32(0)
                || sealedReceipt.regulatoryTrailHash == bytes32(0)
        ) {
            revert InvalidReceiptMetadata();
        }
        _validateConsentScope(sealedReceipt.consentScope);

        (sequence, parentHash, mmrRoot) =
            receiptAnchor.anchorReceipt(sealedReceipt.receiptHash, sealedReceipt.pinnedModelId, chatSeed);

        _proposals[sealedReceipt.receiptHash] = N1AnchoredProposal({
            receiptHash: sealedReceipt.receiptHash,
            modelId: sealedReceipt.pinnedModelId,
            modelVersion: sealedReceipt.modelVersion,
            consentScope: sealedReceipt.consentScope,
            piiCommitment: sealedReceipt.piiCommitment,
            regulatoryTrailHash: sealedReceipt.regulatoryTrailHash,
            contextHash: sealedReceipt.contextHash,
            sequence: sequence,
            parentHash: parentHash,
            mmrRoot: mmrRoot,
            anchored: true
        });

        // forge-lint: disable-next-line(reentrancy-events)
        emit N1ProposalAnchored(
            sealedReceipt.receiptHash,
            sealedReceipt.pinnedModelId,
            sealedReceipt.consentScope,
            sealedReceipt.piiCommitment,
            sealedReceipt.regulatoryTrailHash,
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
    /// @dev Exige atendente humano registrado em `authorizedAttendants` e garante que propostas vetadas
    ///      (PII proibido ou consentimento revogado) nunca geram `HumanDecision`.
    function recordHumanDecision(
        bytes32 receiptHash,
        address attendant,
        bytes32 decisionKind,
        bytes32 finalActionHash,
        uint32 handleTimeMs,
        bytes calldata attendantSignature
    ) external returns (HumanDecisionRecord memory record) {
        if (attendant == address(0)) revert ZeroAddress();
        if (!authorizedAttendants[attendant]) revert UnauthorizedAttendant(attendant);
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
        _validateConsentScope(proposal.consentScope);

        bytes32 decisionHash =
            computeHumanDecisionDigest(receiptHash, attendant, decisionKind, finalActionHash, handleTimeMs);
        (bool validSig, bytes32 sigReason) = signatureVerifier.verify(
            decisionHash, attendantSignature, abi.encodePacked(attendant), ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            decisionHash, receiptHash, attendant, decisionKind, finalActionHash, handleTimeMs, sequence, mmrRoot
        );
    }

    function getAnchoredProposal(bytes32 receiptHash) external view returns (N1AnchoredProposal memory) {
        return _proposals[receiptHash];
    }

    function getHumanDecision(bytes32 receiptHash) external view returns (HumanDecisionRecord memory) {
        return _humanDecisions[receiptHash];
    }

    function _validateConsentScope(bytes32 consentScope) private view {
        if (safetyPlane.prohibitedPiiScopes(consentScope)) {
            revert ProhibitedPiiScope(consentScope);
        }
        if (consentScope == bytes32(0)) {
            if (safetyPlane.strictConsentRegistry()) {
                revert ConsentScopeRevokedOrInactive(consentScope);
            }
            return;
        }
        if (!safetyPlane.isConsentScopeActive(consentScope)) {
            revert ConsentScopeRevokedOrInactive(consentScope);
        }
    }
}

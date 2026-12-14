// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "@agievm/WormGraphReceiptAnchor.sol";
import {
    HumanDecisionInput,
    HumanDecisionType,
    IN1EpisodeAnchor,
    N1EpisodeRecord,
    N1HumanDecisionRecord
} from "./AgiN1Types.sol";

/// @title N1EpisodeAnchor
/// @notice Extensão de ancoragem episódica da AGI-N1 (Estágio 1) sobre o `WormGraphReceiptAnchor` canônico.
/// @dev Compõe `WormGraphReceiptAnchor` sem duplicar a árvore MMR, vinculando o hash da proposta N1,
///      o `consent_scope` e a decisão humana assinada (`HumanDecision`) verificada via `ISignatureVerifier`.
///      Dados pessoais brutos nunca entram on-chain: apenas hashes e metadados de conformidade são ancorados.
contract N1EpisodeAnchor is IN1EpisodeAnchor {
    error Unauthorized();
    error ZeroAddress();
    error InvalidReceiptHash();
    error InvalidProposalHash();
    error InvalidOperatorIdHash();
    error InvalidHumanDecisionSignature();
    error EpisodeNotFinalized(bytes32 receiptHash);
    error SequenceNotFinalized(uint64 sequence);

    event AuthorizedRelayerUpdated(address indexed relayer, bool allowed);
    event N1EpisodeAnchored(
        uint64 indexed sequence,
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 parentHash,
        bytes32 modelId,
        bytes32 chatSeed,
        bytes32 mmrRoot,
        bytes32 consentScope,
        uint64 blockNumber
    );
    event HumanDecisionRecorded(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        HumanDecisionType decisionType,
        bytes32 indexed operatorIdHash,
        bytes32 rationaleHash,
        uint64 decidedAt
    );

    address public immutable admin;
    WormGraphReceiptAnchor public immutable wormGraphAnchor;
    ISignatureVerifier public immutable signatureVerifier;

    mapping(address => bool) public authorizedRelayers;
    mapping(uint64 => N1EpisodeRecord) private _episodesBySequence;
    mapping(bytes32 => uint64) public sequenceByReceiptHash;
    mapping(bytes32 => uint64) public sequenceByProposalHash;

    constructor(WormGraphReceiptAnchor wormGraphAnchor_, ISignatureVerifier signatureVerifier_) {
        if (address(wormGraphAnchor_) == address(0) || address(signatureVerifier_) == address(0)) {
            revert ZeroAddress();
        }
        admin = msg.sender;
        wormGraphAnchor = wormGraphAnchor_;
        signatureVerifier = signatureVerifier_;
        authorizedRelayers[msg.sender] = true;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyAuthorized() {
        if (!authorizedRelayers[msg.sender]) revert Unauthorized();
        _;
    }

    /// @notice Autoriza ou revoga um relayer/gate para ancorar episódios N1.
    function setAuthorizedRelayer(address relayer, bool allowed) external onlyAdmin {
        if (relayer == address(0)) revert ZeroAddress();
        authorizedRelayers[relayer] = allowed;
        emit AuthorizedRelayerUpdated(relayer, allowed);
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `HumanDecision`.
    function computeHumanDecisionDigest(
        bytes32 receiptHash,
        bytes32 proposalHash,
        HumanDecisionType decisionType,
        bytes32 operatorIdHash,
        bytes32 rationaleHash,
        bytes32 consentScope,
        uint64 decidedAt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                "AGI_N1_HUMAN_DECISION",
                block.chainid,
                address(this),
                receiptHash,
                proposalHash,
                uint8(decisionType),
                operatorIdHash,
                rationaleHash,
                consentScope,
                decidedAt
            )
        );
    }

    /// @inheritdoc IN1EpisodeAnchor
    /// @dev Requer que este contrato esteja vinculado como `actionGate` no `WormGraphReceiptAnchor`.
    function anchorN1Episode(
        bytes32 receiptHash,
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 chatSeed,
        bytes32 consentScope,
        HumanDecisionInput calldata humanDecision
    ) external override onlyAuthorized returns (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot) {
        if (receiptHash == bytes32(0)) revert InvalidReceiptHash();
        if (proposalHash == bytes32(0)) revert InvalidProposalHash();
        if (humanDecision.operator_id_hash == bytes32(0)) revert InvalidOperatorIdHash();

        bytes32 decisionDigest = computeHumanDecisionDigest(
            receiptHash,
            proposalHash,
            humanDecision.decision_type,
            humanDecision.operator_id_hash,
            humanDecision.rationale_hash,
            consentScope,
            humanDecision.decided_at
        );

        (bool validSig, bytes32 reasonCode) = signatureVerifier.verify(
            decisionDigest,
            humanDecision.signature,
            humanDecision.operator_pubkey,
            humanDecision.signature_scheme
        );
        if (!validSig || reasonCode != ReasonCodes.APPROVED) {
            revert InvalidHumanDecisionSignature();
        }

        (sequence, parentHash, mmrRoot) =
            wormGraphAnchor.anchorReceipt(receiptHash, modelId, chatSeed);

        uint64 anchoredBlock = uint64(block.number);

        N1HumanDecisionRecord memory decisionRecord = N1HumanDecisionRecord({
            proposal_hash: proposalHash,
            receipt_hash: receiptHash,
            decision_type: humanDecision.decision_type,
            operator_id_hash: humanDecision.operator_id_hash,
            rationale_hash: humanDecision.rationale_hash,
            consent_scope: consentScope,
            decided_at: humanDecision.decided_at,
            signature: humanDecision.signature,
            finalized: true
        });

        _episodesBySequence[sequence] = N1EpisodeRecord({
            sequence: sequence,
            receipt_hash: receiptHash,
            proposal_hash: proposalHash,
            parent_hash: parentHash,
            model_id: modelId,
            chat_seed: chatSeed,
            mmr_root: mmrRoot,
            consent_scope: consentScope,
            block_number: anchoredBlock,
            finalized: true,
            human_decision: decisionRecord
        });

        sequenceByReceiptHash[receiptHash] = sequence;
        sequenceByProposalHash[proposalHash] = sequence;

        // WormGraphReceiptAnchor e ISignatureVerifier são contratos de confiança sem callbacks externos.
        // forge-lint: disable-next-line(reentrancy-events)
        emit N1EpisodeAnchored(
            sequence,
            receiptHash,
            proposalHash,
            parentHash,
            modelId,
            chatSeed,
            mmrRoot,
            consentScope,
            anchoredBlock
        );
        // forge-lint: disable-next-line(reentrancy-events)
        emit HumanDecisionRecorded(
            receiptHash,
            proposalHash,
            humanDecision.decision_type,
            humanDecision.operator_id_hash,
            humanDecision.rationale_hash,
            humanDecision.decided_at
        );
    }

    /// @inheritdoc IN1EpisodeAnchor
    function isEpisodeFinalized(bytes32 receiptHash) public view override returns (bool) {
        uint64 seq = sequenceByReceiptHash[receiptHash];
        if (seq == 0) {
            return false;
        }
        N1EpisodeRecord storage rec = _episodesBySequence[seq];
        return rec.finalized && rec.human_decision.finalized && rec.mmr_root != bytes32(0);
    }

    /// @inheritdoc IN1EpisodeAnchor
    function verifyFinalizedEpisode(bytes32 receiptHash)
        external
        view
        override
        returns (
            bool finalized,
            bytes32 mmrRoot,
            bytes32 proposalHash,
            HumanDecisionType decisionType
        )
    {
        if (!isEpisodeFinalized(receiptHash)) {
            return (false, bytes32(0), bytes32(0), HumanDecisionType.REJECT);
        }
        N1EpisodeRecord storage rec = _episodesBySequence[sequenceByReceiptHash[receiptHash]];
        return (true, rec.mmr_root, rec.proposal_hash, rec.human_decision.decision_type);
    }

    /// @notice Retorna um episódio N1 finalizado por sequência; reverte fail-closed se não finalizado.
    function getFinalizedEpisode(uint64 sequence) external view returns (N1EpisodeRecord memory) {
        N1EpisodeRecord storage rec = _episodesBySequence[sequence];
        if (!rec.finalized || rec.mmr_root == bytes32(0)) {
            revert SequenceNotFinalized(sequence);
        }
        return rec;
    }

    /// @notice Retorna um episódio N1 finalizado por `receiptHash`; reverte fail-closed se não finalizado.
    function getFinalizedEpisodeByReceipt(bytes32 receiptHash)
        external
        view
        returns (N1EpisodeRecord memory)
    {
        if (!isEpisodeFinalized(receiptHash)) {
            revert EpisodeNotFinalized(receiptHash);
        }
        return _episodesBySequence[sequenceByReceiptHash[receiptHash]];
    }
}

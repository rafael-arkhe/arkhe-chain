// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @notice Episódio `HumanDecision` ancorado no WormGraph N1 sob autoridade exclusiva do atendente humano.
struct HumanDecisionRecord {
    bytes32 decision_hash;
    bytes32 receipt_hash;
    address attendant;
    bytes32 decision_kind;
    bytes32 final_action_hash;
    uint32 handle_time_ms;
    uint64 sequence;
    bytes32 mmr_root;
}

/// @notice Classificação canônica da decisão humana no atendimento assistido AGI-N1 (Estágio 1).
enum HumanDecisionType {
    APPROVE,
    EDIT_AND_APPROVE,
    ESCALATE,
    REJECT
}

/// @notice Entrada assinada para registro de decisão humana vinculada a uma proposta N1.
/// @dev Contém exclusivamente hashes e metadados (nunca dados pessoais brutos on-chain).
struct HumanDecisionInput {
    HumanDecisionType decision_type;
    bytes32 operator_id_hash;
    bytes32 rationale_hash;
    uint64 decided_at;
    bytes operator_pubkey;
    bytes32 signature_scheme;
    bytes signature;
}

/// @notice Registro on-chain imutável de decisão humana vinculada a um episódio N1 (N1EpisodeAnchor).
struct N1HumanDecisionRecord {
    bytes32 proposal_hash;
    bytes32 receipt_hash;
    HumanDecisionType decision_type;
    bytes32 operator_id_hash;
    bytes32 rationale_hash;
    bytes32 consent_scope;
    uint64 decided_at;
    bytes signature;
    bool finalized;
}

/// @notice Episódio N1 ancorado em MMR via WormGraphReceiptAnchor com finalização on-chain.
struct N1EpisodeRecord {
    uint64 sequence;
    bytes32 receipt_hash;
    bytes32 proposal_hash;
    bytes32 parent_hash;
    bytes32 model_id;
    bytes32 chat_seed;
    bytes32 mmr_root;
    bytes32 consent_scope;
    uint64 block_number;
    bool finalized;
    N1HumanDecisionRecord human_decision;
}

/// @title IN1EpisodeAnchor
/// @notice Interface de ancoragem e verificação fail-closed de episódios N1 finalizados on-chain.
interface IN1EpisodeAnchor {
    function anchorN1Episode(
        bytes32 receiptHash,
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 chatSeed,
        bytes32 consentScope,
        HumanDecisionInput calldata humanDecision
    ) external returns (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot);

    function isEpisodeFinalized(bytes32 receiptHash) external view returns (bool);

    function verifyFinalizedEpisode(bytes32 receiptHash)
        external
        view
        returns (bool finalized, bytes32 mmrRoot, bytes32 proposalHash, HumanDecisionType decisionType);
}

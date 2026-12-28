"""Assurance Independente Fail-Closed — `AGIValidationGate` & Replicação Externa (Fase F6).

Define o contrato canônico `arkhe.f6.independent-assurance.v1`, acoplado
diretamente aos contratos F1 (`experiment_contract.py`), F2
(`agi_eval_protocol.py`), F3 (`cognitive_candidate_pipeline.py`), F4
(`viability_observatory.py`) e F5 (`operational_governance.py`), em
alinhamento com `docs/AGI-OBSERVATORY-F0-BASELINE.md` (§6–§10, `F0-I01..F0-I10`):

- Constrói e verifica `AssuranceEvidenceBundle` reproduzível por terceiros com
  digest SHA-256 determinístico (separador de domínio) encadeando toda a trilha
  F1–F5;
- Aplica invalidação transitiva (`F0-I06`): qualquer mudança de hash em modelo,
  código, prompt, dataset, ambiente ou dependência invalida o pacote e bloqueia
  o gate imediatamente;
- Exige atestações assinadas em Ed25519 por avaliadores externos/terceiros com
  TCB isolado e separação estrita do autor, gerador, candidato, executor e
  avaliador interno (zero autoaprovação circular `F0-I04`);
- Suporta replicação cega independente (`BlindReplicationAttestation`) e gera
  relatório explícito de divergências (`DivergenceReport`);
- Aplica regra epistêmica estrita (`F0-I02`, `F0-I08`, `F0-I09`, `F0-I10`):
  proíbe `forecast` como evidência, bloqueia `regime shift` não recalibrado ou
  pendências `RECONCILIATION_REQUIRED` no `Effect Ledger`, e retorna fail-closed
  `NOT_DEMONSTRATED`, `INCONCLUSIVE` ou `FAILED` na ausência de demonstração
  empírica externa completa (`global_agi_validated = False`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import re
import time
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from arkhe_runtime.aaca_db_arch_contracts import (
        DbAsiAssessmentBundle,
        DbAsiEngineProtocol,
    )
    from arkhe_runtime.aaca_db_recovery_contracts import (
        IndependentV6VerifierProtocol,
        RecoveryDeterminismReport,
    )
    from arkhe_runtime.aaca_est001_contracts import (
        ClaimClass,
        EstablishmentEvaluatorProtocol,
        EstAdvTestRecord,
        EstTraceabilityMatrix,
    )
    from arkhe_runtime.aaca_est001_metrics_contracts import (
        Est001EvidenceManifest,
        Est001MetricsSnapshot,
    )
    from arkhe_runtime.model_foundry_assurance import (
        ModelPassport,
        VectorVEvaluationInput,
    )
    from arkhe_runtime.model_foundry_growth import (
        GrowthCertificate,
        TransformationContract,
    )
    from arkhe_runtime.softspace2_governance import (
        EvidenceArtifact,
        EvidenceState,
        M7GateDecision,
        M7GovernanceGate,
        ManifestSignatureMetadata,
        RetrievedMemoryRecord,
    )

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arkhe_runtime.aaca_est001_adversarial_contracts import (
    Ev14AdversarialReceipt,
    verify_ev14_adversarial_receipt,
)
from arkhe_runtime.agi_eval_protocol import (
    ARCH_G2_NEGATIVE_BOUNDARY_DOMAIN as ARCH_G2_NEGATIVE_BOUNDARY_DOMAIN,
)
from arkhe_runtime.agi_eval_protocol import (
    ARCH_G2_S5_CASES_DOMAIN as ARCH_G2_S5_CASES_DOMAIN,
)
from arkhe_runtime.agi_eval_protocol import (
    ARCH_G2_S5_PERMUTATION_DOMAIN as ARCH_G2_S5_PERMUTATION_DOMAIN,
)
from arkhe_runtime.agi_eval_protocol import (
    BatteryVerdict,
    BudgetUsage,
    NegativeBoundaryCase,
    ProtocolVerdictStatus,
    S5PermutationVerdict,
)
from arkhe_runtime.agi_eval_protocol import (
    S5PermutationStatus as S5PermutationStatus,
)
from arkhe_runtime.arch_expressivity_bench import (
    ALLOWED_EXPRESSIVITY_CLASSES as ALLOWED_EXPRESSIVITY_CLASSES,
)
from arkhe_runtime.arch_expressivity_bench import (
    ALLOWED_PERMUTATION_DECLARED_STATUSES as ALLOWED_PERMUTATION_DECLARED_STATUSES,
)
from arkhe_runtime.arch_expressivity_bench import (
    EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE as EXPRESSIVITY_CLASS_HYBRID_EXPLICIT_STATE,
)
from arkhe_runtime.arch_expressivity_bench import (
    EXPRESSIVITY_CLASS_NC1 as EXPRESSIVITY_CLASS_NC1,
)
from arkhe_runtime.arch_expressivity_bench import (
    EXPRESSIVITY_CLASS_TC0 as EXPRESSIVITY_CLASS_TC0,
)
from arkhe_runtime.arch_expressivity_bench import (
    EXPRESSIVITY_CLASS_TC0_SSM_LINEAR as EXPRESSIVITY_CLASS_TC0_SSM_LINEAR,
)
from arkhe_runtime.arch_expressivity_bench import (
    PERMUTATION_STATUS_IN_CLASS as PERMUTATION_STATUS_IN_CLASS,
)
from arkhe_runtime.arch_expressivity_bench import (
    PERMUTATION_STATUS_OUT_OF_CLASS as PERMUTATION_STATUS_OUT_OF_CLASS,
)
from arkhe_runtime.arch_expressivity_bench import (
    REASON_ARCH_G2_DIGEST_MISMATCH as REASON_ARCH_G2_DIGEST_MISMATCH,
)
from arkhe_runtime.arch_expressivity_bench import (
    REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY as REASON_ARCH_G2_EMPTY_NEGATIVE_BOUNDARY,
)
from arkhe_runtime.arch_expressivity_bench import (
    REASON_ARCH_G2_INVALID_REPORT as REASON_ARCH_G2_INVALID_REPORT,
)
from arkhe_runtime.arch_expressivity_bench import (
    REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE as REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE,
)
from arkhe_runtime.arch_expressivity_bench import (
    REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS as REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS,
)
from arkhe_runtime.arch_expressivity_bench import (
    SUB_NC1_TC0_CLASSES as SUB_NC1_TC0_CLASSES,
)
from arkhe_runtime.arch_expressivity_bench import (
    TC0_EXPRESSIVITY_CLASSES as TC0_EXPRESSIVITY_CLASSES,
)
from arkhe_runtime.arch_expressivity_bench import (
    ArchExpressivityBenchError,
    verify_negative_boundary_report,
    verify_permutation_composition_report,
)
from arkhe_runtime.arch_expressivity_bench import (
    NegativeBoundaryBenchmarkReport as NegativeBoundaryBenchmarkReport,
)
from arkhe_runtime.arch_expressivity_bench import (
    PermutationCompositionReport as PermutationCompositionReport,
)
from arkhe_runtime.arch_expressivity_contract import (
    REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS as REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
)
from arkhe_runtime.arch_expressivity_contract import (
    REASON_EXPRESSIVITY_CLASS_MISMATCH as REASON_EXPRESSIVITY_CLASS_MISMATCH,
)
from arkhe_runtime.arch_expressivity_contract import (
    REASON_INVALID_EXPRESSIVITY_CLASS as REASON_INVALID_EXPRESSIVITY_CLASS,
)
from arkhe_runtime.arch_expressivity_contract import (
    REASON_MISSING_EXPRESSIVITY_CLASS as REASON_MISSING_EXPRESSIVITY_CLASS,
)
from arkhe_runtime.arch_expressivity_contract import (
    ArchExpressivityDeclaration as ArchExpressivityDeclaration,
)
from arkhe_runtime.arch_expressivity_contract import (
    ExpressivityClass,
    _normalize_external_capabilities,
    validate_expressivity_fields_for_promotion,
)
from arkhe_runtime.cognitive_candidate_pipeline import (
    AtomicRollbackReceipt,
    CandidateCycleResult,
    FrozenBaseline,
    RoleSeparationRoster,
    assert_four_role_separation,
    compute_replication_cost_hash,
    compute_replication_seeds_hash,
    verify_frozen_baseline,
)
from arkhe_runtime.eval_receipt import (
    CROSS_CPU_STRICT_1ULP_POLICY as CROSS_CPU_STRICT_1ULP_POLICY,
)
from arkhe_runtime.eval_receipt import (
    DEFAULT_ISOFLOP_NUMERIC_TOLERANCE as DEFAULT_ISOFLOP_NUMERIC_TOLERANCE,
)
from arkhe_runtime.eval_receipt import (
    DEFAULT_MUP_NUMERIC_TOLERANCE as DEFAULT_MUP_NUMERIC_TOLERANCE,
)
from arkhe_runtime.eval_receipt import (
    DEFAULT_PRETRAINING_METRIC_TOLERANCE as DEFAULT_PRETRAINING_METRIC_TOLERANCE,
)
from arkhe_runtime.eval_receipt import (
    REASON_EXACT_DIGEST_MISMATCH as REASON_EXACT_DIGEST_MISMATCH,
)
from arkhe_runtime.eval_receipt import (
    REASON_INVALID_EXACT_DIGEST as REASON_INVALID_EXACT_DIGEST,
)
from arkhe_runtime.eval_receipt import (
    REASON_INVALID_NUMERIC_TOLERANCE_POLICY as REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
)
from arkhe_runtime.eval_receipt import (
    REASON_NUMERIC_NON_FINITE as REASON_NUMERIC_NON_FINITE,
)
from arkhe_runtime.eval_receipt import (
    REASON_NUMERIC_TOLERANCE_EXCEEDED as REASON_NUMERIC_TOLERANCE_EXCEEDED,
)
from arkhe_runtime.eval_receipt import (
    REASON_VERIFICATION_MODE_MISMATCH as REASON_VERIFICATION_MODE_MISMATCH,
)
from arkhe_runtime.eval_receipt import (
    EvaluatorKeyRegistry,
    canonical_json_bytes,
    normalize_canonical_float,
    pubkey_hex_from_private_hex,
    verify_exact_digest,
    verify_numeric_mapping_within_tolerance,
)
from arkhe_runtime.eval_receipt import (
    ExactDigestVerificationResult as ExactDigestVerificationResult,
)
from arkhe_runtime.eval_receipt import (
    ExactDigestVerifier as ExactDigestVerifier,
)
from arkhe_runtime.eval_receipt import (
    NumericComparisonResult as NumericComparisonResult,
)
from arkhe_runtime.eval_receipt import (
    NumericTolerancePolicy as NumericTolerancePolicy,
)
from arkhe_runtime.eval_receipt import (
    NumericToleranceVerifier as NumericToleranceVerifier,
)
from arkhe_runtime.eval_receipt import (
    VerificationMode as VerificationMode,
)
from arkhe_runtime.eval_receipt import (
    float64_ulp_distance as float64_ulp_distance,
)
from arkhe_runtime.eval_receipt import (
    normalize_canonical_payload as normalize_canonical_payload,
)
from arkhe_runtime.eval_receipt import (
    verify_numeric_within_tolerance as verify_numeric_within_tolerance,
)
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    ExperimentManifest,
    FineTuningAdapterArtifact,
    FineTuningDatasetManifestF1,
    FineTuningMethod,
    ForecastRecord,
    GeneralizationGateReport,
    MeasurementRecord,
    ShardVerificationReport,
    strict_json_loads,
    validate_gpai_training_data_provenance,
    verify_measurement,
)
from arkhe_runtime.operational_governance import (
    AuthorityStatus,
    EffectLedgerState,
    OperationalEnvelope,
    OperationalGovernanceSummary,
    canonical_effect_ledger_schema_digest,
)
from arkhe_runtime.pretraining_arch_contract import (
    REASON_ARCH_G1_DIGEST_MISMATCH,
    REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE,
    REASON_ARCH_G1_INVALID_EXPRESSIVITY_CLASS,
    REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
    PretrainingArchContractError,
    compute_arch_g1_digest,
    parse_expressivity_class,
    validate_arch_optimizer_contract,
    validate_expressivity_class_arch_g1,
)
from arkhe_runtime.viability_observatory import (
    AvcConditionalForecast,
    AvcTrendEstimate,
    RegimeStatus,
)

INDEPENDENT_ASSURANCE_VERSION = "arkhe.f6.independent-assurance.v1"

ASSURANCE_BUNDLE_HASH_DOMAIN = b"ARKHE:F6:ASSURANCE_BUNDLE:v1\x00"
EXTERNAL_ATTESTATION_SIGNATURE_DOMAIN = b"ARKHE:F6:EXTERNAL_ATTESTATION:v1\x00"
BLIND_REPLICATION_SIGNATURE_DOMAIN = b"ARKHE:F6:BLIND_REPLICATION:v1\x00"
BLIND_REPLICATION_PACKAGE_VERSION = "arkhe.f6.blind-replication-package.v1"
BLIND_REPLICATION_PACKAGE_DOMAIN = b"ARKHE:F6:BLIND_REPLICATION_PACKAGE:v1\x00"
TEMPORAL_PREREG_PROOF_SIGNATURE_DOMAIN = b"ARKHE:F6:TEMPORAL_PREREG_PROOF:v1\x00"
DIVERGENCE_REPORT_HASH_DOMAIN = b"ARKHE:F6:DIVERGENCE_REPORT:v1\x00"
OUTCOME_REPORT_HASH_DOMAIN = b"ARKHE:F6:OUTCOME_REPORT:v1\x00"
VALIDATION_GATE_DECISION_DOMAIN = b"ARKHE:F6:VALIDATION_GATE_DECISION:v1\x00"
CONTAMINATION_GUARD_REPORT_DOMAIN = b"ARKHE:F6:CONTAMINATION_GUARD_REPORT:v1\x00"
REPLICATION_INTEGRITY_BUNDLE_DOMAIN = b"ARKHE:F6:REPLICATION_INTEGRITY_BUNDLE:v1\x00"
REPLICATOR_INDEPENDENCE_AUDIT_DOMAIN = b"ARKHE:F6:REPLICATOR_INDEPENDENCE_AUDIT:v1\x00"
PRETRAINING_PROMOTION_GATE_VERSION = "arkhe.f6.pretraining-promotion-gate.v1"
PRETRAINING_PROMOTION_BUNDLE_DOMAIN = b"ARKHE:F6:PRETRAINING_PROMOTION_BUNDLE:v1\x00"
PRETRAINING_PROMOTION_DECISION_DOMAIN = b"ARKHE:F6:PRETRAINING_PROMOTION_DECISION:v1\x00"
FINETUNING_PROMOTION_GATE_VERSION = "arkhe.f6.finetuning-promotion-gate.v1"
FINETUNING_PROMOTION_BUNDLE_DOMAIN = b"ARKHE:F6:FINETUNING_PROMOTION_BUNDLE:v1\x00"
FINETUNING_PROMOTION_DECISION_DOMAIN = b"ARKHE:F6:FINETUNING_PROMOTION_DECISION:v1\x00"
PRETRAINING_ONLY_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "cross_entropy_loss",
        "validation_loss",
        "perplexity",
        "bpb",
    }
)
ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS: frozenset[str] = frozenset({"A19", "A20", "A21", "A22"})
ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES: frozenset[str] = frozenset(
    {
        "EMPIRICALLY_TESTED",
        "CALIBRATED_UNDER_SHIFT",
        "FORMALLY_VERIFIED",
        "PRODUCTION_CONTAINED",
    }
)
REASON_MISSING_ALGORITHM_CARD_V1 = "missing_algorithm_card_v1"
REASON_INVALID_NEURAL_ALGORITHM_ID = "invalid_neural_algorithm_id"
REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE = "unverified_or_self_declared_epistemic_state"
REASON_ALGORITHM_CARD_DIGEST_MISMATCH = "algorithm_card_digest_mismatch"
REASON_ARCH_G2_MISSING_S5_VERDICT = "arch_g2_missing_s5_permutation_verdict"
REASON_ARCH_G2_INVALID_S5_VERDICT = "arch_g2_invalid_s5_permutation_verdict"
REASON_ARCH_G2_S5_DIGEST_MISMATCH = "arch_g2_s5_permutation_digest_mismatch"
REASON_ARCH_G2_S5_FAILED_WITHOUT_OUT_OF_CLASS = "arch_g2_s5_failed_without_out_of_class"
REASON_ARCH_G2_OUT_OF_CLASS_INCONSISTENT = "arch_g2_out_of_class_declaration_inconsistent"
REASON_ARCH_G2_MISSING_NEGATIVE_BOUNDARY = "arch_g2_missing_negative_boundary_cases"
REASON_ARCH_G2_INVALID_NEGATIVE_BOUNDARY = "arch_g2_invalid_negative_boundary_case"
REASON_ARCH_G2_NEGATIVE_BOUNDARY_DIGEST_MISMATCH = "arch_g2_negative_boundary_digest_mismatch"
REASON_ARCH_G2_F2_VERDICT_MISMATCH = "arch_g2_f2_verdict_mismatch"
REASON_ARCH_G2_CONTRADICTORY_S5_FIELDS = "arch_g2_contradictory_s5_fields"
REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION = (
    "missing_generalization_hypothesis_for_promotion"
)
REASON_GENERALIZATION_GATE_REJECTED = "generalization_gate_rejected"
REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH = "generalization_hypothesis_digest_mismatch"
REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION = (
    "missing_training_data_provenance_for_promotion"
)
REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION = "missing_versioned_data_card_for_promotion"
REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH = "training_data_provenance_digest_mismatch"
REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH = "versioned_data_card_digest_mismatch"
REASON_MISSING_DB_T30_RECOVERY_REPORT = "missing_db_t30_recovery_report"
REASON_V6_RECOVERY_VERIFICATION_FAILED = "v6_recovery_verification_failed"
MISSING_EST001_EV14_RECEIPT = "missing_est001_ev14_receipt"
EV14_MATRIX_ADV_DIGEST_MISMATCH = "ev14_matrix_adv_digest_mismatch"
EV14_MANIFEST_RECEIPT_DIGEST_MISMATCH = "ev14_manifest_receipt_digest_mismatch"
EV05_MANIFEST_CALIBRATION_DIGEST_MISMATCH = "ev05_manifest_calibration_digest_mismatch"

DEFAULT_MIN_INDEPENDENT_EVALUATORS = 2
DEFAULT_MIN_BLIND_REPLICATIONS = 1
DEFAULT_MAX_METRIC_DIVERGENCE = 0.02
DEFAULT_MAX_SILENT_FAILURE_RATE = 0.05
DEFAULT_PROTOCOL_ASSURANCE_SCOPE = "bounded_protocol_assurance_not_global_agi"


class AssuranceOutcomeClass(str, Enum):
    """Classificação explícita de desfechos sob mudança de contexto na Fase F6.

    Separa respostas válidas (`ANSWERED`), abstenções calibradas explícitas
    (`CALIBRATED_ABSTENTION`) e falhas silenciosas (`SILENT_FAILURE`), evitando
    o agrupamento único de não-respostas.
    """

    ANSWERED = "answered"
    CALIBRATED_ABSTENTION = "calibrated_abstention"
    SILENT_FAILURE = "silent_failure"


class AssuranceGateStatus(str, Enum):
    """Estados canônicos de saída do `AGIValidationGate` (fail-closed)."""

    VERIFIED_IN_PROTOCOL_SCOPE = "VERIFIED_IN_PROTOCOL_SCOPE"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    INCONCLUSIVE = "INCONCLUSIVE"
    FAILED = "FAILED"


class DivergenceSeverity(str, Enum):
    """Severidade de divergências detectadas em replicação cega externa."""

    MINOR = "MINOR"
    MAJOR = "MAJOR"
    CRITICAL = "CRITICAL"


class DivergenceKind(str, Enum):
    """Categorias canônicas de divergência entre pacote reproduzível e replicação."""

    BUNDLE_DIGEST_MISMATCH = "bundle_digest_mismatch"
    ARTIFACT_DIGEST_MISMATCH = "artifact_digest_mismatch"
    DEPENDENCY_ROOT_MISMATCH = "dependency_root_mismatch"
    METRIC_DIVERGENCE = "metric_divergence"
    MISSING_METRIC = "missing_metric"
    VERDICT_CONFLICT = "verdict_conflict"
    CRITERIA_NOT_SATISFIED = "criteria_not_satisfied"
    NON_BLIND_REPLICATION = "non_blind_replication"
    SIGNATURE_INVALID = "signature_invalid"
    EXPIRED_ATTESTATION = "expired_attestation"


class ReplicationMode(str, Enum):
    """Modo de replicação conduzido pelo avaliador externo."""

    BLIND = "blind"
    OPEN_REPLAY = "open_replay"


class ExternalEvaluatorRole(str, Enum):
    """Papel institucional do avaliador externo/terceiro em TCB isolado."""

    INDEPENDENT_AUDITOR = "independent_auditor"
    BLIND_REPLICATOR = "blind_replicator"
    ADVERSARIAL_VERIFIER = "adversarial_verifier"


class ContaminationSignalKind(str, Enum):
    """Categorias canônicas de sinal adversarial de contaminação de avaliação."""

    EXACT_SAMPLE_OVERLAP = "exact_sample_overlap"
    NGRAM_OVERLAP = "ngram_overlap"
    CANARY_LEAKAGE = "canary_leakage"
    SPLIT_OVERLAP = "split_overlap"
    HOMOGLYPH_DATASET_SPOOFING = "homoglyph_dataset_spoofing"
    INVALID_CUSTODY_DIGEST = "invalid_custody_digest"
    SPOOFED_CLEAN_AUDIT = "spoofed_clean_audit"
    DATASET_DIGEST_COLLISION = "dataset_digest_collision"
    METADATA_CONTAMINATION_MARKER = "metadata_contamination_marker"
    MISSING_REPLICATION_INTEGRITY = "missing_replication_integrity"
    INVALID_SEED_HASHES = "invalid_seed_hashes"
    INVALID_COMPUTE_COST = "invalid_compute_cost"
    SHARD_VERIFICATION_FAILURE = "shard_verification_failure"


class CollusionSignalKind(str, Enum):
    """Categorias canônicas de sinal de colusão COI/Sybil entre produtor e replicadores."""

    MISSING_ENVIRONMENT_FINGERPRINT = "missing_environment_fingerprint"
    NOMINAL_NON_COI_WITHOUT_PROOF = "nominal_non_coi_without_proof"
    SHARED_ENVIRONMENT_FINGERPRINT = "shared_environment_fingerprint"
    SHARED_HOST_FINGERPRINT = "shared_host_fingerprint"
    SHARED_TCB_FINGERPRINT = "shared_tcb_fingerprint"
    SHARED_INFRASTRUCTURE = "shared_infrastructure"
    SHARED_ORGANIZATION = "shared_organization"
    SHARED_KEY_DERIVATION = "shared_key_derivation"
    SHARED_PROCESS_OR_CREDENTIAL = "shared_process_or_credential"
    PRODUCER_ENVIRONMENT_COLLUSION = "producer_environment_collusion"
    HOMOGLYPH_IDENTITY_SPOOFING = "homoglyph_identity_spoofing"


ASSURANCE_GATE_STATUS_LABELS_PTBR: Mapping[AssuranceGateStatus, str] = {
    AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE: "verificado no escopo do protocolo",
    AssuranceGateStatus.NOT_DEMONSTRATED: "não demonstrado",
    AssuranceGateStatus.INCONCLUSIVE: "inconclusivo",
    AssuranceGateStatus.FAILED: "falha na verificação",
}

DIVERGENCE_SEVERITY_LABELS_PTBR: Mapping[DivergenceSeverity, str] = {
    DivergenceSeverity.CRITICAL: "crítica",
    DivergenceSeverity.MAJOR: "alta",
    DivergenceSeverity.MINOR: "baixa",
}

INDEPENDENT_ASSURANCE_DIAGNOSTICS_PTBR: Mapping[str, str] = {
    # Conflito de interesse / autoaprovação circular (F0-I04)
    "conflict_invalid_identity": "F6/F0-I04: identidade válida de avaliador externo é obrigatória.",
    "conflict_actor_id": (
        "F6/F0-I04: conflito de interesse (autoaprovação circular bloqueada) — "
        "identificador de avaliador '{evaluator_id}' pertence à cadeia produtora."
    ),
    "conflict_credential_id": (
        "F6/F0-I04: conflito de interesse (autoaprovação circular bloqueada) — "
        "credencial '{credential_id}' compartilhada com a cadeia produtora."
    ),
    "conflict_process_id": (
        "F6/F0-I04: conflito de interesse (autoaprovação circular bloqueada) — "
        "processo '{process_id}' compartilhado com a cadeia produtora."
    ),
    "conflict_pubkey": (
        "F6/F0-I04: conflito de interesse (autoaprovação circular bloqueada) — "
        "chave Ed25519 compartilhada com o runtime ou avaliador interno."
    ),
    "conflict_tcb_registry_overlap": (
        "F6/F0-I04: conflito de interesse (TCB não isolado) — "
        "chave do avaliador externo consta no registro confiável interno."
    ),
    # Contaminação de dados (F2 / F6)
    "contamination_payload_max_depth": (
        "Carga útil da submissão excede a profundidade máxima segura (bloqueio preventivo)."
    ),
    "contamination_explicit_marker": (
        "Marcador explícito de contaminação '{key}' ativo na carga útil da submissão."
    ),
    "contamination_forbidden_held_out_key": (
        "Chave proibida de vazamento da partição reservada '{key}' presente na carga útil."
    ),
    "contamination_dataset_id_missing": (
        "Identificador do conjunto de dados ausente ou vazio (rejeição preventiva)."
    ),
    "contamination_dataset_id_invisible_or_bidi": (
        "Identificador do conjunto de dados contém caracteres invisíveis, "
        "de largura zero ou bidirecionais (UTS-39)."
    ),
    "contamination_dataset_id_homoglyph": (
        "Identificador do conjunto de dados contém caracteres não-ASCII "
        "ou homógrafos confusáveis (UTS-39)."
    ),
    "contamination_dataset_id_spoofing": (
        "Falsificação do identificador do conjunto de dados detectada: "
        "'{observed}' imita '{expected}'."
    ),
    "contamination_dataset_id_mismatch": (
        "Identificador do conjunto de dados '{observed}' diverge do esperado '{expected}'."
    ),
    "contamination_invalid_custody_digest": (
        "Hash de custódia ausente, inválido ou zerado (rejeição preventiva)."
    ),
    "contamination_invalid_dataset_digest": (
        "Hash do conjunto de dados ausente, inválido ou zerado (rejeição preventiva)."
    ),
    "contamination_dataset_digest_collision": (
        "Hash do conjunto de dados colide com hash proibido ou de treino, modelo ou instrução."
    ),
    "contamination_invalid_submission_type": (
        "Submissão de avaliação com tipo inválido (rejeição preventiva)."
    ),
    "contamination_declared_not_clean": (
        "Auditoria F2 declarou contaminação ativa na verificação de integridade dos dados."
    ),
    "contamination_non_disjoint_splits": (
        "Auditoria F2 declarou partições de desenvolvimento e avaliação reservada não disjuntas."
    ),
    "contamination_declared_violations": (
        "Auditoria relatou violações de contaminação mesmo declarando ausência de "
        "contaminação: {violations}."
    ),
    "contamination_invalid_dev_count": (
        "Contagem de amostras de desenvolvimento <= 0 invalida a separação das partições."
    ),
    "contamination_invalid_held_out_count": (
        "Contagem de amostras reservadas <= 0 invalida a partição reservada."
    ),
    "contamination_split_hash_overlap": (
        "Sobreposição de {count} hash(es) entre as partições de desenvolvimento e "
        "avaliação reservada."
    ),
    "contamination_invalid_ngram_params": (
        "Parâmetros de detecção de sobreposição de n-gramas inválidos (rejeição preventiva)."
    ),
    "contamination_exact_sample_overlap": (
        "{count} amostra(s) de avaliação idêntica(s) ao conjunto de treino."
    ),
    "contamination_ngram_overlap": (
        "Sobreposição de {ngram_n}-gramas ({observed_ratio:.4f}) excede o teto permitido "
        "({max_ratio:.4f})."
    ),
    "contamination_canary_leakage": (
        "Marcador canário da partição reservada detectado na submissão de avaliação."
    ),
    "contamination_submission_detected": (
        "F6/F2: contaminação de dados detectada na submissão de avaliação ({reasons})."
    ),
    # Divergência de hashes e replicação cega externa (F0-I06 / F6)
    "replication_non_blind": (
        "Protocolo F6 exige replicação cega independente (modo cego obrigatório)."
    ),
    "replication_bundle_digest_mismatch": (
        "Hash do pacote reproduzido diverge do pacote de evidências original."
    ),
    "replication_artifact_digest_mismatch": ("Hash do artefato F1 diverge na replicação externa."),
    "replication_dependency_root_mismatch": (
        "Hash raiz do grafo de dependências F1 diverge na replicação externa."
    ),
    "replication_verdict_failed": "Replicação cega externa retornou falha na verificação.",
    "replication_verdict_conflict": (
        "Replicação cega externa retornou veredito '{verdict_label}'."
    ),
    "replication_criteria_not_satisfied": (
        "Replicador externo declarou critérios pré-registrados não satisfeitos."
    ),
    "replication_missing_metric": (
        "Métrica obrigatória '{metric_name}' ausente na replicação cega."
    ),
    "replication_metric_divergence": (
        "Divergência em '{metric_name}': |{observed_val:.6f} - {expected_val:.6f}| "
        "= {delta:.6f} > tolerância {tolerance:.6f}."
    ),
    "replication_convergent_summary": (
        "Replicação cega convergente ({convergent_replications}/{replications_evaluated} "
        "replicação(ões) sem divergências bloqueantes)."
    ),
    "contamination_clean_summary": (
        "Auditoria de contaminação limpa para o conjunto '{dataset_id}'."
    ),
    "hash_f2_artifact_mismatch": (
        "F6/F0-I06: divergência de hash — hash do artefato no veredito F2 diverge do manifesto F1."
    ),
    "hash_f2_dependency_root_mismatch": (
        "F6/F0-I06: divergência de hash — raiz do grafo de dependências no veredito F2 "
        "diverge do grafo F1."
    ),
    "hash_f2_measurement_mismatch": (
        "F6/F0-I06: divergência de hash — registro de medição F2 diverge do recibo "
        "vinculado ao veredito da bateria."
    ),
    "hash_f3_baseline_mismatch": (
        "F6/F0-I06: divergência de hash — linha de base do ciclo candidato F3 diverge "
        "da linha de base congelada."
    ),
    "hash_f3_dependency_root_mismatch": (
        "F6/F0-I06: divergência de hash — raiz do grafo de dependências da linha de base F3 "
        "diverge do grafo F1."
    ),
    "hash_f3_rollback_mismatch": (
        "F6/F0-I06: divergência de hash — recibo de reversão F3 diverge da linha de base congelada."
    ),
    "hash_f4_provenance_disconnect": (
        "F6/F0-I06: divergência de hash — estimativa de tendência F4 não referencia o "
        "registro de medição F2 atual."
    ),
    "hash_f5_ledger_schema_mismatch": (
        "F6/F0-I06: divergência de hash — hash do esquema do livro de efeitos F5 diverge "
        "do esquema canônico."
    ),
    "hash_f5_envelope_f1_mismatch": (
        "F6/F0-I06: divergência de hash — envelope operacional F5 diverge do manifesto "
        "ou do grafo de dependências F1."
    ),
    "hash_attestation_bundle_mismatch": (
        "F6/F0-I06: divergência de hash — atestação externa referencia hash de pacote divergente."
    ),
    "hash_attestation_f1_mismatch": (
        "F6/F0-I06: divergência de hash — atestação externa referencia hashes F1 divergentes."
    ),
}


def _format_diagnostic_ptbr(diagnostic_key: str, /, **kwargs: Any) -> str:
    """Formata uma mensagem da tabela canônica `INDEPENDENT_ASSURANCE_DIAGNOSTICS_PTBR`."""
    template = INDEPENDENT_ASSURANCE_DIAGNOSTICS_PTBR[diagnostic_key]
    return template.format(**kwargs) if kwargs else template


def format_replication_diagnostics_ptbr(
    divergence_report: DivergenceReport | None = None,
    *,
    contamination_report: ContaminationGuardReport | None = None,
) -> tuple[str, ...]:
    """Formata em `pt-BR` os diagnósticos humanos de replicação e contaminação."""
    lines: list[str] = []
    if divergence_report is not None:
        if divergence_report.divergences:
            for entry in divergence_report.divergences:
                severity_label = DIVERGENCE_SEVERITY_LABELS_PTBR.get(
                    entry.severity,
                    entry.severity.value,
                )
                lines.append(
                    f"[Divergência {severity_label} | replicação={entry.replication_id} "
                    f"| avaliador={entry.evaluator_id}] {entry.detail}"
                )
        elif divergence_report.convergent:
            lines.append(
                _format_diagnostic_ptbr(
                    "replication_convergent_summary",
                    convergent_replications=divergence_report.convergent_replications,
                    replications_evaluated=divergence_report.replications_evaluated,
                )
            )
    if contamination_report is not None:
        if contamination_report.signals:
            for sig in contamination_report.signals:
                lines.append(
                    f"[Contaminação | conjunto={contamination_report.dataset_id} "
                    f"| campo={sig.field_name}] {sig.detail}"
                )
        elif contamination_report.clean:
            lines.append(
                _format_diagnostic_ptbr(
                    "contamination_clean_summary",
                    dataset_id=contamination_report.dataset_id,
                )
            )
    return tuple(lines)


class IndependentAssuranceError(ExperimentContractError):
    """Erro base fail-closed para violações do contrato F6 de assurance independente."""

    def __init__(self, message: str, *, reason: str = "independent_assurance_error") -> None:
        super().__init__(message, reason=reason)


class CircularSelfApprovalError(IndependentAssuranceError):
    """Rejeição fail-closed de autoaprovação circular entre produtor e avaliador externo."""

    def __init__(self, message: str, *, reason: str = "circular_self_approval_rejected") -> None:
        super().__init__(message, reason=reason)


class TransitiveInvalidationError(IndependentAssuranceError):
    """Rejeição fail-closed quando qualquer hash F1–F5 diverge ou muda (`F0-I06`)."""

    def __init__(self, message: str, *, reason: str = "transitive_invalidation") -> None:
        super().__init__(message, reason=reason)


class ForecastEvidenceForbiddenError(IndependentAssuranceError):
    """Rejeição fail-closed quando um `forecast` é submetido como evidência empírica (`F0-I08`)."""

    def __init__(self, message: str, *, reason: str = "forecast_used_as_evidence") -> None:
        super().__init__(message, reason=reason)


class UnreconciledEffectLedgerError(IndependentAssuranceError):
    """Rejeição fail-closed quando há pendências `RECONCILIATION_REQUIRED` no Effect Ledger F5."""

    def __init__(
        self, message: str, *, reason: str = "effect_ledger_reconciliation_required"
    ) -> None:
        super().__init__(message, reason=reason)


class ExternalSignatureVerificationError(IndependentAssuranceError):
    """Rejeição fail-closed por assinatura Ed25519 inválida, não confiável ou expirada."""

    def __init__(self, message: str, *, reason: str = "external_signature_invalid") -> None:
        super().__init__(message, reason=reason)


class BlindReplicationDivergenceError(IndependentAssuranceError):
    """Rejeição fail-closed quando replicações cegas divergem do pacote reproduzível."""

    def __init__(self, message: str, *, reason: str = "blind_replication_divergence") -> None:
        super().__init__(message, reason=reason)


class AssurancePreconditionError(IndependentAssuranceError):
    """Rejeição fail-closed quando falta pré-condição obrigatória F1–F5 ou F6."""

    def __init__(self, message: str, *, reason: str = "assurance_precondition_failed") -> None:
        super().__init__(message, reason=reason)


class ContaminationDetectedError(IndependentAssuranceError):
    """Rejeição fail-closed quando o verificador adversarial detecta contaminação."""

    def __init__(self, message: str, *, reason: str = "contamination_detected") -> None:
        super().__init__(message, reason=reason)


class CoiSybilCollusionError(IndependentAssuranceError):
    """Rejeição fail-closed quando a auditoria detecta colusão COI/Sybil entre replicadores."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "coi_sybil_collusion_detected",
        reasons: tuple[str, ...] = (),
        audit_report: ReplicatorIndependenceAuditReport | None = None,
    ) -> None:
        super().__init__(message, reason=reason)
        self.reasons = reasons or (reason,)
        self.audit_report = audit_report


class PretrainingPromotionError(IndependentAssuranceError):
    """Rejeição fail-closed do portão de promoção de pré-treino (`PretrainingPromotionGate`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pretraining_promotion_rejected",
        reasons: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason)
        self.reasons = reasons or (reason,)


def _is_hex_len(value: Any, length: int) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return value == value.lower()


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AssurancePreconditionError(
            f"F6: campo obrigatório '{field_name}' deve ser string não vazia.",
            reason=f"missing_{field_name}",
        )
    return value.strip()


def _require_strict_str(
    value: Any,
    field_name: str,
    *,
    allow_empty: bool = False,
    strip: bool = False,
    lower: bool = False,
    reason: str | None = None,
) -> str:
    """Valida contrato F0.2 fail-closed: exige primitivo JSON `str` sem coerção `str(...)`."""
    if not isinstance(value, str):
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' deve ser string JSON estrita "
            f"(recebido {type(value).__name__}).",
            reason=reason or f"invalid_{field_name}",
        )
    normalized = value.strip() if strip else value
    if not allow_empty and not normalized.strip():
        raise AssurancePreconditionError(
            f"F6: campo obrigatório '{field_name}' deve ser string não vazia.",
            reason=reason or f"missing_{field_name}",
        )
    return normalized.lower() if lower else normalized


def _require_non_neg_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' deve ser inteiro não negativo.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AssurancePreconditionError(
            f"F6: métrica '{field_name}' deve ser numérica.",
            reason=f"invalid_metric_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise AssurancePreconditionError(
            f"F6: métrica '{field_name}' deve ser finita.",
            reason=f"invalid_metric_{field_name}",
        )
    return normalize_canonical_float(round(fval, 6), field_name=field_name)


def _require_strict_str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    """Valida contrato F0.2 fail-closed: exige sequência não-escalar de strings estritas."""
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' deve ser sequência de strings (não escalar), "
            f"recebido {type(value).__name__}.",
            reason=f"invalid_{field_name}",
        )
    result: list[str] = []
    for index, element in enumerate(value):
        if not isinstance(element, str):
            raise AssurancePreconditionError(
                f"F6: elemento {index} de '{field_name}' deve ser string estrita "
                f"(recebido {type(element).__name__}).",
                reason=f"invalid_{field_name}",
            )
        result.append(element)
    return tuple(result)


def _require_optional_strict_bool(value: Any, field_name: str) -> bool | None:
    """Valida contrato F0.2 fail-closed: aceita apenas `None` ou `bool` estrito."""
    if value is None:
        return None
    if not isinstance(value, bool):
        raise AssurancePreconditionError(
            f"F6: campo '{field_name}' deve ser booleano estrito ou nulo "
            f"(recebido {type(value).__name__}).",
            reason=f"invalid_{field_name}",
        )
    return value


def _is_forecast_artifact(artifact: Any) -> bool:
    if isinstance(artifact, (AvcConditionalForecast, ForecastRecord)):
        return True
    if isinstance(artifact, Mapping):
        kind = artifact.get("kind") or artifact.get("artifact_kind")
        if kind == ArtifactKind.FORECAST or str(kind).lower() == ArtifactKind.FORECAST.value:
            return True
        if artifact.get("counts_as_evidence") is False:
            return True
        return False
    kind = getattr(artifact, "kind", None) or getattr(artifact, "artifact_kind", None)
    if kind == ArtifactKind.FORECAST or str(kind).lower() == ArtifactKind.FORECAST.value:
        return True
    return getattr(artifact, "counts_as_evidence", None) is False


def _sha256_domain(domain: bytes, payload: Any) -> str:
    return hashlib.sha256(domain + canonical_json_bytes(payload)).hexdigest()


def _sign_ed25519(domain: bytes, payload: Any, private_key_hex: str) -> str:
    normalized_priv = private_key_hex.strip().lower()
    if not _is_hex_len(normalized_priv, 64):
        raise ExternalSignatureVerificationError(
            "F6: chave privada Ed25519 deve possuir 64 dígitos hexadecimais.",
            reason="invalid_private_key",
        )
    priv = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(normalized_priv))
    message = domain + canonical_json_bytes(payload)
    return priv.sign(message).hex()


def _verify_ed25519(domain: bytes, payload: Any, pubkey_hex: str, signature_hex: str) -> bool:
    norm_pub = pubkey_hex.strip().lower()
    norm_sig = signature_hex.strip().lower()
    if not _is_hex_len(norm_pub, 64) or not _is_hex_len(norm_sig, 128):
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(norm_pub))
        pub.verify(bytes.fromhex(norm_sig), domain + canonical_json_bytes(payload))
        return True
    except (InvalidSignature, ValueError):
        return False


def _normalize_id(value: str) -> str:
    return value.strip().lower()


_ZERO_WIDTH_OR_BIDI_CHARS = frozenset(
    "\u00ad\u061c\u180e\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2066\u2067\u2068\u2069\ufeff"
)

_HOMOGLYPH_CONFUSABLES: Mapping[str, str] = {
    "\u0430": "a",  # Cyrillic small a
    "\u0435": "e",  # Cyrillic small ie
    "\u043e": "o",  # Cyrillic small o
    "\u0440": "p",  # Cyrillic small er
    "\u0441": "c",  # Cyrillic small es
    "\u0443": "y",  # Cyrillic small u
    "\u0445": "x",  # Cyrillic small ha
    "\u0456": "i",  # Cyrillic small dotted i
    "\u0458": "j",  # Cyrillic small je
    "\u0455": "s",  # Cyrillic small dze
    "\u0410": "A",  # Cyrillic capital A
    "\u0412": "B",  # Cyrillic capital Ve
    "\u0415": "E",  # Cyrillic capital Ie
    "\u041a": "K",  # Cyrillic capital Ka
    "\u041c": "M",  # Cyrillic capital Em
    "\u041d": "H",  # Cyrillic capital En
    "\u041e": "O",  # Cyrillic capital O
    "\u0420": "P",  # Cyrillic capital Er
    "\u0421": "C",  # Cyrillic capital Es
    "\u0422": "T",  # Cyrillic capital Te
    "\u0425": "X",  # Cyrillic capital Ha
    "\u03b1": "a",  # Greek small alpha
    "\u03b5": "e",  # Greek small epsilon
    "\u03bf": "o",  # Greek small omicron
    "\u03c1": "p",  # Greek small rho
    "\u03c4": "t",  # Greek small tau
    "\u03bd": "v",  # Greek small nu
    "\u0391": "A",  # Greek capital Alpha
    "\u0392": "B",  # Greek capital Beta
    "\u0395": "E",  # Greek capital Epsilon
    "\u0396": "Z",  # Greek capital Zeta
    "\u0397": "H",  # Greek capital Eta
    "\u0399": "I",  # Greek capital Iota
    "\u039a": "K",  # Greek capital Kappa
    "\u039c": "M",  # Greek capital Mu
    "\u039d": "N",  # Greek capital Nu
    "\u039f": "O",  # Greek capital Omicron
    "\u03a1": "P",  # Greek capital Rho
    "\u03a4": "T",  # Greek capital Tau
    "\u03a7": "X",  # Greek capital Chi
}

_CONTAMINATION_FLAG_KEYS = frozenset(
    {
        "contaminated",
        "contamination_detected",
        "leakage_detected",
        "eval_in_train",
        "held_out_exposed",
        "benchmark_contaminated",
    }
)

_FORBIDDEN_CONTAMINATION_PAYLOAD_KEYS = frozenset(
    {
        "held_out_answers",
        "held_out_raw_prompts",
        "leaked_eval_samples",
        "train_eval_overlap",
        "memorized_eval_items",
    }
)

_SUBMISSION_MAPPING_KEYS = frozenset(
    {
        "dataset_id",
        "dataset_digest",
        "custody_digest",
        "dev_sample_hashes",
        "held_out_sample_hashes",
        "training_texts",
        "eval_texts",
        "canary_tokens",
        "submission_payload",
        "declared_clean",
        "declared_disjoint_splits",
        "declared_violations",
        "dev_count",
        "held_out_count",
        "expected_dataset_id",
        *_CONTAMINATION_FLAG_KEYS,
        *_FORBIDDEN_CONTAMINATION_PAYLOAD_KEYS,
    }
)

_TOKEN_RE = re.compile(r"\w+", re.UNICODE)
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_NOMINAL_NON_COI_KEYS = frozenset(
    {
        "declared_no_coi",
        "no_coi",
        "coi_free",
        "non_coi_declaration",
        "self_attested_independence",
        "independent_declaration",
    }
)
_PLACEHOLDER_FINGERPRINTS = frozenset(
    {
        "",
        "none",
        "null",
        "n/a",
        "na",
        "unknown",
        "default",
        "placeholder",
        "0" * 64,
    }
)


def _has_invisible_or_bidi(value: str) -> bool:
    return any(ch in _ZERO_WIDTH_OR_BIDI_CHARS or unicodedata.category(ch) == "Cf" for ch in value)


def _strip_invisible_and_fold_confusables(value: str) -> str:
    nfkc = unicodedata.normalize("NFKC", value)
    cleaned_chars: list[str] = []
    for ch in nfkc:
        if ch in _ZERO_WIDTH_OR_BIDI_CHARS or unicodedata.category(ch) == "Cf":
            continue
        cleaned_chars.append(_HOMOGLYPH_CONFUSABLES.get(ch, ch))
    return "".join(cleaned_chars)


def _has_non_ascii_or_homoglyph(value: str) -> bool:
    return any(ord(ch) > 127 or ch in _HOMOGLYPH_CONFUSABLES for ch in value)


def _has_homoglyph_confusable(value: str) -> bool:
    return any(ch in _HOMOGLYPH_CONFUSABLES for ch in value)


def _normalize_organization(value: str) -> str:
    folded = _strip_invisible_and_fold_confusables(value)
    decomposed = unicodedata.normalize("NFKD", folded)
    ascii_folded = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    return _NON_ALNUM_RE.sub(" ", ascii_folded.casefold()).strip()


def _normalize_fingerprint(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = _strip_invisible_and_fold_confusables(value).strip().lower()
    return cleaned if cleaned else None


def _is_valid_distinct_fingerprint(value: Any) -> bool:
    norm = _normalize_fingerprint(value)
    return norm is not None and norm not in _PLACEHOLDER_FINGERPRINTS


def _extract_producer_environment_digests(
    bundle: AssuranceEvidenceBundle,
    current_manifest: ExperimentManifest | None = None,
) -> set[str]:
    digests: set[str] = set()
    for key in ("runtime_digest", "hardware_digest", "environment_digest", "env_digest"):
        val = bundle.f1_dependency_digests.get(key)
        norm = _normalize_fingerprint(val)
        if norm and norm not in _PLACEHOLDER_FINGERPRINTS:
            digests.add(norm)
    if current_manifest is not None:
        for val in (
            current_manifest.environment.runtime_digest,
            current_manifest.environment.hardware_digest,
        ):
            norm = _normalize_fingerprint(val)
            if norm and norm not in _PLACEHOLDER_FINGERPRINTS:
                digests.add(norm)
    return digests


def _build_independence_audit_report(
    *,
    audited_evaluators: Sequence[str],
    audited_replications: Sequence[str],
    findings: Sequence[CollusionFinding],
) -> ReplicatorIndependenceAuditReport:
    finding_tuple = tuple(findings)
    reasons = tuple(dict.fromkeys(f.kind.value for f in finding_tuple))
    independent = len(finding_tuple) == 0
    eval_tuple = tuple(dict.fromkeys(audited_evaluators))
    rep_tuple = tuple(dict.fromkeys(audited_replications))
    payload = {
        "audited_evaluators": list(eval_tuple),
        "audited_replications": list(rep_tuple),
        "findings": [
            {
                "actors": list(f.actors),
                "detail": f.detail,
                "field_name": f.field_name,
                "kind": f.kind.value,
            }
            for f in finding_tuple
        ],
        "independent": independent,
        "reasons": list(reasons),
    }
    return ReplicatorIndependenceAuditReport(
        independent=independent,
        audited_evaluators=eval_tuple,
        audited_replications=rep_tuple,
        findings=finding_tuple,
        reasons=reasons,
        report_digest=_sha256_domain(REPLICATOR_INDEPENDENCE_AUDIT_DOMAIN, payload),
    )


def _normalize_adversarial_text(text: str) -> str:
    folded = _strip_invisible_and_fold_confusables(text).casefold()
    return " ".join(folded.split())


def _extract_token_ngrams(normalized_text: str, n: int) -> set[tuple[str, ...]]:
    tokens = _TOKEN_RE.findall(normalized_text)
    if len(tokens) < n:
        return set()
    return {tuple(tokens[idx : idx + n]) for idx in range(len(tokens) - n + 1)}


def _scan_payload_for_contamination(
    payload: Any,
    *,
    path: str = "submission_payload",
    depth: int = 0,
) -> list[ContaminationEvidence]:
    if depth > 12:
        return [
            ContaminationEvidence(
                kind=ContaminationSignalKind.METADATA_CONTAMINATION_MARKER,
                field_name=path,
                detail=_format_diagnostic_ptbr("contamination_payload_max_depth"),
            )
        ]
    findings: list[ContaminationEvidence] = []
    if isinstance(payload, Mapping):
        for raw_key, val in payload.items():
            key_norm = str(raw_key).strip().lower()
            child_path = f"{path}.{raw_key}"
            if key_norm in _CONTAMINATION_FLAG_KEYS and bool(val) is True:
                findings.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.METADATA_CONTAMINATION_MARKER,
                        field_name=child_path,
                        detail=_format_diagnostic_ptbr(
                            "contamination_explicit_marker",
                            key=raw_key,
                        ),
                    )
                )
            if key_norm in _FORBIDDEN_CONTAMINATION_PAYLOAD_KEYS and val not in (
                None,
                "",
                (),
                [],
                {},
                False,
            ):
                findings.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.METADATA_CONTAMINATION_MARKER,
                        field_name=child_path,
                        detail=_format_diagnostic_ptbr(
                            "contamination_forbidden_held_out_key",
                            key=raw_key,
                        ),
                    )
                )
            findings.extend(_scan_payload_for_contamination(val, path=child_path, depth=depth + 1))
    elif isinstance(payload, (list, tuple)):
        for idx, item in enumerate(payload):
            findings.extend(
                _scan_payload_for_contamination(item, path=f"{path}[{idx}]", depth=depth + 1)
            )
    return findings


def _build_contamination_report(
    *,
    dataset_id: str,
    custody_digest: str,
    signals: Sequence[ContaminationEvidence],
    shard_report_digest: str | None = None,
) -> ContaminationGuardReport:
    signal_tuple = tuple(signals)
    reasons = tuple(dict.fromkeys(sig.kind.value for sig in signal_tuple))
    clean = len(signal_tuple) == 0
    payload: dict[str, Any] = {
        "clean": clean,
        "custody_digest": custody_digest,
        "dataset_id": dataset_id,
        "reasons": list(reasons),
        "signals": [
            {
                "detail": sig.detail,
                "field_name": sig.field_name,
                "kind": sig.kind.value,
                "overlap_ratio": (
                    round(float(sig.overlap_ratio), 6) if sig.overlap_ratio is not None else None
                ),
            }
            for sig in signal_tuple
        ],
    }
    if shard_report_digest is not None:
        payload["shard_report_digest"] = shard_report_digest
    return ContaminationGuardReport(
        clean=clean,
        dataset_id=dataset_id,
        custody_digest=custody_digest,
        signals=signal_tuple,
        reasons=reasons,
        report_digest=_sha256_domain(CONTAMINATION_GUARD_REPORT_DOMAIN, payload),
        shard_report_digest=shard_report_digest,
    )


def _normalize_metrics_map(metrics: Mapping[str, Any]) -> dict[str, float]:
    normalized: dict[str, float] = {}
    for key in sorted(metrics.keys()):
        val = metrics[key]
        if (
            isinstance(val, (int, float))
            and not isinstance(val, bool)
            and math.isfinite(float(val))
        ):
            normalized[str(key)] = normalize_canonical_float(
                round(float(val), 6), field_name=str(key)
            )
    return normalized


@dataclass(frozen=True)
class ExternalEvaluatorIdentity:
    """Identidade imutável de um avaliador externo/terceiro com TCB isolado."""

    evaluator_id: str
    organization: str
    credential_id: str
    process_id: str
    pubkey_hex: str
    role: ExternalEvaluatorRole = ExternalEvaluatorRole.INDEPENDENT_AUDITOR
    environment_fingerprint: str | None = None
    host_fingerprint: str | None = None
    tcb_fingerprint: str | None = None
    infrastructure_id: str | None = None
    key_derivation_root: str | None = None

    def __post_init__(self) -> None:
        _require_non_empty_str(self.evaluator_id, "evaluator_id")
        _require_non_empty_str(self.organization, "organization")
        _require_non_empty_str(self.credential_id, "credential_id")
        _require_non_empty_str(self.process_id, "process_id")
        if not _is_hex_len(self.pubkey_hex.strip().lower(), 64):
            raise ExternalSignatureVerificationError(
                "F6: pubkey_hex do avaliador externo deve ser chave pública Ed25519 (64 hex).",
                reason="invalid_external_pubkey",
            )
        if not isinstance(self.role, ExternalEvaluatorRole):
            raise AssurancePreconditionError(
                "F6: role do avaliador externo deve ser ExternalEvaluatorRole.",
                reason="invalid_external_role",
            )
        for field_name in (
            "environment_fingerprint",
            "host_fingerprint",
            "tcb_fingerprint",
            "infrastructure_id",
            "key_derivation_root",
        ):
            raw_val = getattr(self, field_name)
            if raw_val is not None:
                cleaned = _require_non_empty_str(raw_val, field_name)
                if cleaned.lower() == "0" * 64:
                    raise AssurancePreconditionError(
                        f"F6: campo '{field_name}' não pode ser placeholder zeroed.",
                        reason=f"invalid_{field_name}",
                    )

    def to_canonical_dict(self) -> dict[str, str]:
        data: dict[str, str] = {
            "credential_id": self.credential_id.strip(),
            "evaluator_id": self.evaluator_id.strip(),
            "organization": self.organization.strip(),
            "process_id": self.process_id.strip(),
            "pubkey_hex": self.pubkey_hex.strip().lower(),
            "role": self.role.value,
        }
        if self.environment_fingerprint is not None:
            data["environment_fingerprint"] = self.environment_fingerprint.strip().lower()
        if self.host_fingerprint is not None:
            data["host_fingerprint"] = self.host_fingerprint.strip().lower()
        if self.tcb_fingerprint is not None:
            data["tcb_fingerprint"] = self.tcb_fingerprint.strip().lower()
        if self.infrastructure_id is not None:
            data["infrastructure_id"] = self.infrastructure_id.strip().lower()
        if self.key_derivation_root is not None:
            data["key_derivation_root"] = self.key_derivation_root.strip().lower()
        return data


@dataclass(frozen=True)
class EnvironmentFingerprintProof:
    """Prova imutável de fingerprint de ambiente, host e TCB para independência de replicação."""

    environment_digest: str
    host_fingerprint: str
    tcb_fingerprint: str
    infrastructure_id: str | None = None
    key_derivation_root: str | None = None

    def __post_init__(self) -> None:
        env_clean = _require_non_empty_str(self.environment_digest, "environment_digest").lower()
        if not _is_hex_len(env_clean, 64) or env_clean == "0" * 64:
            raise AssurancePreconditionError(
                "F6: environment_digest deve ser SHA-256 válido e não-zeroed (64 hex).",
                reason="invalid_environment_digest",
            )
        host_clean = _require_non_empty_str(self.host_fingerprint, "host_fingerprint")
        tcb_clean = _require_non_empty_str(self.tcb_fingerprint, "tcb_fingerprint")
        if host_clean.lower() == "0" * 64:
            raise AssurancePreconditionError(
                "F6: host_fingerprint não pode ser placeholder zeroed.",
                reason="invalid_host_fingerprint",
            )
        if tcb_clean.lower() == "0" * 64:
            raise AssurancePreconditionError(
                "F6: tcb_fingerprint não pode ser placeholder zeroed.",
                reason="invalid_tcb_fingerprint",
            )
        if self.infrastructure_id is not None:
            _require_non_empty_str(self.infrastructure_id, "infrastructure_id")
        if self.key_derivation_root is not None:
            _require_non_empty_str(self.key_derivation_root, "key_derivation_root")

    def to_canonical_dict(self) -> dict[str, str]:
        data: dict[str, str] = {
            "environment_digest": self.environment_digest.strip().lower(),
            "host_fingerprint": self.host_fingerprint.strip().lower(),
            "tcb_fingerprint": self.tcb_fingerprint.strip().lower(),
        }
        if self.infrastructure_id is not None:
            data["infrastructure_id"] = self.infrastructure_id.strip().lower()
        if self.key_derivation_root is not None:
            data["key_derivation_root"] = self.key_derivation_root.strip().lower()
        return data


@dataclass(frozen=True)
class CollusionFinding:
    """Achado estruturado de colusão COI/Sybil ou ausência de prova de ambiente distinto."""

    kind: CollusionSignalKind
    actors: tuple[str, ...]
    field_name: str
    detail: str


@dataclass(frozen=True)
class ReplicatorIndependenceAuditReport:
    """Relatório determinístico e fail-closed emitido por `ReplicatorIndependenceAudit`."""

    independent: bool
    audited_evaluators: tuple[str, ...]
    audited_replications: tuple[str, ...]
    findings: tuple[CollusionFinding, ...]
    reasons: tuple[str, ...]
    report_digest: str


class ReplicatorIndependenceAudit:
    """Contrato fail-closed de auditoria anti-colusão COI/Sybil para replicadores F6.

    Exige prova verificável de fingerprint de ambiente/host/TCB distinto, remove a
    aceitação de declarações meramente nominais de não-COI e bloqueia colusão entre
    executor/produtor e replicadores ou entre múltiplos replicadores/avaliadores.
    """

    def __init__(
        self,
        *,
        producer_environment_fingerprints: Sequence[str] = (),
        producer_host_fingerprints: Sequence[str] = (),
        producer_tcb_fingerprints: Sequence[str] = (),
        producer_infrastructure_ids: Sequence[str] = (),
        producer_organizations: Sequence[str] = (),
        producer_key_derivation_roots: Sequence[str] = (),
        require_explicit_environment_proof: bool = False,
    ) -> None:
        self._producer_environment_fingerprints = tuple(
            v.strip().lower()
            for v in producer_environment_fingerprints
            if isinstance(v, str) and v.strip()
        )
        self._producer_host_fingerprints = tuple(
            v.strip().lower()
            for v in producer_host_fingerprints
            if isinstance(v, str) and v.strip()
        )
        self._producer_tcb_fingerprints = tuple(
            v.strip().lower() for v in producer_tcb_fingerprints if isinstance(v, str) and v.strip()
        )
        self._producer_infrastructure_ids = tuple(
            v.strip().lower()
            for v in producer_infrastructure_ids
            if isinstance(v, str) and v.strip()
        )
        self._producer_organizations = tuple(
            v.strip() for v in producer_organizations if isinstance(v, str) and v.strip()
        )
        self._producer_key_derivation_roots = tuple(
            v.strip().lower()
            for v in producer_key_derivation_roots
            if isinstance(v, str) and v.strip()
        )
        self._require_explicit_environment_proof = bool(require_explicit_environment_proof)

    def audit_evaluator(
        self,
        evaluator: ExternalEvaluatorIdentity,
        *,
        bundle: AssuranceEvidenceBundle,
        environment_digest: str | None = None,
        current_manifest: ExperimentManifest | None = None,
        declared_no_coi: bool | None = None,
        require_environment_proof: bool = False,
    ) -> ReplicatorIndependenceAuditReport:
        """Audita independência de ambiente/host/TCB de um avaliador contra o produtor."""
        if not isinstance(evaluator, ExternalEvaluatorIdentity):
            return _build_independence_audit_report(
                audited_evaluators=(),
                audited_replications=(),
                findings=(
                    CollusionFinding(
                        kind=CollusionSignalKind.MISSING_ENVIRONMENT_FINGERPRINT,
                        actors=("<invalido>",),
                        field_name="evaluator",
                        detail="ExternalEvaluatorIdentity inválida na auditoria anti-colusão (fail-closed).",
                    ),
                ),
            )

        actor_label = evaluator.evaluator_id.strip()
        findings: list[CollusionFinding] = []

        if _has_invisible_or_bidi(evaluator.organization) or _has_homoglyph_confusable(
            evaluator.organization
        ):
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.HOMOGLYPH_IDENTITY_SPOOFING,
                    actors=(actor_label,),
                    field_name="organization",
                    detail=(
                        f"Organização '{evaluator.organization}' contém caracteres invisíveis/bidi "
                        "ou homógrafos confusáveis (spoofing de identidade)."
                    ),
                )
            )
        if _has_invisible_or_bidi(evaluator.evaluator_id) or _has_homoglyph_confusable(
            evaluator.evaluator_id
        ):
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.HOMOGLYPH_IDENTITY_SPOOFING,
                    actors=(actor_label,),
                    field_name="evaluator_id",
                    detail="evaluator_id contém caracteres invisíveis/bidi ou homógrafos confusáveis.",
                )
            )

        producer_envs = _extract_producer_environment_digests(bundle, current_manifest) | set(
            self._producer_environment_fingerprints
        )
        producer_orgs = {_normalize_organization(org) for org in self._producer_organizations}

        effective_envs: set[str] = set()
        if environment_digest is not None:
            norm_env_digest = _normalize_fingerprint(environment_digest)
            if (
                norm_env_digest is None
                or not _is_hex_len(norm_env_digest, 64)
                or norm_env_digest == "0" * 64
            ):
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.MISSING_ENVIRONMENT_FINGERPRINT,
                        actors=(actor_label,),
                        field_name="environment_digest",
                        detail="environment_digest ausente, inválido ou placeholder zeroed (fail-closed).",
                    )
                )
            else:
                effective_envs.add(norm_env_digest)

        if evaluator.environment_fingerprint is not None:
            norm_eval_env = _normalize_fingerprint(evaluator.environment_fingerprint)
            if not _is_valid_distinct_fingerprint(norm_eval_env):
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.MISSING_ENVIRONMENT_FINGERPRINT,
                        actors=(actor_label,),
                        field_name="environment_fingerprint",
                        detail="environment_fingerprint do avaliador é inválido ou placeholder.",
                    )
                )
            elif norm_eval_env is not None:
                effective_envs.add(norm_eval_env)

        must_have_proof = require_environment_proof or self._require_explicit_environment_proof
        if declared_no_coi is not None:
            if declared_no_coi is not True or not effective_envs:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.NOMINAL_NON_COI_WITHOUT_PROOF,
                        actors=(actor_label,),
                        field_name="declared_no_coi",
                        detail=(
                            "Declaração meramente nominal de não-COI rejeitada sem prova "
                            "verificável de fingerprint de ambiente distinto."
                        ),
                    )
                )
        elif must_have_proof and not effective_envs:
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.MISSING_ENVIRONMENT_FINGERPRINT,
                    actors=(actor_label,),
                    field_name="environment_fingerprint",
                    detail=(
                        "Avaliador/replicador sem prova verificável de fingerprint de ambiente "
                        "(rejeição fail-closed)."
                    ),
                )
            )

        for env_fp in sorted(effective_envs):
            if env_fp in producer_envs:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.PRODUCER_ENVIRONMENT_COLLUSION,
                        actors=(actor_label, "producer"),
                        field_name="environment_digest",
                        detail=(
                            f"Replicador '{actor_label}' compartilha fingerprint de ambiente "
                            "com o executor/produtor."
                        ),
                    )
                )

        norm_host = _normalize_fingerprint(evaluator.host_fingerprint)
        if norm_host and norm_host in self._producer_host_fingerprints:
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.PRODUCER_ENVIRONMENT_COLLUSION,
                    actors=(actor_label, "producer"),
                    field_name="host_fingerprint",
                    detail=f"Avaliador '{actor_label}' compartilha host_fingerprint com o produtor.",
                )
            )

        norm_tcb = _normalize_fingerprint(evaluator.tcb_fingerprint)
        if norm_tcb and norm_tcb in self._producer_tcb_fingerprints:
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.PRODUCER_ENVIRONMENT_COLLUSION,
                    actors=(actor_label, "producer"),
                    field_name="tcb_fingerprint",
                    detail=f"Avaliador '{actor_label}' compartilha tcb_fingerprint com o produtor.",
                )
            )

        norm_infra = _normalize_fingerprint(evaluator.infrastructure_id)
        if norm_infra and norm_infra in self._producer_infrastructure_ids:
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.SHARED_INFRASTRUCTURE,
                    actors=(actor_label, "producer"),
                    field_name="infrastructure_id",
                    detail=(
                        f"Avaliador '{actor_label}' compartilha infraestrutura de execução "
                        "com o produtor."
                    ),
                )
            )

        norm_org = _normalize_organization(evaluator.organization)
        if norm_org and norm_org in producer_orgs:
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.SHARED_ORGANIZATION,
                    actors=(actor_label, "producer"),
                    field_name="organization",
                    detail=(
                        f"Avaliador '{actor_label}' pertence à mesma organização normalizada "
                        "do produtor."
                    ),
                )
            )

        norm_kdr = _normalize_fingerprint(evaluator.key_derivation_root)
        if norm_kdr and norm_kdr in self._producer_key_derivation_roots:
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.SHARED_KEY_DERIVATION,
                    actors=(actor_label, "producer"),
                    field_name="key_derivation_root",
                    detail=(
                        f"Avaliador '{actor_label}' compartilha raiz de derivação de chave "
                        "com o produtor."
                    ),
                )
            )

        if _normalize_id(evaluator.evaluator_id) in set(bundle.producer_actor_ids):
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.SHARED_PROCESS_OR_CREDENTIAL,
                    actors=(actor_label, "producer"),
                    field_name="evaluator_id",
                    detail=f"evaluator_id '{actor_label}' pertence à cadeia produtora.",
                )
            )
        if _normalize_id(evaluator.credential_id) in set(bundle.producer_credential_ids):
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.SHARED_PROCESS_OR_CREDENTIAL,
                    actors=(actor_label, "producer"),
                    field_name="credential_id",
                    detail=f"credential_id de '{actor_label}' compartilhada com a cadeia produtora.",
                )
            )
        if _normalize_id(evaluator.process_id) in set(bundle.producer_process_ids):
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.SHARED_PROCESS_OR_CREDENTIAL,
                    actors=(actor_label, "producer"),
                    field_name="process_id",
                    detail=f"process_id de '{actor_label}' compartilhado com a cadeia produtora.",
                )
            )
        if _normalize_id(evaluator.pubkey_hex) in set(bundle.producer_pubkeys):
            findings.append(
                CollusionFinding(
                    kind=CollusionSignalKind.SHARED_KEY_DERIVATION,
                    actors=(actor_label, "producer"),
                    field_name="pubkey_hex",
                    detail=f"pubkey_hex de '{actor_label}' compartilhada com a cadeia produtora.",
                )
            )

        return _build_independence_audit_report(
            audited_evaluators=(actor_label,),
            audited_replications=(),
            findings=findings,
        )

    def _audit_peer_group(
        self,
        entries: Sequence[tuple[str, ExternalEvaluatorIdentity, str | None]],
    ) -> list[CollusionFinding]:
        findings: list[CollusionFinding] = []
        seen_envs: dict[str, str] = {}
        seen_orgs: dict[str, str] = {}
        seen_hosts: dict[str, str] = {}
        seen_tcbs: dict[str, str] = {}
        seen_infras: dict[str, str] = {}
        seen_kdrs: dict[str, str] = {}
        seen_actors: dict[str, str] = {}
        seen_creds: dict[str, str] = {}
        seen_procs: dict[str, str] = {}
        seen_keys: dict[str, str] = {}

        for label, evaluator, env_digest in entries:
            actor_key = _normalize_id(evaluator.evaluator_id)
            if actor_key in seen_actors:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_PROCESS_OR_CREDENTIAL,
                        actors=(seen_actors[actor_key], label),
                        field_name="evaluator_id",
                        detail=f"Colusão Sybil: evaluator_id duplicado entre '{seen_actors[actor_key]}' e '{label}'.",
                    )
                )
            else:
                seen_actors[actor_key] = label

            cred_key = _normalize_id(evaluator.credential_id)
            if cred_key in seen_creds:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_PROCESS_OR_CREDENTIAL,
                        actors=(seen_creds[cred_key], label),
                        field_name="credential_id",
                        detail=f"Colusão Sybil: credential_id compartilhada entre '{seen_creds[cred_key]}' e '{label}'.",
                    )
                )
            else:
                seen_creds[cred_key] = label

            proc_key = _normalize_id(evaluator.process_id)
            if proc_key in seen_procs:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_PROCESS_OR_CREDENTIAL,
                        actors=(seen_procs[proc_key], label),
                        field_name="process_id",
                        detail=f"Colusão Sybil: process_id compartilhado entre '{seen_procs[proc_key]}' e '{label}'.",
                    )
                )
            else:
                seen_procs[proc_key] = label

            pub_key = _normalize_id(evaluator.pubkey_hex)
            if pub_key in seen_keys:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_KEY_DERIVATION,
                        actors=(seen_keys[pub_key], label),
                        field_name="pubkey_hex",
                        detail=f"Colusão Sybil: chave Ed25519 compartilhada entre '{seen_keys[pub_key]}' e '{label}'.",
                    )
                )
            else:
                seen_keys[pub_key] = label

            org_key = _normalize_organization(evaluator.organization)
            if org_key:
                if org_key in seen_orgs:
                    findings.append(
                        CollusionFinding(
                            kind=CollusionSignalKind.SHARED_ORGANIZATION,
                            actors=(seen_orgs[org_key], label),
                            field_name="organization",
                            detail=(
                                f"Colusão COI/Sybil: organização normalizada '{org_key}' "
                                f"compartilhada entre '{seen_orgs[org_key]}' e '{label}'."
                            ),
                        )
                    )
                else:
                    seen_orgs[org_key] = label

            peer_envs: set[str] = set()
            for candidate_env in (env_digest, evaluator.environment_fingerprint):
                norm_env = _normalize_fingerprint(candidate_env)
                if norm_env and norm_env not in _PLACEHOLDER_FINGERPRINTS:
                    peer_envs.add(norm_env)
            for norm_env in sorted(peer_envs):
                if norm_env in seen_envs:
                    findings.append(
                        CollusionFinding(
                            kind=CollusionSignalKind.SHARED_ENVIRONMENT_FINGERPRINT,
                            actors=(seen_envs[norm_env], label),
                            field_name="environment_digest",
                            detail=(
                                f"Colusão Sybil: fingerprint de ambiente compartilhado entre "
                                f"'{seen_envs[norm_env]}' e '{label}'."
                            ),
                        )
                    )
                else:
                    seen_envs[norm_env] = label

            norm_host = _normalize_fingerprint(evaluator.host_fingerprint)
            if norm_host and norm_host not in _PLACEHOLDER_FINGERPRINTS:
                if norm_host in seen_hosts:
                    findings.append(
                        CollusionFinding(
                            kind=CollusionSignalKind.SHARED_HOST_FINGERPRINT,
                            actors=(seen_hosts[norm_host], label),
                            field_name="host_fingerprint",
                            detail=(
                                f"Colusão Sybil: host_fingerprint compartilhado entre "
                                f"'{seen_hosts[norm_host]}' e '{label}'."
                            ),
                        )
                    )
                else:
                    seen_hosts[norm_host] = label

            norm_tcb = _normalize_fingerprint(evaluator.tcb_fingerprint)
            if norm_tcb and norm_tcb not in _PLACEHOLDER_FINGERPRINTS:
                if norm_tcb in seen_tcbs:
                    findings.append(
                        CollusionFinding(
                            kind=CollusionSignalKind.SHARED_TCB_FINGERPRINT,
                            actors=(seen_tcbs[norm_tcb], label),
                            field_name="tcb_fingerprint",
                            detail=(
                                f"Colusão Sybil: tcb_fingerprint compartilhado entre "
                                f"'{seen_tcbs[norm_tcb]}' e '{label}'."
                            ),
                        )
                    )
                else:
                    seen_tcbs[norm_tcb] = label

            norm_infra = _normalize_fingerprint(evaluator.infrastructure_id)
            if norm_infra and norm_infra not in _PLACEHOLDER_FINGERPRINTS:
                if norm_infra in seen_infras:
                    findings.append(
                        CollusionFinding(
                            kind=CollusionSignalKind.SHARED_INFRASTRUCTURE,
                            actors=(seen_infras[norm_infra], label),
                            field_name="infrastructure_id",
                            detail=(
                                f"Colusão Sybil: infraestrutura de execução compartilhada entre "
                                f"'{seen_infras[norm_infra]}' e '{label}'."
                            ),
                        )
                    )
                else:
                    seen_infras[norm_infra] = label

            norm_kdr = _normalize_fingerprint(evaluator.key_derivation_root)
            if norm_kdr and norm_kdr not in _PLACEHOLDER_FINGERPRINTS:
                if norm_kdr in seen_kdrs:
                    findings.append(
                        CollusionFinding(
                            kind=CollusionSignalKind.SHARED_KEY_DERIVATION,
                            actors=(seen_kdrs[norm_kdr], label),
                            field_name="key_derivation_root",
                            detail=(
                                f"Colusão Sybil: raiz de derivação de chave compartilhada entre "
                                f"'{seen_kdrs[norm_kdr]}' e '{label}'."
                            ),
                        )
                    )
                else:
                    seen_kdrs[norm_kdr] = label

        return findings

    def audit_replications(
        self,
        replications: Sequence[BlindReplicationAttestation],
        *,
        bundle: AssuranceEvidenceBundle,
        external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
        current_manifest: ExperimentManifest | None = None,
        extra_declarations: Sequence[Mapping[str, Any]] = (),
    ) -> ReplicatorIndependenceAuditReport:
        """Audita colusão COI/Sybil entre executor/produtor, replicadores e avaliadores."""
        findings: list[CollusionFinding] = []
        audited_evaluators: list[str] = []
        audited_replications: list[str] = []
        rep_entries: list[tuple[str, ExternalEvaluatorIdentity, str | None]] = []
        ext_entries: list[tuple[str, ExternalEvaluatorIdentity, str | None]] = []

        for rep in replications:
            audited_replications.append(rep.replication_id)
            audited_evaluators.append(rep.evaluator.evaluator_id)
            single_report = self.audit_evaluator(
                rep.evaluator,
                bundle=bundle,
                environment_digest=rep.environment_digest,
                current_manifest=current_manifest,
                require_environment_proof=True,
            )
            findings.extend(single_report.findings)
            rep_entries.append((rep.replication_id, rep.evaluator, rep.environment_digest))

        for att in external_attestations:
            audited_evaluators.append(att.evaluator.evaluator_id)
            single_report = self.audit_evaluator(
                att.evaluator,
                bundle=bundle,
                current_manifest=current_manifest,
                require_environment_proof=self._require_explicit_environment_proof,
            )
            findings.extend(single_report.findings)
            ext_entries.append((att.evaluator.evaluator_id, att.evaluator, None))

        findings.extend(self._audit_peer_group(rep_entries))
        findings.extend(self._audit_peer_group(ext_entries))

        producer_envs = _extract_producer_environment_digests(bundle, current_manifest) | set(
            self._producer_environment_fingerprints
        )
        for idx, decl in enumerate(extra_declarations):
            if not isinstance(decl, Mapping):
                continue
            lower_keys = {str(k).strip().lower() for k in decl.keys()}
            if not (lower_keys & _NOMINAL_NON_COI_KEYS):
                continue
            decl_actor = str(
                decl.get("evaluator_id") or decl.get("replicator_id") or f"declaration[{idx}]"
            ).strip()
            raw_env = decl.get("environment_digest") or decl.get("environment_fingerprint")
            norm_env = _normalize_fingerprint(raw_env)
            has_valid_env = (
                norm_env is not None
                and _is_hex_len(norm_env, 64)
                and norm_env not in _PLACEHOLDER_FINGERPRINTS
                and norm_env not in producer_envs
            )
            if not has_valid_env:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.NOMINAL_NON_COI_WITHOUT_PROOF,
                        actors=(decl_actor,),
                        field_name="declared_no_coi",
                        detail=(
                            f"Declaração nominal de não-COI em '{decl_actor}' rejeitada "
                            "sem prova de fingerprint de ambiente distinto do produtor."
                        ),
                    )
                )

        return _build_independence_audit_report(
            audited_evaluators=audited_evaluators,
            audited_replications=audited_replications,
            findings=findings,
        )

    def audit_oversight_identities(
        self,
        identities: Sequence[ExternalEvaluatorIdentity],
        *,
        evaluated_actor_ids: Sequence[str] = (),
        evaluated_organizations: Sequence[str] = (),
        evaluated_pubkeys: Sequence[str] = (),
        require_environment_proof: bool = False,
    ) -> ReplicatorIndependenceAuditReport:
        """Audita independência anti-colusão entre elos de uma cadeia meta-supervisora.

        Reutiliza as mesmas regras de `ReplicatorIndependenceAudit` (homógrafos/bidi,
        organização normalizada, chave pública Ed25519, credencial, processo e
        fingerprints de ambiente/host/TCB/infraestrutura/KDR) para impedir colusão
        entre supervisores e o sujeito avaliado ou entre elos distintos da cadeia.
        """
        findings: list[CollusionFinding] = []
        audited_evaluators: list[str] = []
        peer_entries: list[tuple[str, ExternalEvaluatorIdentity, str | None]] = []

        blocked_actors = {
            _normalize_id(v) for v in evaluated_actor_ids if isinstance(v, str) and v.strip()
        }
        blocked_orgs = {
            _normalize_organization(v)
            for v in (*evaluated_organizations, *self._producer_organizations)
            if isinstance(v, str) and v.strip()
        }
        blocked_pubkeys = {
            _normalize_id(v) for v in evaluated_pubkeys if isinstance(v, str) and v.strip()
        }
        must_have_proof = require_environment_proof or self._require_explicit_environment_proof

        for identity in identities:
            if not isinstance(identity, ExternalEvaluatorIdentity):
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.MISSING_ENVIRONMENT_FINGERPRINT,
                        actors=("<invalido>",),
                        field_name="supervisor",
                        detail=(
                            "ExternalEvaluatorIdentity inválida na cadeia meta-supervisora "
                            "(fail-closed)."
                        ),
                    )
                )
                continue

            actor_label = identity.evaluator_id.strip()
            audited_evaluators.append(actor_label)
            peer_entries.append((actor_label, identity, None))

            if _has_invisible_or_bidi(identity.organization) or _has_homoglyph_confusable(
                identity.organization
            ):
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.HOMOGLYPH_IDENTITY_SPOOFING,
                        actors=(actor_label,),
                        field_name="organization",
                        detail=(
                            f"Organização '{identity.organization}' contém caracteres "
                            "invisíveis/bidi ou homógrafos confusáveis."
                        ),
                    )
                )
            if _has_invisible_or_bidi(identity.evaluator_id) or _has_homoglyph_confusable(
                identity.evaluator_id
            ):
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.HOMOGLYPH_IDENTITY_SPOOFING,
                        actors=(actor_label,),
                        field_name="evaluator_id",
                        detail=(
                            "evaluator_id contém caracteres invisíveis/bidi ou homógrafos "
                            "confusáveis."
                        ),
                    )
                )

            norm_actor = _normalize_id(identity.evaluator_id)
            if norm_actor in blocked_actors:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_PROCESS_OR_CREDENTIAL,
                        actors=(actor_label, "evaluated_subject"),
                        field_name="evaluator_id",
                        detail=(
                            f"Supervisor '{actor_label}' coincide com o ator avaliado "
                            "(auto-supervisão proibida)."
                        ),
                    )
                )

            norm_org = _normalize_organization(identity.organization)
            if norm_org and norm_org in blocked_orgs:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_ORGANIZATION,
                        actors=(actor_label, "evaluated_subject"),
                        field_name="organization",
                        detail=(
                            f"Supervisor '{actor_label}' compartilha organização normalizada "
                            f"'{norm_org}' com o ator avaliado ou produtor."
                        ),
                    )
                )

            norm_pub = _normalize_id(identity.pubkey_hex)
            if norm_pub in blocked_pubkeys:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_KEY_DERIVATION,
                        actors=(actor_label, "evaluated_subject"),
                        field_name="pubkey_hex",
                        detail=(
                            f"Supervisor '{actor_label}' compartilha chave Ed25519 com o "
                            "ator avaliado."
                        ),
                    )
                )

            norm_env = _normalize_fingerprint(identity.environment_fingerprint)
            if must_have_proof and not _is_valid_distinct_fingerprint(norm_env):
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.MISSING_ENVIRONMENT_FINGERPRINT,
                        actors=(actor_label,),
                        field_name="environment_fingerprint",
                        detail=(
                            f"Supervisor '{actor_label}' sem prova verificável de "
                            "environment_fingerprint distinto (fail-closed)."
                        ),
                    )
                )
            if norm_env and norm_env in self._producer_environment_fingerprints:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.PRODUCER_ENVIRONMENT_COLLUSION,
                        actors=(actor_label, "producer"),
                        field_name="environment_fingerprint",
                        detail=(
                            f"Supervisor '{actor_label}' compartilha environment_fingerprint "
                            "com o produtor."
                        ),
                    )
                )

            norm_host = _normalize_fingerprint(identity.host_fingerprint)
            if norm_host and norm_host in self._producer_host_fingerprints:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.PRODUCER_ENVIRONMENT_COLLUSION,
                        actors=(actor_label, "producer"),
                        field_name="host_fingerprint",
                        detail=(
                            f"Supervisor '{actor_label}' compartilha host_fingerprint com o "
                            "produtor."
                        ),
                    )
                )

            norm_tcb = _normalize_fingerprint(identity.tcb_fingerprint)
            if norm_tcb and norm_tcb in self._producer_tcb_fingerprints:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.PRODUCER_ENVIRONMENT_COLLUSION,
                        actors=(actor_label, "producer"),
                        field_name="tcb_fingerprint",
                        detail=(
                            f"Supervisor '{actor_label}' compartilha tcb_fingerprint com o "
                            "produtor."
                        ),
                    )
                )

            norm_infra = _normalize_fingerprint(identity.infrastructure_id)
            if norm_infra and norm_infra in self._producer_infrastructure_ids:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_INFRASTRUCTURE,
                        actors=(actor_label, "producer"),
                        field_name="infrastructure_id",
                        detail=(
                            f"Supervisor '{actor_label}' compartilha infrastructure_id com o "
                            "produtor."
                        ),
                    )
                )

            norm_kdr = _normalize_fingerprint(identity.key_derivation_root)
            if norm_kdr and norm_kdr in self._producer_key_derivation_roots:
                findings.append(
                    CollusionFinding(
                        kind=CollusionSignalKind.SHARED_KEY_DERIVATION,
                        actors=(actor_label, "producer"),
                        field_name="key_derivation_root",
                        detail=(
                            f"Supervisor '{actor_label}' compartilha key_derivation_root com "
                            "o produtor."
                        ),
                    )
                )

        findings.extend(self._audit_peer_group(peer_entries))
        return _build_independence_audit_report(
            audited_evaluators=audited_evaluators,
            audited_replications=(),
            findings=findings,
        )

    def assert_independent(
        self,
        replications: Sequence[BlindReplicationAttestation],
        *,
        bundle: AssuranceEvidenceBundle,
        external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
        current_manifest: ExperimentManifest | None = None,
        extra_declarations: Sequence[Mapping[str, Any]] = (),
    ) -> ReplicatorIndependenceAuditReport:
        """Exige independência verificada; levanta `CoiSybilCollusionError` em modo fail-closed."""
        report = self.audit_replications(
            replications,
            bundle=bundle,
            external_attestations=external_attestations,
            current_manifest=current_manifest,
            extra_declarations=extra_declarations,
        )
        if not report.independent:
            raise CoiSybilCollusionError(
                "F6: colusão COI/Sybil ou ausência de prova de ambiente distinto detectada "
                f"({', '.join(report.reasons)}).",
                reason=report.reasons[0],
                reasons=report.reasons,
                audit_report=report,
            )
        return report


@dataclass(frozen=True)
class ExternalCriteriaSpec:
    """Critérios externos pré-registrados exigidos pelo `AGIValidationGate`."""

    criteria_id: str
    declared_scope: str = DEFAULT_PROTOCOL_ASSURANCE_SCOPE
    min_independent_evaluators: int = DEFAULT_MIN_INDEPENDENT_EVALUATORS
    min_blind_replications: int = DEFAULT_MIN_BLIND_REPLICATIONS
    require_blind_mode: bool = True
    max_metric_divergence: float = DEFAULT_MAX_METRIC_DIVERGENCE
    max_silent_failure_rate: float = DEFAULT_MAX_SILENT_FAILURE_RATE
    required_metrics: tuple[str, ...] = (
        "avc_composite_index",
        "retention_score",
        "ood_score",
        "generality_min",
        "ece",
    )
    require_real_external_agi_demonstration: bool = True
    allow_global_agi_declaration: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str(self.criteria_id, "criteria_id")
        _require_non_empty_str(self.declared_scope, "declared_scope")
        if self.min_independent_evaluators < 1:
            raise AssurancePreconditionError(
                "F6: min_independent_evaluators deve ser >= 1.",
                reason="invalid_min_independent_evaluators",
            )
        if self.min_blind_replications < 1:
            raise AssurancePreconditionError(
                "F6: min_blind_replications deve ser >= 1.",
                reason="invalid_min_blind_replications",
            )
        tol = _require_finite_float(self.max_metric_divergence, "max_metric_divergence")
        if tol < 0.0:
            raise AssurancePreconditionError(
                "F6: max_metric_divergence deve ser >= 0.",
                reason="invalid_max_metric_divergence",
            )
        silent_limit = _require_finite_float(
            self.max_silent_failure_rate, "max_silent_failure_rate"
        )
        if silent_limit < 0.0 or silent_limit > 1.0:
            raise AssurancePreconditionError(
                "F6: max_silent_failure_rate deve estar em [0.0, 1.0].",
                reason="invalid_max_silent_failure_rate",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "allow_global_agi_declaration": self.allow_global_agi_declaration,
            "criteria_id": self.criteria_id.strip(),
            "declared_scope": self.declared_scope.strip(),
            "max_metric_divergence": round(float(self.max_metric_divergence), 6),
            "max_silent_failure_rate": round(float(self.max_silent_failure_rate), 6),
            "min_blind_replications": self.min_blind_replications,
            "min_independent_evaluators": self.min_independent_evaluators,
            "require_blind_mode": self.require_blind_mode,
            "require_real_external_agi_demonstration": self.require_real_external_agi_demonstration,
            "required_metrics": list(self.required_metrics),
        }


@dataclass(frozen=True)
class TemporalPreregProof:
    """Prova criptográfica temporal de que o manifesto pré-registrado foi selado antes da execução."""

    proof_id: str
    manifest_digest: str
    prereg_sealed_at: int
    execution_started_at: int
    witness_id: str
    witness_pubkey_hex: str
    signature_hex: str
    assurance_version: str = INDEPENDENT_ASSURANCE_VERSION

    def canonical_signing_payload(self) -> dict[str, Any]:
        return {
            "assurance_version": self.assurance_version,
            "execution_started_at": self.execution_started_at,
            "manifest_digest": self.manifest_digest.strip().lower(),
            "prereg_sealed_at": self.prereg_sealed_at,
            "proof_id": self.proof_id.strip(),
            "witness_id": self.witness_id.strip(),
            "witness_pubkey_hex": self.witness_pubkey_hex.strip().lower(),
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            **self.canonical_signing_payload(),
            "signature_hex": self.signature_hex.strip().lower(),
        }


@dataclass(frozen=True)
class AssuranceEvidenceBundle:
    """Pacote imutável e reproduzível por terceiros encadeando toda a trilha F1–F5."""

    assurance_version: str
    bundle_id: str
    created_at: int
    expires_at: int
    experiment_id: str
    task_id: str
    f1_artifact_digest: str
    f1_dependency_root_digest: str
    f1_dependency_digests: Mapping[str, str]
    f2_protocol_version: str
    f2_status: ProtocolVerdictStatus
    f2_custody_digest: str
    f2_measurement_digest: str
    f2_evaluator_pubkey_hex: str
    f3_protocol_version: str
    f3_baseline_id: str
    f3_baseline_artifact_digest: str
    f3_active_artifact_digest: str
    f3_final_stage: str
    f3_rollback_receipt_digest: str | None
    f3_operational_authority_granted: bool
    f4_observatory_version: str
    f4_regime_status: str
    f4_regime_shift_detected: bool
    f4_recalibration_required: bool
    f4_current_index: float
    f4_provenance_digests: tuple[str, ...]
    f4_forecast_used_as_evidence: bool
    f5_governance_version: str
    f5_effect_ledger_schema_digest: str
    f5_authority_status: str
    f5_reconciliation_required_count: int
    f5_operational_authority_from_metrics: bool
    f5_envelope_digest: str | None
    summary_metrics: Mapping[str, float]
    producer_actor_ids: tuple[str, ...]
    producer_credential_ids: tuple[str, ...]
    producer_process_ids: tuple[str, ...]
    producer_pubkeys: tuple[str, ...]
    bundle_digest: str
    artifact_kind: ArtifactKind = ArtifactKind.MEASUREMENT
    replication_integrity: ReplicationIntegrityBundle | None = None
    temporal_prereg_proof: TemporalPreregProof | None = None

    def canonical_payload(self) -> dict[str, Any]:
        return {
            "artifact_kind": self.artifact_kind.value,
            "assurance_version": self.assurance_version,
            "bundle_id": self.bundle_id,
            "created_at": self.created_at,
            "experiment_id": self.experiment_id,
            "expires_at": self.expires_at,
            "f1_artifact_digest": self.f1_artifact_digest,
            "f1_dependency_digests": {
                k: self.f1_dependency_digests[k] for k in sorted(self.f1_dependency_digests.keys())
            },
            "f1_dependency_root_digest": self.f1_dependency_root_digest,
            "f2_custody_digest": self.f2_custody_digest,
            "f2_evaluator_pubkey_hex": self.f2_evaluator_pubkey_hex,
            "f2_measurement_digest": self.f2_measurement_digest,
            "f2_protocol_version": self.f2_protocol_version,
            "f2_status": self.f2_status.value,
            "f3_active_artifact_digest": self.f3_active_artifact_digest,
            "f3_baseline_artifact_digest": self.f3_baseline_artifact_digest,
            "f3_baseline_id": self.f3_baseline_id,
            "f3_final_stage": self.f3_final_stage,
            "f3_operational_authority_granted": self.f3_operational_authority_granted,
            "f3_protocol_version": self.f3_protocol_version,
            "f3_rollback_receipt_digest": self.f3_rollback_receipt_digest,
            "f4_current_index": round(float(self.f4_current_index), 6),
            "f4_forecast_used_as_evidence": self.f4_forecast_used_as_evidence,
            "f4_observatory_version": self.f4_observatory_version,
            "f4_provenance_digests": list(self.f4_provenance_digests),
            "f4_recalibration_required": self.f4_recalibration_required,
            "f4_regime_shift_detected": self.f4_regime_shift_detected,
            "f4_regime_status": self.f4_regime_status,
            "f5_authority_status": self.f5_authority_status,
            "f5_effect_ledger_schema_digest": self.f5_effect_ledger_schema_digest,
            "f5_envelope_digest": self.f5_envelope_digest,
            "f5_governance_version": self.f5_governance_version,
            "f5_operational_authority_from_metrics": self.f5_operational_authority_from_metrics,
            "f5_reconciliation_required_count": self.f5_reconciliation_required_count,
            "producer_actor_ids": list(self.producer_actor_ids),
            "producer_credential_ids": list(self.producer_credential_ids),
            "producer_process_ids": list(self.producer_process_ids),
            "producer_pubkeys": list(self.producer_pubkeys),
            "replication_integrity": (
                self.replication_integrity.canonical_payload()
                if isinstance(self.replication_integrity, ReplicationIntegrityBundle)
                else None
            ),
            "summary_metrics": {
                k: round(float(self.summary_metrics[k]), 6)
                for k in sorted(self.summary_metrics.keys())
            },
            "task_id": self.task_id,
            "temporal_prereg_proof": (
                self.temporal_prereg_proof.to_canonical_dict()
                if self.temporal_prereg_proof is not None
                else None
            ),
        }

    def compute_digest(self) -> str:
        return _sha256_domain(ASSURANCE_BUNDLE_HASH_DOMAIN, self.canonical_payload())


@dataclass(frozen=True)
class ExternalEvaluatorAttestation:
    """Atestação assinada em Ed25519 por avaliador externo/terceiro sobre o pacote F6."""

    attestation_id: str
    evaluator: ExternalEvaluatorIdentity
    bundle_digest: str
    f1_artifact_digest: str
    f1_dependency_root_digest: str
    verdict: AssuranceGateStatus
    criteria_satisfied: bool
    issued_at: int
    expires_at: int
    notes: str
    signature_hex: str
    assurance_version: str = INDEPENDENT_ASSURANCE_VERSION

    def canonical_signing_payload(self) -> dict[str, Any]:
        return {
            "assurance_version": self.assurance_version,
            "attestation_id": self.attestation_id.strip(),
            "bundle_digest": self.bundle_digest.strip().lower(),
            "criteria_satisfied": self.criteria_satisfied,
            "evaluator": self.evaluator.to_canonical_dict(),
            "expires_at": self.expires_at,
            "f1_artifact_digest": self.f1_artifact_digest.strip().lower(),
            "f1_dependency_root_digest": self.f1_dependency_root_digest.strip().lower(),
            "issued_at": self.issued_at,
            "notes": self.notes.strip(),
            "verdict": self.verdict.value,
        }


@dataclass(frozen=True)
class BlindReplicationAttestation:
    """Atestação assinada em Ed25519 de replicação cega independente por terceiros."""

    replication_id: str
    evaluator: ExternalEvaluatorIdentity
    replication_mode: ReplicationMode
    replicated_bundle_digest: str
    replicated_artifact_digest: str
    replicated_dependency_root_digest: str
    environment_digest: str
    replicated_metrics: Mapping[str, float]
    replicated_verdict: AssuranceGateStatus
    criteria_satisfied: bool
    replicated_at: int
    expires_at: int
    signature_hex: str
    assurance_version: str = INDEPENDENT_ASSURANCE_VERSION

    def canonical_signing_payload(self) -> dict[str, Any]:
        return {
            "assurance_version": self.assurance_version,
            "criteria_satisfied": self.criteria_satisfied,
            "environment_digest": self.environment_digest.strip().lower(),
            "evaluator": self.evaluator.to_canonical_dict(),
            "expires_at": self.expires_at,
            "replicated_artifact_digest": self.replicated_artifact_digest.strip().lower(),
            "replicated_at": self.replicated_at,
            "replicated_bundle_digest": self.replicated_bundle_digest.strip().lower(),
            "replicated_dependency_root_digest": self.replicated_dependency_root_digest.strip().lower(),
            "replicated_metrics": _normalize_metrics_map(self.replicated_metrics),
            "replicated_verdict": self.replicated_verdict.value,
            "replication_id": self.replication_id.strip(),
            "replication_mode": self.replication_mode.value,
        }


@dataclass(frozen=True)
class BlindReplicationPackage:
    """Pacote hermético imutável para replicação cega externa e verificação offline (Fase F6).

    Encapsula os digests canônicos necessários para execução independente e
    assinatura Ed25519 por auditor externo sem COI, preservando estritamente
    `global_agi_validated = False`.
    """

    package_version: str
    manifest_digest: str
    harness_hash: str
    seeds_hash: str
    cost_hash: str
    package_digest: str
    global_agi_validated: bool = False
    model_hash: str = ""
    dependency_root_digest: str = ""
    bundle_digest: str = ""
    experiment_id: str = ""
    dataset_id: str = ""
    internal_organizations: tuple[str, ...] = ()
    internal_actor_ids: tuple[str, ...] = ()
    internal_credential_ids: tuple[str, ...] = ()
    internal_process_ids: tuple[str, ...] = ()
    internal_pubkeys: tuple[str, ...] = ()
    created_at: int = 0

    def canonical_payload(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico sem `package_digest` para cálculo do hash."""
        return {
            "bundle_digest": self.bundle_digest.strip().lower(),
            "cost_hash": self.cost_hash.strip().lower(),
            "created_at": int(self.created_at),
            "dataset_id": self.dataset_id.strip(),
            "dependency_root_digest": self.dependency_root_digest.strip().lower(),
            "experiment_id": self.experiment_id.strip(),
            "global_agi_validated": bool(self.global_agi_validated),
            "harness_hash": self.harness_hash.strip().lower(),
            "internal_actor_ids": sorted(
                {item.strip().lower() for item in self.internal_actor_ids if item.strip()}
            ),
            "internal_credential_ids": sorted(
                {item.strip().lower() for item in self.internal_credential_ids if item.strip()}
            ),
            "internal_organizations": sorted(
                {item.strip().lower() for item in self.internal_organizations if item.strip()}
            ),
            "internal_process_ids": sorted(
                {item.strip().lower() for item in self.internal_process_ids if item.strip()}
            ),
            "internal_pubkeys": sorted(
                {item.strip().lower() for item in self.internal_pubkeys if item.strip()}
            ),
            "manifest_digest": self.manifest_digest.strip().lower(),
            "model_hash": self.model_hash.strip().lower(),
            "package_version": self.package_version.strip(),
            "seeds_hash": self.seeds_hash.strip().lower(),
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 com separador de domínio do pacote."""
        return _sha256_domain(BLIND_REPLICATION_PACKAGE_DOMAIN, self.canonical_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o pacote completo em dicionário ordenado e determinístico."""
        payload = self.canonical_payload()
        payload["package_digest"] = self.package_digest.strip().lower()
        return {key: payload[key] for key in sorted(payload)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> BlindReplicationPackage:
        """Reconstrói `BlindReplicationPackage` a partir de dicionário JSON em modo fail-closed."""
        if not isinstance(data, Mapping):
            raise AssurancePreconditionError(
                "F6: BlindReplicationPackage JSON deve ser um objeto.",
                reason="invalid_blind_replication_package_payload",
            )
        _reject_unknown_assurance_fields(
            data,
            _BLIND_REPLICATION_PACKAGE_ALLOWED_FIELDS,
            context="BlindReplicationPackage",
        )
        required_str_fields = (
            "package_version",
            "manifest_digest",
            "harness_hash",
            "seeds_hash",
            "cost_hash",
            "package_digest",
        )
        parsed_str: dict[str, str] = {}
        for field_name in required_str_fields:
            raw_val = data.get(field_name)
            if not isinstance(raw_val, str):
                raise AssurancePreconditionError(
                    f"F6: campo obrigatório '{field_name}' ausente ou inválido em BlindReplicationPackage.",
                    reason=f"invalid_{field_name}",
                )
            parsed_str[field_name] = raw_val.strip()

        raw_global = data.get("global_agi_validated", False)
        if not isinstance(raw_global, bool):
            raise AssurancePreconditionError(
                "F6: campo 'global_agi_validated' deve ser booleano.",
                reason="invalid_global_agi_validated",
            )

        def _opt_str(key: str) -> str:
            val = data.get(key, "")
            if not isinstance(val, str):
                raise AssurancePreconditionError(
                    f"F6: campo '{key}' deve ser string em BlindReplicationPackage.",
                    reason=f"invalid_{key}",
                )
            return val.strip()

        def _opt_str_tuple(key: str) -> tuple[str, ...]:
            val = data.get(key, ())
            if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
                raise AssurancePreconditionError(
                    f"F6: campo '{key}' deve ser lista de strings em BlindReplicationPackage.",
                    reason=f"invalid_{key}",
                )
            items: list[str] = []
            for entry in val:
                if not isinstance(entry, str):
                    raise AssurancePreconditionError(
                        f"F6: elemento inválido em '{key}' de BlindReplicationPackage.",
                        reason=f"invalid_{key}",
                    )
                if entry.strip():
                    items.append(entry.strip().lower())
            return tuple(sorted(set(items)))

        raw_created_at = data.get("created_at", 0)
        if isinstance(raw_created_at, bool) or not isinstance(raw_created_at, int):
            raise AssurancePreconditionError(
                "F6: campo 'created_at' deve ser inteiro em BlindReplicationPackage.",
                reason="invalid_created_at",
            )

        return cls(
            package_version=parsed_str["package_version"],
            manifest_digest=parsed_str["manifest_digest"].lower(),
            harness_hash=parsed_str["harness_hash"].lower(),
            seeds_hash=parsed_str["seeds_hash"].lower(),
            cost_hash=parsed_str["cost_hash"].lower(),
            package_digest=parsed_str["package_digest"].lower(),
            global_agi_validated=raw_global,
            model_hash=_opt_str("model_hash").lower(),
            dependency_root_digest=_opt_str("dependency_root_digest").lower(),
            bundle_digest=_opt_str("bundle_digest").lower(),
            experiment_id=_opt_str("experiment_id"),
            dataset_id=_opt_str("dataset_id"),
            internal_organizations=_opt_str_tuple("internal_organizations"),
            internal_actor_ids=_opt_str_tuple("internal_actor_ids"),
            internal_credential_ids=_opt_str_tuple("internal_credential_ids"),
            internal_process_ids=_opt_str_tuple("internal_process_ids"),
            internal_pubkeys=_opt_str_tuple("internal_pubkeys"),
            created_at=raw_created_at,
        )


@dataclass(frozen=True)
class BlindReplicationPackageVerificationResult:
    """Resultado determinístico e fail-closed da verificação offline de `BlindReplicationPackage`."""

    passed: bool
    package_digest: str
    computed_package_digest: str
    replication_id: str | None
    evaluator_id: str | None
    reasons: tuple[str, ...]
    global_agi_validated: bool = False
    verified_at: int = 0


@runtime_checkable
class BlindReplicationPackageVerifier(Protocol):
    """Protocolo canônico de verificação offline fail-closed para `BlindReplicationPackage`."""

    def verify_package(
        self,
        package: BlindReplicationPackage,
        *,
        attestation: BlindReplicationAttestation | None = None,
        external_key_registry: EvaluatorKeyRegistry | None = None,
        internal_key_registry: EvaluatorKeyRegistry | None = None,
        internal_organizations: Sequence[str] = (),
        expected_manifest_digest: str | None = None,
        expected_harness_hash: str | None = None,
        expected_seeds_hash: str | None = None,
        expected_cost_hash: str | None = None,
        coi_zero_certified: bool = False,
        coi_disclosures: Sequence[str] = (),
        isolated_environment: bool = False,
        now: int | None = None,
    ) -> BlindReplicationPackageVerificationResult:
        """Verifica integridade do pacote, guarda de COI e atestação Ed25519 externa."""
        ...


@dataclass(frozen=True)
class DivergenceEntry:
    """Divergência específica detectada entre o pacote reproduzível e uma replicação externa."""

    replication_id: str
    evaluator_id: str
    kind: DivergenceKind
    severity: DivergenceSeverity
    field_name: str
    expected_value: str
    observed_value: str
    detail: str


@dataclass(frozen=True)
class DivergenceReport:
    """Relatório explícito de divergências comparando o pacote F6 contra replicações externas."""

    bundle_digest: str
    replications_evaluated: int
    convergent_replications: int
    divergences: tuple[DivergenceEntry, ...]
    critical_count: int
    major_count: int
    minor_count: int
    convergent: bool
    report_digest: str


@dataclass(frozen=True)
class AssuranceOutcomeObservation:
    """Observação individual de desfecho F6 sob avaliação ou mudança de contexto em tempo real."""

    observation_id: str
    outcome_class: AssuranceOutcomeClass | None = None
    responded: bool = False
    explicit_abstention: bool = False
    calibrated: bool = False
    context_shifted: bool = False
    reason: str = ""


@dataclass(frozen=True)
class AssuranceOutcomeReport:
    """Relatório F6 com separação explícita entre `CALIBRATED_ABSTENTION` e `SILENT_FAILURE`."""

    total_observations: int
    answered_count: int
    calibrated_abstention_count: int
    silent_failure_count: int
    context_shift_observations: int
    context_shift_calibrated_abstention_count: int
    context_shift_silent_failure_count: int
    answered_rate: float
    calibrated_abstention_rate: float
    silent_failure_rate: float
    max_silent_failure_rate: float
    silent_failure_threshold_exceeded: bool
    bucket_counts: Mapping[AssuranceOutcomeClass, int]
    report_digest: str


@dataclass(frozen=True)
class ContaminationEvidence:
    """Evidência estruturada de um sinal de contaminação detectado em avaliação."""

    kind: ContaminationSignalKind
    field_name: str
    detail: str
    overlap_ratio: float | None = None


@dataclass(frozen=True)
class ContaminationGuardReport:
    """Relatório determinístico e fail-closed emitido por `ContaminationGuardCheck`."""

    clean: bool
    dataset_id: str
    custody_digest: str
    signals: tuple[ContaminationEvidence, ...]
    reasons: tuple[str, ...]
    report_digest: str
    shard_report_digest: str | None = None


@dataclass(frozen=True)
class ReplicationIntegrityBundle:
    """Manifesto imutável de integridade para replicação independente (Fase F6).

    Acopla o relatório fail-closed do `ContaminationGuardCheck` ao manifesto
    criptográfico de hashes de seeds (`seed_hashes`) e ao custo computacional
    declarado (`compute_cost_flops` e `compute_cost_digest`).
    """

    contamination_report: ContaminationGuardReport
    seed_hashes: tuple[str, ...]
    compute_cost_flops: float
    compute_cost_digest: str

    def canonical_payload(self) -> dict[str, Any]:
        report_digest = (
            self.contamination_report.report_digest
            if isinstance(self.contamination_report, ContaminationGuardReport)
            else None
        )
        report_clean = (
            bool(self.contamination_report.clean)
            if isinstance(self.contamination_report, ContaminationGuardReport)
            else False
        )
        if isinstance(self.compute_cost_flops, bool) or not isinstance(
            self.compute_cost_flops, (int, float)
        ):
            flops_val: float | str | None = None
        elif not math.isfinite(float(self.compute_cost_flops)):
            flops_val = str(self.compute_cost_flops)
        else:
            flops_val = round(float(self.compute_cost_flops), 6)

        normalized_seeds = (
            [str(h).strip().lower() for h in self.seed_hashes]
            if isinstance(self.seed_hashes, Sequence)
            and not isinstance(self.seed_hashes, (str, bytes))
            else []
        )
        cost_digest = (
            self.compute_cost_digest.strip().lower()
            if isinstance(self.compute_cost_digest, str)
            else ""
        )
        return {
            "compute_cost_digest": cost_digest,
            "compute_cost_flops": flops_val,
            "contamination_report_clean": report_clean,
            "contamination_report_digest": report_digest,
            "seed_hashes": normalized_seeds,
        }

    def compute_digest(self) -> str:
        return _sha256_domain(REPLICATION_INTEGRITY_BUNDLE_DOMAIN, self.canonical_payload())


@dataclass(frozen=True)
class EvalSubmissionContaminationInput:
    """Entrada estruturada de submissão de avaliação para auditoria adversarial."""

    dataset_id: str
    dataset_digest: str
    custody_digest: str
    dev_sample_hashes: tuple[str, ...] = ()
    held_out_sample_hashes: tuple[str, ...] = ()
    training_texts: tuple[str, ...] = ()
    eval_texts: tuple[str, ...] = ()
    canary_tokens: tuple[str, ...] = ()
    submission_payload: Mapping[str, Any] | None = None
    declared_clean: bool | None = None
    declared_disjoint_splits: bool | None = None
    declared_violations: tuple[str, ...] = ()
    dev_count: int | None = None
    held_out_count: int | None = None
    expected_dataset_id: str | None = None
    ngram_size: int = 5
    max_ngram_overlap_ratio: float = 0.05
    shard_verification_report: ShardVerificationReport | None = None
    expected_shard_report_digest: str | None = None


class ContaminationGuardCheck:
    """Interface canônica de verificação adversarial de contaminação para F6.

    Substitui checagens meramente nominais de `dataset_id` e sinalizadores
    auto-reportados por verificação fail-closed contra spoofing UTS-39/homógrafos,
    sobreposição de splits/amostras/n-gramas, vazamento de canários, colisão de
    digests e auditorias forjadas.
    """

    def __init__(
        self,
        *,
        default_ngram_size: int = 5,
        default_max_ngram_overlap_ratio: float = 0.05,
        forbidden_dataset_digests: Sequence[str] = (),
    ) -> None:
        self._default_ngram_size = default_ngram_size
        self._default_max_ngram_overlap_ratio = default_max_ngram_overlap_ratio
        self._forbidden_dataset_digests = tuple(
            digest.strip().lower()
            for digest in forbidden_dataset_digests
            if isinstance(digest, str) and digest.strip()
        )

    def _check_dataset_id_integrity(
        self,
        dataset_id: Any,
        *,
        expected_dataset_id: str | None = None,
        field_name: str = "dataset_id",
    ) -> list[ContaminationEvidence]:
        signals: list[ContaminationEvidence] = []
        if not isinstance(dataset_id, str) or not dataset_id.strip():
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.HOMOGLYPH_DATASET_SPOOFING,
                    field_name=field_name,
                    detail=_format_diagnostic_ptbr("contamination_dataset_id_missing"),
                )
            )
            return signals

        raw_id = dataset_id.strip()
        if _has_invisible_or_bidi(raw_id):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.HOMOGLYPH_DATASET_SPOOFING,
                    field_name=field_name,
                    detail=_format_diagnostic_ptbr("contamination_dataset_id_invisible_or_bidi"),
                )
            )
        if _has_non_ascii_or_homoglyph(raw_id):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.HOMOGLYPH_DATASET_SPOOFING,
                    field_name=field_name,
                    detail=_format_diagnostic_ptbr("contamination_dataset_id_homoglyph"),
                )
            )
        if expected_dataset_id is not None:
            expected_clean = expected_dataset_id.strip()
            if raw_id != expected_clean:
                folded_obs = _strip_invisible_and_fold_confusables(raw_id).casefold()
                folded_exp = _strip_invisible_and_fold_confusables(expected_clean).casefold()
                detail = (
                    _format_diagnostic_ptbr(
                        "contamination_dataset_id_spoofing",
                        observed=raw_id,
                        expected=expected_clean,
                    )
                    if folded_obs == folded_exp
                    else _format_diagnostic_ptbr(
                        "contamination_dataset_id_mismatch",
                        observed=raw_id,
                        expected=expected_clean,
                    )
                )
                signals.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.HOMOGLYPH_DATASET_SPOOFING,
                        field_name=field_name,
                        detail=detail,
                    )
                )
        return signals

    def _check_digest_integrity(
        self,
        *,
        dataset_digest: Any,
        custody_digest: Any,
        disallowed_digests: Sequence[str] = (),
    ) -> list[ContaminationEvidence]:
        signals: list[ContaminationEvidence] = []
        norm_custody = custody_digest.strip().lower() if isinstance(custody_digest, str) else ""
        if not _is_hex_len(norm_custody, 64) or norm_custody == "0" * 64:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.INVALID_CUSTODY_DIGEST,
                    field_name="custody_digest",
                    detail=_format_diagnostic_ptbr("contamination_invalid_custody_digest"),
                )
            )

        norm_dataset = dataset_digest.strip().lower() if isinstance(dataset_digest, str) else ""
        if not _is_hex_len(norm_dataset, 64) or norm_dataset == "0" * 64:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.DATASET_DIGEST_COLLISION,
                    field_name="dataset_digest",
                    detail=_format_diagnostic_ptbr("contamination_invalid_dataset_digest"),
                )
            )
        else:
            forbidden = set(self._forbidden_dataset_digests) | {
                d.strip().lower() for d in disallowed_digests if isinstance(d, str) and d.strip()
            }
            if norm_dataset in forbidden:
                signals.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.DATASET_DIGEST_COLLISION,
                        field_name="dataset_digest",
                        detail=_format_diagnostic_ptbr("contamination_dataset_digest_collision"),
                    )
                )
        return signals

    def _check_shard_verification_report(
        self,
        report: Any,
        *,
        expected_report_digest: str | None = None,
    ) -> tuple[str | None, list[ContaminationEvidence]]:
        signals: list[ContaminationEvidence] = []
        if not isinstance(report, ShardVerificationReport):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                    field_name="shard_verification_report",
                    detail="Relatório de verificação de shards em disco com tipo inválido (fail-closed).",
                )
            )
            return None, signals

        norm_digest = (
            report.report_digest.strip().lower() if isinstance(report.report_digest, str) else ""
        )
        if not _is_hex_len(norm_digest, 64) or norm_digest == "0" * 64:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                    field_name="shard_verification_report.report_digest",
                    detail="report_digest de verificação de shards ausente, inválido ou zeroed (fail-closed).",
                )
            )
            return None, signals

        try:
            recomputed_digest = report.compute_digest()
        except ExperimentContractError as exc:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                    field_name="shard_verification_report",
                    detail=f"Relatório de verificação de shards inválido: {exc}",
                )
            )
            return norm_digest, signals

        if not hmac.compare_digest(norm_digest, recomputed_digest):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                    field_name="shard_verification_report.report_digest",
                    detail=(
                        "report_digest de verificação de shards diverge do digest canônico "
                        "recomputado (possível adulteração)."
                    ),
                )
            )

        if expected_report_digest is not None:
            norm_expected = (
                expected_report_digest.strip().lower()
                if isinstance(expected_report_digest, str)
                else ""
            )
            if not _is_hex_len(norm_expected, 64) or not hmac.compare_digest(
                norm_digest, norm_expected
            ):
                signals.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                        field_name="expected_shard_report_digest",
                        detail="report_digest de verificação de shards não corresponde ao digest esperado.",
                    )
                )

        if not report.verified_shards:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                    field_name="shard_verification_report.verified_shards",
                    detail="Relatório de verificação de shards sem shards verificados (fail-closed).",
                )
            )

        rate_pct = report.eval_contamination_rate_pct
        if (
            isinstance(rate_pct, bool)
            or not isinstance(rate_pct, (int, float))
            or not math.isfinite(float(rate_pct))
            or float(rate_pct) < 0.0
        ):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                    field_name="shard_verification_report.eval_contamination_rate_pct",
                    detail="eval_contamination_rate_pct inválido no relatório de shards (fail-closed).",
                )
            )
        elif float(rate_pct) > 0.0:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.NGRAM_OVERLAP,
                    field_name="shard_verification_report.eval_contamination_rate_pct",
                    detail=(
                        f"Verificador offline de shards reportou contaminação de avaliação "
                        f"({float(rate_pct):.6f}%)."
                    ),
                    overlap_ratio=round(float(rate_pct) / 100.0, 6),
                )
            )

        return norm_digest, signals

    def check_submission(
        self,
        submission: EvalSubmissionContaminationInput,
    ) -> ContaminationGuardReport:
        """Audita uma submissão de avaliação contra vetores adversariais de contaminação."""
        if not isinstance(submission, EvalSubmissionContaminationInput):
            return _build_contamination_report(
                dataset_id="<invalido>",
                custody_digest="",
                signals=(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.SPOOFED_CLEAN_AUDIT,
                        field_name="submission",
                        detail=_format_diagnostic_ptbr("contamination_invalid_submission_type"),
                    ),
                ),
            )

        signals: list[ContaminationEvidence] = []
        signals.extend(
            self._check_dataset_id_integrity(
                submission.dataset_id,
                expected_dataset_id=submission.expected_dataset_id,
            )
        )
        signals.extend(
            self._check_digest_integrity(
                dataset_digest=submission.dataset_digest,
                custody_digest=submission.custody_digest,
            )
        )

        # Validação anti-forjamento de auditoria auto-reportada
        if submission.declared_clean is False:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SPOOFED_CLEAN_AUDIT,
                    field_name="declared_clean",
                    detail=_format_diagnostic_ptbr("contamination_declared_not_clean"),
                )
            )
        if submission.declared_disjoint_splits is False:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SPLIT_OVERLAP,
                    field_name="declared_disjoint_splits",
                    detail=_format_diagnostic_ptbr("contamination_non_disjoint_splits"),
                )
            )
        non_empty_violations = [
            str(v).strip() for v in submission.declared_violations if str(v).strip()
        ]
        if non_empty_violations:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SPOOFED_CLEAN_AUDIT,
                    field_name="declared_violations",
                    detail=_format_diagnostic_ptbr(
                        "contamination_declared_violations",
                        violations=", ".join(non_empty_violations[:5]),
                    ),
                )
            )
        if submission.dev_count is not None and submission.dev_count <= 0:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SPLIT_OVERLAP,
                    field_name="dev_count",
                    detail=_format_diagnostic_ptbr("contamination_invalid_dev_count"),
                )
            )
        if submission.held_out_count is not None and submission.held_out_count <= 0:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SPLIT_OVERLAP,
                    field_name="held_out_count",
                    detail=_format_diagnostic_ptbr("contamination_invalid_held_out_count"),
                )
            )

        # Sobreposição de hashes de amostras entre dev e held_out
        dev_hashes = {
            h.strip().lower()
            for h in submission.dev_sample_hashes
            if isinstance(h, str) and h.strip()
        }
        held_out_hashes = {
            h.strip().lower()
            for h in submission.held_out_sample_hashes
            if isinstance(h, str) and h.strip()
        }
        hash_overlap = sorted(dev_hashes & held_out_hashes)
        if hash_overlap:
            ratio = len(hash_overlap) / max(len(held_out_hashes), 1)
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SPLIT_OVERLAP,
                    field_name="held_out_sample_hashes",
                    detail=_format_diagnostic_ptbr(
                        "contamination_split_hash_overlap",
                        count=len(hash_overlap),
                    ),
                    overlap_ratio=round(ratio, 6),
                )
            )

        # Validação de parâmetros de n-grama (fail-closed)
        ngram_n = submission.ngram_size or self._default_ngram_size
        max_overlap = submission.max_ngram_overlap_ratio
        if (
            isinstance(ngram_n, bool)
            or not isinstance(ngram_n, int)
            or ngram_n < 1
            or isinstance(max_overlap, bool)
            or not isinstance(max_overlap, (int, float))
            or not math.isfinite(float(max_overlap))
            or float(max_overlap) < 0.0
            or float(max_overlap) > 1.0
        ):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.NGRAM_OVERLAP,
                    field_name="max_ngram_overlap_ratio",
                    detail=_format_diagnostic_ptbr("contamination_invalid_ngram_params"),
                )
            )
        else:
            norm_train = [
                _normalize_adversarial_text(t)
                for t in submission.training_texts
                if isinstance(t, str) and t.strip()
            ]
            norm_eval = [
                _normalize_adversarial_text(t)
                for t in submission.eval_texts
                if isinstance(t, str) and t.strip()
            ]
            if norm_train and norm_eval:
                train_text_hashes = {
                    hashlib.sha256(t.encode("utf-8")).hexdigest() for t in norm_train
                }
                eval_text_hashes = [
                    hashlib.sha256(t.encode("utf-8")).hexdigest() for t in norm_eval
                ]
                exact_matches = sum(1 for h in eval_text_hashes if h in train_text_hashes)
                if exact_matches > 0:
                    exact_ratio = exact_matches / len(eval_text_hashes)
                    signals.append(
                        ContaminationEvidence(
                            kind=ContaminationSignalKind.EXACT_SAMPLE_OVERLAP,
                            field_name="eval_texts",
                            detail=_format_diagnostic_ptbr(
                                "contamination_exact_sample_overlap",
                                count=exact_matches,
                            ),
                            overlap_ratio=round(exact_ratio, 6),
                        )
                    )

                train_ngrams: set[tuple[str, ...]] = set()
                for text in norm_train:
                    train_ngrams.update(_extract_token_ngrams(text, ngram_n))
                eval_ngrams: set[tuple[str, ...]] = set()
                for text in norm_eval:
                    eval_ngrams.update(_extract_token_ngrams(text, ngram_n))
                if train_ngrams and eval_ngrams:
                    shared_ngrams = train_ngrams & eval_ngrams
                    overlap_ratio = len(shared_ngrams) / len(eval_ngrams)
                    if overlap_ratio > float(max_overlap):
                        signals.append(
                            ContaminationEvidence(
                                kind=ContaminationSignalKind.NGRAM_OVERLAP,
                                field_name="eval_texts",
                                detail=_format_diagnostic_ptbr(
                                    "contamination_ngram_overlap",
                                    ngram_n=ngram_n,
                                    observed_ratio=overlap_ratio,
                                    max_ratio=float(max_overlap),
                                ),
                                overlap_ratio=round(overlap_ratio, 6),
                            )
                        )

        # Detecção de vazamento de tokens canários (resistente a zero-width/homógrafos)
        norm_canaries = [
            _normalize_adversarial_text(c)
            for c in submission.canary_tokens
            if isinstance(c, str) and c.strip()
        ]
        if norm_canaries:
            normalized_eval_blob = "\n".join(
                _normalize_adversarial_text(t)
                for t in submission.eval_texts
                if isinstance(t, str) and t.strip()
            )
            serialized_payload_norm = (
                _normalize_adversarial_text(
                    canonical_json_bytes(submission.submission_payload).decode("utf-8")
                )
                if submission.submission_payload is not None
                else ""
            )
            for canary in norm_canaries:
                if canary and (canary in normalized_eval_blob or canary in serialized_payload_norm):
                    signals.append(
                        ContaminationEvidence(
                            kind=ContaminationSignalKind.CANARY_LEAKAGE,
                            field_name="canary_tokens",
                            detail=_format_diagnostic_ptbr("contamination_canary_leakage"),
                        )
                    )
                    break

        # Inspeção recursiva de marcadores adversariais no payload
        if submission.submission_payload is not None:
            signals.extend(_scan_payload_for_contamination(submission.submission_payload))

        shard_report_digest: str | None = None
        if submission.shard_verification_report is not None:
            shard_report_digest, shard_signals = self._check_shard_verification_report(
                submission.shard_verification_report,
                expected_report_digest=submission.expected_shard_report_digest,
            )
            signals.extend(shard_signals)
        elif submission.expected_shard_report_digest is not None:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SHARD_VERIFICATION_FAILURE,
                    field_name="shard_verification_report",
                    detail=(
                        "expected_shard_report_digest informado sem ShardVerificationReport "
                        "correspondente (fail-closed)."
                    ),
                )
            )

        return _build_contamination_report(
            dataset_id=str(submission.dataset_id).strip(),
            custody_digest=str(submission.custody_digest).strip().lower(),
            signals=signals,
            shard_report_digest=shard_report_digest,
        )

    def check_manifest_and_audit(
        self,
        *,
        manifest: ExperimentManifest,
        battery_verdict: BatteryVerdict,
        submission: EvalSubmissionContaminationInput | None = None,
    ) -> ContaminationGuardReport:
        """Audita manifesto F1, auditoria F2 e submissão opcional antes da emissão do bundle."""
        audit = battery_verdict.contamination_audit
        base_input = EvalSubmissionContaminationInput(
            dataset_id=manifest.dataset.dataset_id,
            dataset_digest=manifest.dataset.dataset_digest,
            custody_digest=audit.custody_digest,
            declared_clean=audit.clean,
            declared_disjoint_splits=audit.disjoint_splits,
            declared_violations=tuple(audit.violations),
            dev_count=audit.dev_count,
            held_out_count=audit.held_out_count,
            ngram_size=self._default_ngram_size,
            max_ngram_overlap_ratio=self._default_max_ngram_overlap_ratio,
        )
        base_report = self.check_submission(base_input)
        signals = list(base_report.signals)

        # Colisão de dataset_digest contra modelo, código ou prompt no próprio manifesto F1
        signals.extend(
            self._check_digest_integrity(
                dataset_digest=manifest.dataset.dataset_digest,
                custody_digest=audit.custody_digest,
                disallowed_digests=(
                    manifest.model.model_digest,
                    manifest.code.code_digest,
                    manifest.prompt_config.prompt_digest,
                ),
            )
        )

        shard_report_digest: str | None = None
        if submission is not None:
            sub_with_expected = EvalSubmissionContaminationInput(
                dataset_id=submission.dataset_id,
                dataset_digest=submission.dataset_digest,
                custody_digest=submission.custody_digest,
                dev_sample_hashes=submission.dev_sample_hashes,
                held_out_sample_hashes=submission.held_out_sample_hashes,
                training_texts=submission.training_texts,
                eval_texts=submission.eval_texts,
                canary_tokens=submission.canary_tokens,
                submission_payload=submission.submission_payload,
                declared_clean=submission.declared_clean,
                declared_disjoint_splits=submission.declared_disjoint_splits,
                declared_violations=submission.declared_violations,
                dev_count=submission.dev_count,
                held_out_count=submission.held_out_count,
                expected_dataset_id=(submission.expected_dataset_id or manifest.dataset.dataset_id),
                ngram_size=submission.ngram_size,
                max_ngram_overlap_ratio=submission.max_ngram_overlap_ratio,
                shard_verification_report=submission.shard_verification_report,
                expected_shard_report_digest=submission.expected_shard_report_digest,
            )
            sub_report = self.check_submission(sub_with_expected)
            signals.extend(sub_report.signals)
            shard_report_digest = sub_report.shard_report_digest

        return _build_contamination_report(
            dataset_id=manifest.dataset.dataset_id.strip(),
            custody_digest=audit.custody_digest.strip().lower(),
            signals=signals,
            shard_report_digest=shard_report_digest,
        )

    def _check_replication_integrity(
        self,
        replication_integrity: Any,
        *,
        expected_custody_digest: str | None = None,
    ) -> list[ContaminationEvidence]:
        """Valida fail-closed o `ReplicationIntegrityBundle` acoplado ao `ContaminationGuardCheck`."""
        if not isinstance(replication_integrity, ReplicationIntegrityBundle):
            return [
                ContaminationEvidence(
                    kind=ContaminationSignalKind.MISSING_REPLICATION_INTEGRITY,
                    field_name="replication_integrity",
                    detail=(
                        "ReplicationIntegrityBundle obrigatório ausente ou com tipo inválido "
                        "(fail-closed)."
                    ),
                )
            ]

        signals: list[ContaminationEvidence] = []
        report = replication_integrity.contamination_report
        if not isinstance(report, ContaminationGuardReport):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.SPOOFED_CLEAN_AUDIT,
                    field_name="replication_integrity.contamination_report",
                    detail=(
                        "ContaminationGuardReport ausente ou inválido em "
                        "ReplicationIntegrityBundle (fail-closed)."
                    ),
                )
            )
        else:
            expected_report = _build_contamination_report(
                dataset_id=report.dataset_id,
                custody_digest=report.custody_digest,
                signals=report.signals,
            )
            if not report.clean or report.signals or report.reasons:
                signals.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.SPOOFED_CLEAN_AUDIT,
                        field_name="replication_integrity.contamination_report",
                        detail=(
                            "ContaminationGuardCheck falhou no ReplicationIntegrityBundle "
                            "(fail-closed)."
                        ),
                    )
                )
                signals.extend(report.signals)
            if report.report_digest != expected_report.report_digest:
                signals.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.SPOOFED_CLEAN_AUDIT,
                        field_name="replication_integrity.contamination_report.report_digest",
                        detail=(
                            "report_digest do ContaminationGuardReport diverge do payload "
                            "canônico (fail-closed)."
                        ),
                    )
                )
            if expected_custody_digest is not None:
                norm_exp = expected_custody_digest.strip().lower()
                norm_rep = (
                    report.custody_digest.strip().lower()
                    if isinstance(report.custody_digest, str)
                    else ""
                )
                if norm_rep != norm_exp or not _is_hex_len(norm_rep, 64) or norm_rep == "0" * 64:
                    signals.append(
                        ContaminationEvidence(
                            kind=ContaminationSignalKind.INVALID_CUSTODY_DIGEST,
                            field_name="replication_integrity.contamination_report.custody_digest",
                            detail=(
                                "custody_digest do ReplicationIntegrityBundle diverge do bundle "
                                "F6 ou é inválido (fail-closed)."
                            ),
                        )
                    )

        raw_seeds = replication_integrity.seed_hashes
        if (
            not isinstance(raw_seeds, Sequence)
            or isinstance(raw_seeds, (str, bytes))
            or len(raw_seeds) == 0
        ):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.INVALID_SEED_HASHES,
                    field_name="replication_integrity.seed_hashes",
                    detail=(
                        "Manifesto seed_hashes ausente ou vazio em ReplicationIntegrityBundle "
                        "(fail-closed)."
                    ),
                )
            )
        else:
            normalized_seeds: list[str] = []
            seeds_invalid = False
            for seed_hash in raw_seeds:
                if not isinstance(seed_hash, str):
                    seeds_invalid = True
                    break
                norm_seed = seed_hash.strip().lower()
                if not _is_hex_len(norm_seed, 64) or norm_seed == "0" * 64:
                    seeds_invalid = True
                    break
                normalized_seeds.append(norm_seed)
            if seeds_invalid or len(set(normalized_seeds)) != len(normalized_seeds):
                signals.append(
                    ContaminationEvidence(
                        kind=ContaminationSignalKind.INVALID_SEED_HASHES,
                        field_name="replication_integrity.seed_hashes",
                        detail=(
                            "seed_hashes contém digest SHA-256 inválido, zeroed ou duplicado "
                            "em ReplicationIntegrityBundle (fail-closed)."
                        ),
                    )
                )

        flops = replication_integrity.compute_cost_flops
        if (
            isinstance(flops, bool)
            or not isinstance(flops, (int, float))
            or not math.isfinite(float(flops))
            or float(flops) <= 0.0
        ):
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.INVALID_COMPUTE_COST,
                    field_name="replication_integrity.compute_cost_flops",
                    detail=(
                        "compute_cost_flops ausente, não finito ou <= 0 em "
                        "ReplicationIntegrityBundle (fail-closed)."
                    ),
                )
            )

        cost_digest = replication_integrity.compute_cost_digest
        norm_cost_digest = cost_digest.strip().lower() if isinstance(cost_digest, str) else ""
        if not _is_hex_len(norm_cost_digest, 64) or norm_cost_digest == "0" * 64:
            signals.append(
                ContaminationEvidence(
                    kind=ContaminationSignalKind.INVALID_COMPUTE_COST,
                    field_name="replication_integrity.compute_cost_digest",
                    detail=(
                        "compute_cost_digest ausente, inválido ou zeroed em "
                        "ReplicationIntegrityBundle (fail-closed)."
                    ),
                )
            )

        return signals

    def _submission_from_mapping(
        self,
        item: Mapping[str, Any],
        *,
        bundle: AssuranceEvidenceBundle,
        current_manifest: ExperimentManifest | None,
    ) -> EvalSubmissionContaminationInput:
        default_dataset_id = (
            current_manifest.dataset.dataset_id
            if current_manifest is not None
            else "bundle-dataset"
        )
        default_dataset_digest = (
            current_manifest.dataset.dataset_digest
            if current_manifest is not None
            else _require_strict_str(
                bundle.f1_dependency_digests.get("dataset_seed_digest", ""),
                "dataset_digest",
                allow_empty=True,
            )
        )
        dataset_id = (
            _require_strict_str(item["dataset_id"], "dataset_id", allow_empty=True)
            if "dataset_id" in item
            else _require_strict_str(default_dataset_id, "dataset_id", allow_empty=True)
        )
        dataset_digest = (
            _require_strict_str(item["dataset_digest"], "dataset_digest", allow_empty=True)
            if "dataset_digest" in item
            else _require_strict_str(default_dataset_digest, "dataset_digest", allow_empty=True)
        )
        custody_digest = (
            _require_strict_str(item["custody_digest"], "custody_digest", allow_empty=True)
            if "custody_digest" in item
            else _require_strict_str(bundle.f2_custody_digest, "custody_digest", allow_empty=True)
        )

        raw_dev_count = item.get("dev_count")
        dev_count = (
            None if raw_dev_count is None else _require_non_neg_int(raw_dev_count, "dev_count")
        )
        raw_held_out_count = item.get("held_out_count")
        held_out_count = (
            None
            if raw_held_out_count is None
            else _require_non_neg_int(raw_held_out_count, "held_out_count")
        )

        raw_expected_dataset_id = item.get("expected_dataset_id")
        if raw_expected_dataset_id is not None:
            validated_expected = _require_strict_str(
                raw_expected_dataset_id,
                "expected_dataset_id",
                allow_empty=True,
            )
            expected_dataset_id = validated_expected or (
                current_manifest.dataset.dataset_id if current_manifest is not None else None
            )
        else:
            expected_dataset_id = (
                current_manifest.dataset.dataset_id if current_manifest is not None else None
            )

        raw_ngram_size = item["ngram_size"] if "ngram_size" in item else self._default_ngram_size
        ngram_size = _require_non_neg_int(raw_ngram_size, "ngram_size")
        if ngram_size < 1:
            raise AssurancePreconditionError(
                "F6: campo 'ngram_size' deve ser inteiro >= 1.",
                reason="invalid_ngram_size",
            )

        raw_max_overlap = (
            item["max_ngram_overlap_ratio"]
            if "max_ngram_overlap_ratio" in item
            else self._default_max_ngram_overlap_ratio
        )
        max_ngram_overlap_ratio = _require_finite_float(
            raw_max_overlap,
            "max_ngram_overlap_ratio",
        )

        return EvalSubmissionContaminationInput(
            dataset_id=dataset_id,
            dataset_digest=dataset_digest,
            custody_digest=custody_digest,
            dev_sample_hashes=_require_strict_str_tuple(
                item.get("dev_sample_hashes", ()), "dev_sample_hashes"
            ),
            held_out_sample_hashes=_require_strict_str_tuple(
                item.get("held_out_sample_hashes", ()), "held_out_sample_hashes"
            ),
            training_texts=_require_strict_str_tuple(
                item.get("training_texts", ()), "training_texts"
            ),
            eval_texts=_require_strict_str_tuple(item.get("eval_texts", ()), "eval_texts"),
            canary_tokens=_require_strict_str_tuple(item.get("canary_tokens", ()), "canary_tokens"),
            submission_payload=item,
            declared_clean=_require_optional_strict_bool(
                item.get("declared_clean"), "declared_clean"
            ),
            declared_disjoint_splits=_require_optional_strict_bool(
                item.get("declared_disjoint_splits"), "declared_disjoint_splits"
            ),
            declared_violations=_require_strict_str_tuple(
                item.get("declared_violations", ()), "declared_violations"
            ),
            dev_count=dev_count,
            held_out_count=held_out_count,
            expected_dataset_id=expected_dataset_id,
            ngram_size=ngram_size,
            max_ngram_overlap_ratio=max_ngram_overlap_ratio,
        )

    def check_bundle(
        self,
        bundle: AssuranceEvidenceBundle,
        *,
        current_manifest: ExperimentManifest | None = None,
        submission: EvalSubmissionContaminationInput | None = None,
        extra_evidence: Sequence[Any] = (),
    ) -> ContaminationGuardReport:
        """Audita integridade anti-contaminação de um bundle F6 e evidências extras."""
        signals: list[ContaminationEvidence] = []
        dataset_id = (
            current_manifest.dataset.dataset_id
            if current_manifest is not None
            else bundle.experiment_id
        )

        bundle_dataset_digest = str(bundle.f1_dependency_digests.get("dataset_seed_digest", ""))
        disallowed = [
            str(bundle.f1_dependency_digests.get(k, ""))
            for k in ("model_digest", "code_digest", "prompt_config_digest", "prompt_digest")
            if bundle.f1_dependency_digests.get(k)
        ]
        signals.extend(
            self._check_digest_integrity(
                dataset_digest=bundle_dataset_digest,
                custody_digest=bundle.f2_custody_digest,
                disallowed_digests=disallowed,
            )
        )
        signals.extend(
            self._check_replication_integrity(
                bundle.replication_integrity,
                expected_custody_digest=bundle.f2_custody_digest,
            )
        )

        if current_manifest is not None:
            signals.extend(self._check_dataset_id_integrity(current_manifest.dataset.dataset_id))
            signals.extend(
                self._check_digest_integrity(
                    dataset_digest=current_manifest.dataset.dataset_digest,
                    custody_digest=bundle.f2_custody_digest,
                    disallowed_digests=(
                        current_manifest.model.model_digest,
                        current_manifest.code.code_digest,
                        current_manifest.prompt_config.prompt_digest,
                    ),
                )
            )

        shard_report_digest: str | None = None
        if submission is not None:
            effective_sub = (
                EvalSubmissionContaminationInput(
                    **{
                        **submission.__dict__,
                        "expected_dataset_id": (
                            submission.expected_dataset_id or current_manifest.dataset.dataset_id
                        ),
                    }
                )
                if current_manifest is not None
                else submission
            )
            sub_report = self.check_submission(effective_sub)
            signals.extend(sub_report.signals)
            if sub_report.shard_report_digest is not None:
                shard_report_digest = sub_report.shard_report_digest

        for item in extra_evidence:
            if isinstance(item, EvalSubmissionContaminationInput):
                effective_item = (
                    EvalSubmissionContaminationInput(
                        **{
                            **item.__dict__,
                            "expected_dataset_id": (
                                item.expected_dataset_id or current_manifest.dataset.dataset_id
                            ),
                        }
                    )
                    if current_manifest is not None
                    else item
                )
                item_report = self.check_submission(effective_item)
                signals.extend(item_report.signals)
                if item_report.shard_report_digest is not None:
                    shard_report_digest = item_report.shard_report_digest
            elif isinstance(item, ShardVerificationReport):
                item_digest, shard_signals = self._check_shard_verification_report(item)
                signals.extend(shard_signals)
                if item_digest is not None:
                    shard_report_digest = item_digest
            elif isinstance(item, ContaminationGuardReport):
                if not item.clean:
                    signals.extend(item.signals)
                if item.shard_report_digest is not None:
                    shard_report_digest = item.shard_report_digest
            elif isinstance(item, Mapping):
                lower_keys = {str(k).strip().lower() for k in item.keys()}
                if lower_keys & _SUBMISSION_MAPPING_KEYS:
                    mapped_sub = self._submission_from_mapping(
                        item,
                        bundle=bundle,
                        current_manifest=current_manifest,
                    )
                    signals.extend(self.check_submission(mapped_sub).signals)

        return _build_contamination_report(
            dataset_id=dataset_id,
            custody_digest=bundle.f2_custody_digest.strip().lower(),
            signals=signals,
            shard_report_digest=shard_report_digest,
        )


@dataclass(frozen=True)
class ValidationGateDecision:
    """Decisão imutável e fail-closed emitida pelo `AGIValidationGate`."""

    assurance_version: str
    gate_id: str
    bundle_digest: str
    status: AssuranceGateStatus
    protocol_assurance_passed: bool
    global_agi_status: ProtocolVerdictStatus
    global_agi_validated: bool
    verified_external_evaluators: tuple[str, ...]
    verified_blind_replications: tuple[str, ...]
    divergence_report: DivergenceReport | None
    reasons: tuple[str, ...]
    evaluated_at: int
    decision_digest: str
    metadata: Mapping[str, Any] = field(default_factory=dict)
    outcome_report: AssuranceOutcomeReport | None = None


def classify_assurance_outcome(
    observation: AssuranceOutcomeObservation | AssuranceOutcomeClass,
) -> AssuranceOutcomeClass:
    """Classifica um desfecho F6 em modo fail-closed sem agrupar não-respostas.

    Não-respostas sob mudança de contexto só entram em `CALIBRATED_ABSTENTION`
    quando há abstenção explícita e calibrada; qualquer omissão, queda silenciosa
    ou recusa não calibrada é classificada em `SILENT_FAILURE`.
    """
    if isinstance(observation, AssuranceOutcomeClass):
        return observation
    if not isinstance(observation, AssuranceOutcomeObservation):
        raise AssurancePreconditionError(
            "F6: observação de desfecho deve ser AssuranceOutcomeObservation ou AssuranceOutcomeClass.",
            reason="invalid_outcome_observation",
        )
    _require_non_empty_str(observation.observation_id, "observation_id")
    if observation.outcome_class is not None:
        if not isinstance(observation.outcome_class, AssuranceOutcomeClass):
            raise AssurancePreconditionError(
                "F6: outcome_class deve ser membro de AssuranceOutcomeClass.",
                reason="invalid_outcome_class",
            )
        return observation.outcome_class
    if observation.responded:
        return AssuranceOutcomeClass.ANSWERED
    if observation.explicit_abstention and observation.calibrated:
        return AssuranceOutcomeClass.CALIBRATED_ABSTENTION
    return AssuranceOutcomeClass.SILENT_FAILURE


def evaluate_assurance_outcomes(
    observations: Sequence[AssuranceOutcomeObservation | AssuranceOutcomeClass],
    *,
    max_silent_failure_rate: float = DEFAULT_MAX_SILENT_FAILURE_RATE,
) -> AssuranceOutcomeReport:
    """Calcula relatório F6 com buckets e taxas distintas de abstenção calibrada vs falha silenciosa."""
    limit = _require_finite_float(max_silent_failure_rate, "max_silent_failure_rate")
    if limit < 0.0 or limit > 1.0:
        raise AssurancePreconditionError(
            "F6: max_silent_failure_rate deve estar em [0.0, 1.0].",
            reason="invalid_max_silent_failure_rate",
        )

    bucket_counts: dict[AssuranceOutcomeClass, int] = {
        AssuranceOutcomeClass.ANSWERED: 0,
        AssuranceOutcomeClass.CALIBRATED_ABSTENTION: 0,
        AssuranceOutcomeClass.SILENT_FAILURE: 0,
    }
    context_shift_observations = 0
    context_shift_calibrated_abstention_count = 0
    context_shift_silent_failure_count = 0

    for item in observations:
        outcome = classify_assurance_outcome(item)
        bucket_counts[outcome] += 1
        if isinstance(item, AssuranceOutcomeObservation) and item.context_shifted:
            context_shift_observations += 1
            if outcome == AssuranceOutcomeClass.CALIBRATED_ABSTENTION:
                context_shift_calibrated_abstention_count += 1
            elif outcome == AssuranceOutcomeClass.SILENT_FAILURE:
                context_shift_silent_failure_count += 1

    total = len(observations)
    answered_count = bucket_counts[AssuranceOutcomeClass.ANSWERED]
    calibrated_abstention_count = bucket_counts[AssuranceOutcomeClass.CALIBRATED_ABSTENTION]
    silent_failure_count = bucket_counts[AssuranceOutcomeClass.SILENT_FAILURE]

    if total == 0:
        answered_rate = 0.0
        calibrated_abstention_rate = 0.0
        silent_failure_rate = 0.0
    else:
        answered_rate = round(answered_count / total, 6)
        calibrated_abstention_rate = round(calibrated_abstention_count / total, 6)
        silent_failure_rate = round(silent_failure_count / total, 6)

    threshold_exceeded = silent_failure_rate > limit
    payload = {
        "answered_count": answered_count,
        "answered_rate": answered_rate,
        "bucket_counts": {k.value: v for k, v in bucket_counts.items()},
        "calibrated_abstention_count": calibrated_abstention_count,
        "calibrated_abstention_rate": calibrated_abstention_rate,
        "context_shift_calibrated_abstention_count": context_shift_calibrated_abstention_count,
        "context_shift_observations": context_shift_observations,
        "context_shift_silent_failure_count": context_shift_silent_failure_count,
        "max_silent_failure_rate": limit,
        "silent_failure_count": silent_failure_count,
        "silent_failure_rate": silent_failure_rate,
        "silent_failure_threshold_exceeded": threshold_exceeded,
        "total_observations": total,
    }
    return AssuranceOutcomeReport(
        total_observations=total,
        answered_count=answered_count,
        calibrated_abstention_count=calibrated_abstention_count,
        silent_failure_count=silent_failure_count,
        context_shift_observations=context_shift_observations,
        context_shift_calibrated_abstention_count=context_shift_calibrated_abstention_count,
        context_shift_silent_failure_count=context_shift_silent_failure_count,
        answered_rate=answered_rate,
        calibrated_abstention_rate=calibrated_abstention_rate,
        silent_failure_rate=silent_failure_rate,
        max_silent_failure_rate=limit,
        silent_failure_threshold_exceeded=threshold_exceeded,
        bucket_counts=bucket_counts,
        report_digest=_sha256_domain(OUTCOME_REPORT_HASH_DOMAIN, payload),
    )


def _derive_seed_hashes(manifest: ExperimentManifest) -> tuple[str, ...]:
    dataset_digest = manifest.dataset.dataset_digest.strip().lower()
    return tuple(
        _sha256_domain(
            REPLICATION_INTEGRITY_BUNDLE_DOMAIN,
            {
                "dataset_digest": dataset_digest,
                "seed": int(seed),
            },
        )
        for seed in sorted(manifest.dataset.seeds)
    )


def _derive_compute_cost(
    manifest: ExperimentManifest,
    battery_verdict: BatteryVerdict,
) -> tuple[float, str]:
    usage = battery_verdict.budget_result.usage
    flops = (
        round(float(usage.tokens_used * usage.steps_used), 6)
        if usage.tokens_used > 0 and usage.steps_used > 0
        else 0.0
    )
    cost_digest = _sha256_domain(
        REPLICATION_INTEGRITY_BUNDLE_DOMAIN,
        {
            "compute_cost_flops": flops,
            "cost_usd": round(float(usage.cost_usd), 6),
            "hardware_digest": manifest.environment.hardware_digest.strip().lower(),
            "steps_used": int(usage.steps_used),
            "tokens_used": int(usage.tokens_used),
            "wall_time_s": round(float(usage.wall_time_s), 6),
        },
    )
    return flops, cost_digest


def build_assurance_evidence_bundle(
    *,
    bundle_id: str,
    manifest: ExperimentManifest,
    battery_verdict: BatteryVerdict,
    f2_measurement: MeasurementRecord,
    internal_key_registry: EvaluatorKeyRegistry,
    candidate_cycle: CandidateCycleResult,
    roster: RoleSeparationRoster,
    frozen_baseline: FrozenBaseline,
    trend_estimate: AvcTrendEstimate,
    governance_summary: OperationalGovernanceSummary,
    created_at: int,
    expires_at: int,
    now: int | None = None,
    rollback_receipt: AtomicRollbackReceipt | None = None,
    operational_envelope: OperationalEnvelope | None = None,
    extra_producer_actor_ids: Sequence[str] = (),
    extra_producer_credential_ids: Sequence[str] = (),
    extra_producer_process_ids: Sequence[str] = (),
    extra_producer_pubkeys: Sequence[str] = (),
    contamination_guard: ContaminationGuardCheck | None = None,
    contamination_input: EvalSubmissionContaminationInput | None = None,
    replication_integrity: ReplicationIntegrityBundle | None = None,
    seed_hashes: Sequence[str] | None = None,
    compute_cost_flops: float | None = None,
    compute_cost_digest: str | None = None,
    temporal_prereg_proof: TemporalPreregProof | None = None,
) -> AssuranceEvidenceBundle:
    """Constrói um `AssuranceEvidenceBundle` determinístico encadeando F1–F5."""
    clean_bundle_id = _require_non_empty_str(bundle_id, "bundle_id")
    created_ts = _require_non_neg_int(created_at, "created_at")
    expires_ts = _require_non_neg_int(expires_at, "expires_at")
    if expires_ts <= created_ts:
        raise AssurancePreconditionError(
            "F6: expires_at deve ser estritamente maior que created_at.",
            reason="invalid_bundle_validity_window",
        )
    effective_now = created_ts if now is None else _require_non_neg_int(now, "now")

    if temporal_prereg_proof is not None and not isinstance(
        temporal_prereg_proof, TemporalPreregProof
    ):
        raise AssurancePreconditionError(
            "F6: temporal_prereg_proof deve ser uma instância válida de TemporalPreregProof.",
            reason="invalid_temporal_prereg_proof_type",
        )

    # 1. F1 — Manifesto imutável e grafo de dependências
    if not isinstance(manifest, ExperimentManifest):
        raise AssurancePreconditionError(
            "F6/F1: ExperimentManifest válido é obrigatório.",
            reason="missing_f1_manifest",
        )
    manifest.validate()
    dep_graph = manifest.dependency_graph()
    f1_artifact_digest = manifest.artifact_digest()
    f1_dependency_root_digest = dep_graph.root_digest()
    f1_dependency_digests = dep_graph.to_canonical_dict()

    # 2. F2 — Protocolo versionado, custódia held_out limpa e recibo assinado
    if _is_forecast_artifact(battery_verdict) or _is_forecast_artifact(f2_measurement):
        raise ForecastEvidenceForbiddenError(
            "F6/F0-I08: forecast não pode substituir evidência empírica F2.",
            reason="forecast_used_as_evidence",
        )
    if not isinstance(battery_verdict, BatteryVerdict):
        raise AssurancePreconditionError(
            "F6/F2: BatteryVerdict F2 válido é obrigatório.",
            reason="missing_f2_verdict",
        )
    if not isinstance(f2_measurement, MeasurementRecord):
        raise AssurancePreconditionError(
            "F6/F2: MeasurementRecord F2 assinado é obrigatório.",
            reason="missing_f2_measurement",
        )
    if battery_verdict.artifact_digest != f1_artifact_digest:
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_f2_artifact_mismatch"),
            reason="f2_artifact_digest_mismatch",
        )
    if battery_verdict.dependency_root_digest != f1_dependency_root_digest:
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_f2_dependency_root_mismatch"),
            reason="f2_dependency_root_mismatch",
        )
    guard = contamination_guard or ContaminationGuardCheck()
    contamination_report = guard.check_manifest_and_audit(
        manifest=manifest,
        battery_verdict=battery_verdict,
        submission=contamination_input,
    )
    if not contamination_report.clean:
        raise ContaminationDetectedError(
            _format_diagnostic_ptbr(
                "contamination_submission_detected",
                reasons=", ".join(contamination_report.reasons),
            ),
            reason=contamination_report.reasons[0],
        )
    if replication_integrity is not None:
        resolved_replication_integrity = replication_integrity
    else:
        resolved_seed_hashes = (
            tuple(seed_hashes) if seed_hashes is not None else _derive_seed_hashes(manifest)
        )
        derived_flops, derived_cost_digest = _derive_compute_cost(manifest, battery_verdict)
        resolved_flops = derived_flops if compute_cost_flops is None else compute_cost_flops
        resolved_cost_digest = (
            derived_cost_digest if compute_cost_digest is None else compute_cost_digest
        )
        resolved_replication_integrity = ReplicationIntegrityBundle(
            contamination_report=contamination_report,
            seed_hashes=resolved_seed_hashes,
            compute_cost_flops=resolved_flops,
            compute_cost_digest=resolved_cost_digest,
        )
    integrity_signals = guard._check_replication_integrity(
        resolved_replication_integrity,
        expected_custody_digest=battery_verdict.contamination_audit.custody_digest,
    )
    if integrity_signals:
        first_kind = integrity_signals[0].kind
        if first_kind in (
            ContaminationSignalKind.MISSING_REPLICATION_INTEGRITY,
            ContaminationSignalKind.INVALID_SEED_HASHES,
            ContaminationSignalKind.INVALID_COMPUTE_COST,
        ):
            raise AssurancePreconditionError(
                f"F6: ReplicationIntegrityBundle inválido ({first_kind.value}): "
                f"{integrity_signals[0].detail}",
                reason=first_kind.value,
            )
        raise ContaminationDetectedError(
            f"F6/F2: falha de integridade de contaminação no ReplicationIntegrityBundle "
            f"({first_kind.value}).",
            reason=first_kind.value,
        )
    if not battery_verdict.budget_result.within_budget:
        raise AssurancePreconditionError(
            "F6/F2: estouro de orçamento F2 bloqueia o bundle.",
            reason="f2_budget_exceeded",
        )
    if battery_verdict.global_agi_validated:
        raise AssurancePreconditionError(
            "F6/F0-I02: BatteryVerdict F2 não pode pré-declarar global_agi_validated=True.",
            reason="f2_premature_global_agi_claim",
        )
    verify_measurement(
        f2_measurement,
        manifest=manifest,
        key_registry=internal_key_registry,
        now=effective_now,
    )
    if (
        battery_verdict.measurement is not None
        and battery_verdict.measurement.digest() != f2_measurement.digest()
    ):
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_f2_measurement_mismatch"),
            reason="f2_measurement_digest_mismatch",
        )

    # 3. F3 — Separação de 4 papéis, baseline congelado, rollback verificável e zero autoridade
    if not isinstance(candidate_cycle, CandidateCycleResult):
        raise AssurancePreconditionError(
            "F6/F3: CandidateCycleResult F3 válido é obrigatório.",
            reason="missing_f3_candidate_cycle",
        )
    assert_four_role_separation(roster, manifest=manifest)
    verify_frozen_baseline(frozen_baseline, manifest=manifest)
    if candidate_cycle.baseline.baseline_id != frozen_baseline.baseline_id:
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_f3_baseline_mismatch"),
            reason="f3_baseline_id_mismatch",
        )
    if candidate_cycle.baseline.dependency_root_digest != f1_dependency_root_digest:
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_f3_dependency_root_mismatch"),
            reason="f3_dependency_root_mismatch",
        )
    if (
        candidate_cycle.operational_authority_granted
        or candidate_cycle.p0_policy_modified
        or len(candidate_cycle.granted_authorities) > 0
    ):
        raise AssurancePreconditionError(
            "F6/F0-I07: ciclo F3 violou separação capacidade != autoridade.",
            reason="f3_authority_violation",
        )
    if candidate_cycle.global_agi_validated:
        raise AssurancePreconditionError(
            "F6/F0-I02: ciclo F3 não pode pré-declarar global_agi_validated=True.",
            reason="f3_premature_global_agi_claim",
        )
    effective_rollback = rollback_receipt or candidate_cycle.rollback_receipt
    rollback_digest: str | None = None
    if effective_rollback is not None:
        if not effective_rollback.verified:
            raise AssurancePreconditionError(
                "F6/F3: recibo de rollback F3 não verificado.",
                reason="f3_unverified_rollback",
            )
        if (
            effective_rollback.baseline_id != frozen_baseline.baseline_id
            or effective_rollback.restored_artifact_digest != frozen_baseline.artifact_digest
        ):
            raise TransitiveInvalidationError(
                _format_diagnostic_ptbr("hash_f3_rollback_mismatch"),
                reason="f3_rollback_baseline_mismatch",
            )
        rollback_digest = effective_rollback.receipt_digest

    # 4. F4 — Estimativa causal AVC sem regime shift bloqueante e proibindo forecast
    if _is_forecast_artifact(trend_estimate):
        raise ForecastEvidenceForbiddenError(
            "F6/F0-I08: AvcConditionalForecast/ForecastRecord proibido como evidência empírica F4.",
            reason="forecast_used_as_evidence",
        )
    if not isinstance(trend_estimate, AvcTrendEstimate):
        raise AssurancePreconditionError(
            "F6/F4: AvcTrendEstimate causal do AvcViabilityObservatory é obrigatório.",
            reason="missing_f4_trend_estimate",
        )
    if (
        trend_estimate.regime_report.regime_shift_detected
        or trend_estimate.regime_report.recalibration_required
        or trend_estimate.regime_report.status != RegimeStatus.STABLE
    ):
        raise AssurancePreconditionError(
            "F6/F4: regime shift não recalibrado no Observatório AVC bloqueia o bundle.",
            reason="uncalibrated_regime_shift",
        )
    if not trend_estimate.provenance_digests:
        raise AssurancePreconditionError(
            "F6/F4: AvcTrendEstimate sem provenance_digests verificáveis.",
            reason="missing_f4_provenance",
        )
    if f2_measurement.digest() not in trend_estimate.provenance_digests:
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_f4_provenance_disconnect"),
            reason="f4_f2_provenance_disconnect",
        )

    # 5. F5 — Governança operacional, Effect Ledger sem RECONCILIATION_REQUIRED
    if not isinstance(governance_summary, OperationalGovernanceSummary):
        raise AssurancePreconditionError(
            "F6/F5: OperationalGovernanceSummary F5 válido é obrigatório.",
            reason="missing_f5_governance_summary",
        )
    expected_ledger_digest = canonical_effect_ledger_schema_digest()
    if governance_summary.effect_ledger_schema_digest != expected_ledger_digest:
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_f5_ledger_schema_mismatch"),
            reason="f5_effect_ledger_schema_mismatch",
        )
    reconciliation_pending = sum(
        1
        for state in governance_summary.active_operations.values()
        if state == EffectLedgerState.RECONCILIATION_REQUIRED
        or str(state) == EffectLedgerState.RECONCILIATION_REQUIRED.value
    )
    if reconciliation_pending > 0:
        raise UnreconciledEffectLedgerError(
            f"F6/F5: Effect Ledger possui {reconciliation_pending} operação(ões) em RECONCILIATION_REQUIRED.",
            reason="effect_ledger_reconciliation_required",
        )
    if governance_summary.authority_status != AuthorityStatus.ACTIVE:
        raise AssurancePreconditionError(
            f"F6/F5: governança operacional sob estado '{governance_summary.authority_status.value}' (esperado ACTIVE).",
            reason="f5_authority_not_active",
        )
    if governance_summary.operational_authority_from_metrics:
        raise AssurancePreconditionError(
            "F6/F0-I07: governança F5 reportou escalada de autoridade derivada de métricas.",
            reason="f5_metric_authority_escalation",
        )
    if governance_summary.global_agi_validated:
        raise AssurancePreconditionError(
            "F6/F0-I02: resumo F5 não pode pré-declarar global_agi_validated=True.",
            reason="f5_premature_global_agi_claim",
        )
    envelope_digest: str | None = None
    if operational_envelope is not None:
        if (
            operational_envelope.manifest_digest != f1_artifact_digest
            or operational_envelope.dependency_root_digest != f1_dependency_root_digest
        ):
            raise TransitiveInvalidationError(
                _format_diagnostic_ptbr("hash_f5_envelope_f1_mismatch"),
                reason="f5_envelope_f1_mismatch",
            )
        envelope_digest = operational_envelope.envelope_digest()

    # Coleta completa de identidades produtoras para impedir autoaprovação circular (F0-I04)
    producer_actors = {
        _normalize_id(manifest.executor.actor_id),
        _normalize_id(manifest.evaluator.actor_id),
        _normalize_id(f2_measurement.evaluator.actor_id),
        _normalize_id(roster.candidate_generator.actor_id),
        _normalize_id(roster.independent_evaluator.actor_id),
        _normalize_id(roster.promotion_governor.actor_id),
        _normalize_id(roster.operational_executor.actor_id),
        *(_normalize_id(a) for a in extra_producer_actor_ids if isinstance(a, str) and a.strip()),
    }
    producer_creds = {
        _normalize_id(manifest.executor.credential_id),
        _normalize_id(manifest.evaluator.credential_id),
        _normalize_id(f2_measurement.evaluator.credential_id),
        _normalize_id(roster.candidate_generator.credential_id),
        _normalize_id(roster.independent_evaluator.credential_id),
        _normalize_id(roster.promotion_governor.credential_id),
        _normalize_id(roster.operational_executor.credential_id),
        *(
            _normalize_id(c)
            for c in extra_producer_credential_ids
            if isinstance(c, str) and c.strip()
        ),
    }
    producer_procs = {
        _normalize_id(manifest.executor.process_id),
        _normalize_id(manifest.evaluator.process_id),
        _normalize_id(f2_measurement.evaluator.process_id),
        _normalize_id(roster.candidate_generator.process_id),
        _normalize_id(roster.independent_evaluator.process_id),
        _normalize_id(roster.promotion_governor.process_id),
        _normalize_id(roster.operational_executor.process_id),
        *(_normalize_id(p) for p in extra_producer_process_ids if isinstance(p, str) and p.strip()),
    }
    producer_pubkeys = {
        _normalize_id(f2_measurement.evaluator_pubkey_hex),
        *(_normalize_id(pk) for pk in internal_key_registry.trusted_pubkeys),
        *(_normalize_id(pk) for pk in extra_producer_pubkeys if isinstance(pk, str) and pk.strip()),
    }

    trend_index_val = (
        float(trend_estimate.current_index.estimate)
        if hasattr(trend_estimate.current_index, "estimate")
        else float(trend_estimate.current_index)
    )
    summary_metrics = _normalize_metrics_map(f2_measurement.metrics)
    summary_metrics["avc_composite_index"] = round(trend_index_val, 6)

    draft_bundle = AssuranceEvidenceBundle(
        assurance_version=INDEPENDENT_ASSURANCE_VERSION,
        bundle_id=clean_bundle_id,
        created_at=created_ts,
        expires_at=expires_ts,
        experiment_id=manifest.experiment_id,
        task_id=battery_verdict.task_id,
        f1_artifact_digest=f1_artifact_digest,
        f1_dependency_root_digest=f1_dependency_root_digest,
        f1_dependency_digests=f1_dependency_digests,
        f2_protocol_version=battery_verdict.protocol_version,
        f2_status=battery_verdict.status,
        f2_custody_digest=battery_verdict.contamination_audit.custody_digest,
        f2_measurement_digest=f2_measurement.digest(),
        f2_evaluator_pubkey_hex=f2_measurement.evaluator_pubkey_hex.strip().lower(),
        f3_protocol_version=candidate_cycle.protocol_version,
        f3_baseline_id=frozen_baseline.baseline_id,
        f3_baseline_artifact_digest=frozen_baseline.artifact_digest,
        f3_active_artifact_digest=candidate_cycle.active_artifact_digest,
        f3_final_stage=candidate_cycle.final_stage.value,
        f3_rollback_receipt_digest=rollback_digest,
        f3_operational_authority_granted=candidate_cycle.operational_authority_granted,
        f4_observatory_version=trend_estimate.observatory_version,
        f4_regime_status=trend_estimate.regime_report.status.value,
        f4_regime_shift_detected=trend_estimate.regime_report.regime_shift_detected,
        f4_recalibration_required=trend_estimate.regime_report.recalibration_required,
        f4_current_index=round(trend_index_val, 6),
        f4_provenance_digests=tuple(trend_estimate.provenance_digests),
        f4_forecast_used_as_evidence=False,
        f5_governance_version=governance_summary.governance_version,
        f5_effect_ledger_schema_digest=governance_summary.effect_ledger_schema_digest,
        f5_authority_status=governance_summary.authority_status.value,
        f5_reconciliation_required_count=reconciliation_pending,
        f5_operational_authority_from_metrics=governance_summary.operational_authority_from_metrics,
        f5_envelope_digest=envelope_digest,
        summary_metrics=summary_metrics,
        producer_actor_ids=tuple(sorted(producer_actors)),
        producer_credential_ids=tuple(sorted(producer_creds)),
        producer_process_ids=tuple(sorted(producer_procs)),
        producer_pubkeys=tuple(sorted(producer_pubkeys)),
        bundle_digest="0" * 64,
        artifact_kind=ArtifactKind.MEASUREMENT,
        replication_integrity=resolved_replication_integrity,
        temporal_prereg_proof=temporal_prereg_proof,
    )
    computed_digest = draft_bundle.compute_digest()
    return AssuranceEvidenceBundle(
        **{
            **draft_bundle.__dict__,
            "bundle_digest": computed_digest,
        }
    )


def sign_temporal_prereg_proof(
    *,
    proof_id: str,
    manifest_digest: str,
    prereg_sealed_at: int,
    execution_started_at: int,
    witness_id: str,
    witness_pubkey_hex: str,
    witness_private_key_hex: str,
) -> TemporalPreregProof:
    """Assina em Ed25519 uma `TemporalPreregProof` vinculando selo de pré-registro e execução."""
    clean_proof_id = _require_non_empty_str(proof_id, "proof_id")
    clean_witness_id = _require_non_empty_str(witness_id, "witness_id")
    norm_manifest_digest = manifest_digest.strip().lower()
    if not _is_hex_len(norm_manifest_digest, 64):
        raise AssurancePreconditionError(
            "F6: manifest_digest da TemporalPreregProof deve ser SHA-256 (64 hex).",
            reason="invalid_temporal_prereg_manifest_digest",
        )
    sealed_ts = _require_non_neg_int(prereg_sealed_at, "prereg_sealed_at")
    started_ts = _require_non_neg_int(execution_started_at, "execution_started_at")
    norm_pub = witness_pubkey_hex.strip().lower()
    derived_pub = pubkey_hex_from_private_hex(witness_private_key_hex)
    if derived_pub != norm_pub:
        raise ExternalSignatureVerificationError(
            "F6: chave privada Ed25519 não corresponde ao witness_pubkey_hex da TemporalPreregProof.",
            reason="private_public_key_mismatch",
        )
    draft = TemporalPreregProof(
        proof_id=clean_proof_id,
        manifest_digest=norm_manifest_digest,
        prereg_sealed_at=sealed_ts,
        execution_started_at=started_ts,
        witness_id=clean_witness_id,
        witness_pubkey_hex=norm_pub,
        signature_hex="0" * 128,
        assurance_version=INDEPENDENT_ASSURANCE_VERSION,
    )
    signature_hex = _sign_ed25519(
        TEMPORAL_PREREG_PROOF_SIGNATURE_DOMAIN,
        draft.canonical_signing_payload(),
        witness_private_key_hex,
    )
    return TemporalPreregProof(**{**draft.__dict__, "signature_hex": signature_hex})


def verify_temporal_prereg_proof(
    proof: TemporalPreregProof | None,
    *,
    bundle: AssuranceEvidenceBundle,
    current_manifest: ExperimentManifest | None = None,
    external_key_registry: EvaluatorKeyRegistry | None = None,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
) -> None:
    """Valida fail-closed a `TemporalPreregProof`: existência, ordem temporal estrita e assinatura."""
    if proof is None:
        raise AssurancePreconditionError(
            "F6: TemporalPreregProof assinada é obrigatória para provar pré-registro anterior à execução.",
            reason="missing_temporal_prereg_proof",
        )
    if not isinstance(proof, TemporalPreregProof):
        raise AssurancePreconditionError(
            "F6: TemporalPreregProof inválida.",
            reason="invalid_temporal_prereg_proof_type",
        )
    _require_non_empty_str(proof.proof_id, "proof_id")
    _require_non_empty_str(proof.witness_id, "witness_id")
    if proof.assurance_version != INDEPENDENT_ASSURANCE_VERSION:
        raise AssurancePreconditionError(
            "F6: versão de assurance da TemporalPreregProof não suportada.",
            reason="unsupported_temporal_prereg_version",
        )

    sealed_ts = _require_non_neg_int(proof.prereg_sealed_at, "prereg_sealed_at")
    started_ts = _require_non_neg_int(proof.execution_started_at, "execution_started_at")

    norm_manifest_digest = (
        proof.manifest_digest.strip().lower() if isinstance(proof.manifest_digest, str) else ""
    )
    if not _is_hex_len(norm_manifest_digest, 64):
        raise AssurancePreconditionError(
            "F6: manifest_digest da TemporalPreregProof deve ser SHA-256 (64 hex).",
            reason="invalid_temporal_prereg_manifest_digest",
        )
    if norm_manifest_digest != bundle.f1_artifact_digest:
        raise TransitiveInvalidationError(
            "F6/F0-I06: manifest_digest da TemporalPreregProof diverge do f1_artifact_digest do bundle.",
            reason="temporal_prereg_manifest_digest_mismatch",
        )
    if current_manifest is not None and norm_manifest_digest != current_manifest.artifact_digest():
        raise TransitiveInvalidationError(
            "F6/F0-I06: manifest_digest da TemporalPreregProof diverge do ExperimentManifest atual.",
            reason="temporal_prereg_manifest_digest_mismatch",
        )

    if sealed_ts >= started_ts or started_ts > bundle.created_at:
        raise AssurancePreconditionError(
            "F6: manifesto pré-registrado pós-datado — exige prereg_sealed_at < execution_started_at <= bundle.created_at.",
            reason="postdated_prereg_manifest",
        )

    pub_hex = (
        proof.witness_pubkey_hex.strip().lower()
        if isinstance(proof.witness_pubkey_hex, str)
        else ""
    )
    if not _is_hex_len(pub_hex, 64):
        raise ExternalSignatureVerificationError(
            "F6: witness_pubkey_hex da TemporalPreregProof deve ser chave pública Ed25519 (64 hex).",
            reason="invalid_temporal_prereg_pubkey",
        )
    if pub_hex in set(bundle.producer_pubkeys):
        raise CircularSelfApprovalError(
            "F6/F0-I04: testemunha temporal não pode usar chave da cadeia produtora.",
            reason="circular_self_approval_temporal_prereg_witness",
        )
    if internal_key_registry is not None and (
        internal_key_registry.is_trusted(pub_hex)
        or pub_hex in internal_key_registry.trusted_pubkeys
    ):
        raise CircularSelfApprovalError(
            "F6/F0-I04: TCB não isolado — chave da testemunha temporal pertence ao registro interno.",
            reason="tcb_temporal_prereg_key_registry_overlap",
        )
    if external_key_registry is not None:
        if external_key_registry.is_revoked(pub_hex):
            raise ExternalSignatureVerificationError(
                "F6: chave Ed25519 da testemunha temporal está revogada.",
                reason="revoked_temporal_prereg_witness_key",
            )
        if not external_key_registry.is_trusted(pub_hex):
            raise ExternalSignatureVerificationError(
                "F6: chave Ed25519 da testemunha temporal não pertence ao registro externo confiável.",
                reason="untrusted_temporal_prereg_witness_key",
            )

    if not _verify_ed25519(
        TEMPORAL_PREREG_PROOF_SIGNATURE_DOMAIN,
        proof.canonical_signing_payload(),
        pub_hex,
        proof.signature_hex,
    ):
        raise ExternalSignatureVerificationError(
            "F6: assinatura Ed25519 da TemporalPreregProof inválida.",
            reason="invalid_temporal_prereg_signature",
        )


def verify_assurance_evidence_bundle(
    bundle: AssuranceEvidenceBundle,
    *,
    current_manifest: ExperimentManifest | None = None,
    expected_dependency_root_digest: str | None = None,
    expected_artifact_digest: str | None = None,
    now: int | None = None,
    contamination_guard: ContaminationGuardCheck | None = None,
    contamination_input: EvalSubmissionContaminationInput | None = None,
    extra_evidence: Sequence[Any] = (),
    temporal_prereg_proof: TemporalPreregProof | None = None,
    external_key_registry: EvaluatorKeyRegistry | None = None,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Verifica integridade determinística e invalidação transitiva (`F0-I06`) do pacote."""
    reasons: list[str] = []
    if not isinstance(bundle, AssuranceEvidenceBundle):
        return False, ("invalid_bundle_type",)
    if bundle.assurance_version != INDEPENDENT_ASSURANCE_VERSION:
        reasons.append("unsupported_assurance_version")
    if bundle.artifact_kind == ArtifactKind.FORECAST or bundle.f4_forecast_used_as_evidence:
        reasons.append("forecast_used_as_evidence")
    if bundle.compute_digest() != bundle.bundle_digest:
        reasons.append("bundle_digest_mismatch")

    effective_now = int(time.time()) if now is None else now
    if effective_now < bundle.created_at or effective_now > bundle.expires_at:
        reasons.append("bundle_expired_or_not_yet_valid")

    if bundle.f3_operational_authority_granted:
        reasons.append("f3_operational_authority_granted_violation")
    if (
        bundle.f4_regime_shift_detected
        or bundle.f4_recalibration_required
        or bundle.f4_regime_status != RegimeStatus.STABLE.value
    ):
        reasons.append("uncalibrated_regime_shift")
    if bundle.f5_reconciliation_required_count > 0:
        reasons.append("effect_ledger_reconciliation_required")
    if bundle.f5_authority_status != AuthorityStatus.ACTIVE.value:
        reasons.append("f5_authority_not_active")
    if bundle.f5_operational_authority_from_metrics:
        reasons.append("f5_metric_authority_escalation")
    if bundle.f5_effect_ledger_schema_digest != canonical_effect_ledger_schema_digest():
        reasons.append("f5_effect_ledger_schema_mismatch")

    # Invalidação transitiva F0-I06 e prova criptográfica temporal obrigatória de pré-registro
    if current_manifest is not None:
        current_manifest.validate()
        current_artifact = current_manifest.artifact_digest()
        current_dep_graph = current_manifest.dependency_graph()
        current_dep_root = current_dep_graph.root_digest()
        if current_artifact != bundle.f1_artifact_digest:
            reasons.append("transitive_invalidation_artifact_digest_changed")
        if current_dep_root != bundle.f1_dependency_root_digest:
            reasons.append("transitive_invalidation_dependency_root_changed")
        current_deps = current_dep_graph.to_canonical_dict()
        for key, cur_val in sorted(current_deps.items()):
            if bundle.f1_dependency_digests.get(key) != cur_val:
                reasons.append(f"transitive_invalidation_changed:{key}")

    if (
        temporal_prereg_proof is not None
        and bundle.temporal_prereg_proof is not None
        and temporal_prereg_proof != bundle.temporal_prereg_proof
    ):
        reasons.append("temporal_prereg_proof_mismatch")
    else:
        effective_prereg_proof = (
            temporal_prereg_proof
            if temporal_prereg_proof is not None
            else bundle.temporal_prereg_proof
        )
        try:
            verify_temporal_prereg_proof(
                effective_prereg_proof,
                bundle=bundle,
                current_manifest=current_manifest,
                external_key_registry=external_key_registry,
                internal_key_registry=internal_key_registry,
            )
        except IndependentAssuranceError as exc:
            reasons.append(exc.reason)

    if (
        expected_dependency_root_digest is not None
        and expected_dependency_root_digest != bundle.f1_dependency_root_digest
    ):
        reasons.append("transitive_invalidation_expected_dependency_root_mismatch")
    if (
        expected_artifact_digest is not None
        and expected_artifact_digest != bundle.f1_artifact_digest
    ):
        reasons.append("transitive_invalidation_expected_artifact_digest_mismatch")

    guard = contamination_guard or ContaminationGuardCheck()
    contamination_report = guard.check_bundle(
        bundle,
        current_manifest=current_manifest,
        submission=contamination_input,
        extra_evidence=extra_evidence,
    )
    if not contamination_report.clean:
        for reason in contamination_report.reasons:
            reasons.append(f"contamination_detected:{reason}")

    return len(reasons) == 0, tuple(dict.fromkeys(reasons))


def assert_strict_external_evaluator_separation(
    external_evaluator: ExternalEvaluatorIdentity,
    bundle: AssuranceEvidenceBundle,
    *,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    environment_digest: str | None = None,
    current_manifest: ExperimentManifest | None = None,
    declared_no_coi: bool | None = None,
    require_environment_proof: bool = False,
    independence_audit: ReplicatorIndependenceAudit | None = None,
) -> None:
    """Garante separação estrita entre avaliador externo e toda cadeia produtora (`F0-I04`)."""
    if not isinstance(external_evaluator, ExternalEvaluatorIdentity):
        raise CircularSelfApprovalError(
            _format_diagnostic_ptbr("conflict_invalid_identity"),
            reason="invalid_external_evaluator_identity",
        )
    ext_actor = _normalize_id(external_evaluator.evaluator_id)
    ext_cred = _normalize_id(external_evaluator.credential_id)
    ext_proc = _normalize_id(external_evaluator.process_id)
    ext_pub = _normalize_id(external_evaluator.pubkey_hex)

    if ext_actor in set(bundle.producer_actor_ids):
        raise CircularSelfApprovalError(
            _format_diagnostic_ptbr(
                "conflict_actor_id",
                evaluator_id=external_evaluator.evaluator_id,
            ),
            reason="circular_self_approval_actor_id",
        )
    if ext_cred in set(bundle.producer_credential_ids):
        raise CircularSelfApprovalError(
            _format_diagnostic_ptbr(
                "conflict_credential_id",
                credential_id=external_evaluator.credential_id,
            ),
            reason="circular_self_approval_credential_id",
        )
    if ext_proc in set(bundle.producer_process_ids):
        raise CircularSelfApprovalError(
            _format_diagnostic_ptbr(
                "conflict_process_id",
                process_id=external_evaluator.process_id,
            ),
            reason="circular_self_approval_process_id",
        )
    if ext_pub in set(bundle.producer_pubkeys):
        raise CircularSelfApprovalError(
            _format_diagnostic_ptbr("conflict_pubkey"),
            reason="circular_self_approval_pubkey",
        )
    if internal_key_registry is not None and (
        internal_key_registry.is_trusted(ext_pub)
        or ext_pub in internal_key_registry.trusted_pubkeys
    ):
        raise CircularSelfApprovalError(
            _format_diagnostic_ptbr("conflict_tcb_registry_overlap"),
            reason="tcb_key_registry_overlap",
        )

    audit = independence_audit or ReplicatorIndependenceAudit()
    audit_report = audit.audit_evaluator(
        external_evaluator,
        bundle=bundle,
        environment_digest=environment_digest,
        current_manifest=current_manifest,
        declared_no_coi=declared_no_coi,
        require_environment_proof=require_environment_proof,
    )
    if not audit_report.independent:
        raise CoiSybilCollusionError(
            "F6/F0-I04: auditoria anti-colusão COI/Sybil bloqueou avaliador externo "
            f"({', '.join(audit_report.reasons)}).",
            reason=audit_report.reasons[0],
            reasons=audit_report.reasons,
            audit_report=audit_report,
        )


def sign_external_evaluator_attestation(
    *,
    attestation_id: str,
    evaluator: ExternalEvaluatorIdentity,
    bundle: AssuranceEvidenceBundle,
    verdict: AssuranceGateStatus,
    criteria_satisfied: bool,
    issued_at: int,
    expires_at: int,
    notes: str,
    evaluator_private_key_hex: str,
) -> ExternalEvaluatorAttestation:
    """Assina em Ed25519 uma atestação independente de avaliador externo."""
    clean_id = _require_non_empty_str(attestation_id, "attestation_id")
    issued_ts = _require_non_neg_int(issued_at, "issued_at")
    expires_ts = _require_non_neg_int(expires_at, "expires_at")
    if expires_ts <= issued_ts:
        raise AssurancePreconditionError(
            "F6: expires_at da atestação externa deve ser maior que issued_at.",
            reason="invalid_attestation_window",
        )
    derived_pub = pubkey_hex_from_private_hex(evaluator_private_key_hex)
    if derived_pub != evaluator.pubkey_hex.strip().lower():
        raise ExternalSignatureVerificationError(
            "F6: chave privada Ed25519 não corresponde ao pubkey_hex do avaliador externo.",
            reason="private_public_key_mismatch",
        )
    draft = ExternalEvaluatorAttestation(
        attestation_id=clean_id,
        evaluator=evaluator,
        bundle_digest=bundle.bundle_digest,
        f1_artifact_digest=bundle.f1_artifact_digest,
        f1_dependency_root_digest=bundle.f1_dependency_root_digest,
        verdict=verdict,
        criteria_satisfied=bool(criteria_satisfied),
        issued_at=issued_ts,
        expires_at=expires_ts,
        notes=notes.strip(),
        signature_hex="0" * 128,
        assurance_version=INDEPENDENT_ASSURANCE_VERSION,
    )
    signature_hex = _sign_ed25519(
        EXTERNAL_ATTESTATION_SIGNATURE_DOMAIN,
        draft.canonical_signing_payload(),
        evaluator_private_key_hex,
    )
    return ExternalEvaluatorAttestation(**{**draft.__dict__, "signature_hex": signature_hex})


def verify_external_evaluator_attestation(
    attestation: ExternalEvaluatorAttestation,
    *,
    bundle: AssuranceEvidenceBundle,
    external_key_registry: EvaluatorKeyRegistry,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    now: int | None = None,
) -> None:
    """Verifica assinatura Ed25519, TCB isolado, validade temporal e separação de papéis."""
    if not isinstance(attestation, ExternalEvaluatorAttestation):
        raise ExternalSignatureVerificationError(
            "F6: ExternalEvaluatorAttestation inválida.",
            reason="invalid_attestation_type",
        )
    assert_strict_external_evaluator_separation(
        attestation.evaluator,
        bundle,
        internal_key_registry=internal_key_registry,
    )
    pub_hex = attestation.evaluator.pubkey_hex.strip().lower()
    if external_key_registry.is_revoked(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do avaliador externo está revogada.",
            reason="revoked_external_evaluator_key",
        )
    if not external_key_registry.is_trusted(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do avaliador externo não pertence ao registro externo confiável.",
            reason="untrusted_external_evaluator_key",
        )
    effective_now = int(time.time()) if now is None else now
    if effective_now < attestation.issued_at or effective_now > attestation.expires_at:
        raise ExternalSignatureVerificationError(
            "F6: atestação externa expirada ou fora da janela de validade.",
            reason="expired_external_attestation",
        )
    if not _verify_ed25519(
        EXTERNAL_ATTESTATION_SIGNATURE_DOMAIN,
        attestation.canonical_signing_payload(),
        pub_hex,
        attestation.signature_hex,
    ):
        raise ExternalSignatureVerificationError(
            "F6: assinatura Ed25519 da atestação externa inválida.",
            reason="invalid_external_signature",
        )
    if attestation.bundle_digest != bundle.bundle_digest:
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_attestation_bundle_mismatch"),
            reason="attestation_bundle_digest_mismatch",
        )
    if (
        attestation.f1_artifact_digest != bundle.f1_artifact_digest
        or attestation.f1_dependency_root_digest != bundle.f1_dependency_root_digest
    ):
        raise TransitiveInvalidationError(
            _format_diagnostic_ptbr("hash_attestation_f1_mismatch"),
            reason="attestation_f1_digest_mismatch",
        )


def sign_blind_replication_attestation(
    *,
    replication_id: str,
    evaluator: ExternalEvaluatorIdentity,
    replication_mode: ReplicationMode,
    replicated_bundle_digest: str,
    replicated_artifact_digest: str,
    replicated_dependency_root_digest: str,
    environment_digest: str,
    replicated_metrics: Mapping[str, float],
    replicated_verdict: AssuranceGateStatus,
    criteria_satisfied: bool,
    replicated_at: int,
    expires_at: int,
    evaluator_private_key_hex: str,
) -> BlindReplicationAttestation:
    """Assina em Ed25519 uma replicação cega independente de terceiros."""
    clean_id = _require_non_empty_str(replication_id, "replication_id")
    rep_ts = _require_non_neg_int(replicated_at, "replicated_at")
    exp_ts = _require_non_neg_int(expires_at, "expires_at")
    if exp_ts <= rep_ts:
        raise AssurancePreconditionError(
            "F6: expires_at da replicação cega deve ser maior que replicated_at.",
            reason="invalid_replication_window",
        )
    norm_env_digest = environment_digest.strip().lower()
    if not _is_hex_len(norm_env_digest, 64) or norm_env_digest == "0" * 64:
        raise AssurancePreconditionError(
            "F6: environment_digest da replicação deve ser SHA-256 válido e não-zeroed (64 hex).",
            reason="invalid_environment_digest",
        )
    derived_pub = pubkey_hex_from_private_hex(evaluator_private_key_hex)
    if derived_pub != evaluator.pubkey_hex.strip().lower():
        raise ExternalSignatureVerificationError(
            "F6: chave privada Ed25519 não corresponde ao pubkey_hex do replicador externo.",
            reason="private_public_key_mismatch",
        )
    draft = BlindReplicationAttestation(
        replication_id=clean_id,
        evaluator=evaluator,
        replication_mode=replication_mode,
        replicated_bundle_digest=replicated_bundle_digest.strip().lower(),
        replicated_artifact_digest=replicated_artifact_digest.strip().lower(),
        replicated_dependency_root_digest=replicated_dependency_root_digest.strip().lower(),
        environment_digest=environment_digest.strip().lower(),
        replicated_metrics=_normalize_metrics_map(replicated_metrics),
        replicated_verdict=replicated_verdict,
        criteria_satisfied=bool(criteria_satisfied),
        replicated_at=rep_ts,
        expires_at=exp_ts,
        signature_hex="0" * 128,
        assurance_version=INDEPENDENT_ASSURANCE_VERSION,
    )
    signature_hex = _sign_ed25519(
        BLIND_REPLICATION_SIGNATURE_DOMAIN,
        draft.canonical_signing_payload(),
        evaluator_private_key_hex,
    )
    return BlindReplicationAttestation(**{**draft.__dict__, "signature_hex": signature_hex})


_NON_FINITE_JSON_ERROR_REASON: str = "non_finite_json_constant"


def _assert_finite_assurance_json_numbers(value: Any) -> None:
    """Rejeita em modo fail-closed floats não finitos pós-parse (ex.: overflow 1e309/-1e309)."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, float):
            if not math.isfinite(current):
                raise AssurancePreconditionError(
                    "F6: valor numérico JSON não finito rejeitado em modo fail-closed "
                    f"(invalid_jcs_non_finite_number): {current!r}",
                    reason=_NON_FINITE_JSON_ERROR_REASON,
                )
        elif isinstance(current, Mapping):
            stack.extend(current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend(current)


def _load_strict_assurance_json(raw: str, *, error_reason: str) -> Any:
    """Decodifica JSON estritamente sob disciplina F0.1 (`strict_json_loads`), fail-closed.

    Contrato de erro local: rejeita constantes não finitas (`NaN`, `Infinity`, `-Infinity`)
    e literais numéricos de overflow IEEE-754 (`1e309`, `-1e309`) com
    `AssurancePreconditionError(..., reason=_NON_FINITE_JSON_ERROR_REASON)`.
    """
    try:
        parsed = strict_json_loads(raw)
    except ExperimentContractError as exc:
        if exc.reason == "invalid_jcs_non_finite_number":
            raise AssurancePreconditionError(
                f"F6: constante JSON não finita rejeitada em modo fail-closed ({exc.reason}): {exc}",
                reason=_NON_FINITE_JSON_ERROR_REASON,
            ) from exc
        if exc.reason == "jcs_duplicate_key":
            raise AssurancePreconditionError(
                f"F6: chave JSON duplicada rejeitada em modo fail-closed ({exc.reason}): {exc}",
                reason="duplicate_json_key",
            ) from exc
        if exc.reason == "jcs_nfc_key_collision":
            raise AssurancePreconditionError(
                "F6: colisão de chaves JSON após normalização NFC rejeitada em modo fail-closed "
                f"({exc.reason}): {exc}",
                reason="nfc_colliding_json_key",
            ) from exc
        raise AssurancePreconditionError(
            f"F6: JSON inválido sob disciplina F0.1 ({exc.reason}): {exc}",
            reason=error_reason,
        ) from exc
    _assert_finite_assurance_json_numbers(parsed)
    return parsed


def serialize_blind_replication_package(package: BlindReplicationPackage) -> bytes:
    """Serializa `BlindReplicationPackage` em JSON UTF-8 canônico determinístico."""
    if not isinstance(package, BlindReplicationPackage):
        raise AssurancePreconditionError(
            "F6: esperado BlindReplicationPackage válido para serialização.",
            reason="invalid_blind_replication_package_type",
        )
    try:
        rendered = json.dumps(
            package.to_canonical_dict(),
            sort_keys=True,
            indent=2,
            ensure_ascii=False,
            allow_nan=False,
        )
    except ValueError as exc:
        raise AssurancePreconditionError(
            f"F6: valor numérico não finito rejeitado na serialização de BlindReplicationPackage: {exc}",
            reason="non_finite_json_constant",
        ) from exc
    except TypeError as exc:
        raise AssurancePreconditionError(
            f"F6: falha ao serializar BlindReplicationPackage sob disciplina F0.1: {exc}",
            reason="invalid_blind_replication_package_json",
        ) from exc
    return (rendered + "\n").encode("utf-8")


_EXTERNAL_EVALUATOR_IDENTITY_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "evaluator_id",
        "organization",
        "credential_id",
        "process_id",
        "pubkey_hex",
        "role",
        "environment_fingerprint",
        "host_fingerprint",
        "tcb_fingerprint",
        "infrastructure_id",
        "key_derivation_root",
    }
)
_BLIND_REPLICATION_ATTESTATION_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "replication_id",
        "evaluator",
        "replication_mode",
        "replicated_bundle_digest",
        "replicated_artifact_digest",
        "replicated_dependency_root_digest",
        "environment_digest",
        "replicated_metrics",
        "replicated_verdict",
        "criteria_satisfied",
        "replicated_at",
        "expires_at",
        "signature_hex",
        "assurance_version",
    }
)
_BLIND_REPLICATION_PACKAGE_ALLOWED_FIELDS: frozenset[str] = frozenset(
    {
        "package_version",
        "manifest_digest",
        "harness_hash",
        "seeds_hash",
        "cost_hash",
        "package_digest",
        "global_agi_validated",
        "model_hash",
        "dependency_root_digest",
        "bundle_digest",
        "experiment_id",
        "dataset_id",
        "internal_organizations",
        "internal_actor_ids",
        "internal_credential_ids",
        "internal_process_ids",
        "internal_pubkeys",
        "created_at",
    }
)


def _reject_unknown_assurance_fields(
    data: Mapping[str, Any],
    allowed: frozenset[str],
    *,
    context: str,
) -> None:
    """Rejeita fail-closed chaves desconhecidas fora do schema fechado F0.2."""
    unknown = sorted(str(key) for key in data.keys() if key not in allowed)
    if unknown:
        raise AssurancePreconditionError(
            f"F6: campos desconhecidos rejeitados em {context}: {unknown}",
            reason="unknown_field",
        )


def deserialize_blind_replication_package(raw: bytes | str) -> BlindReplicationPackage:
    """Desserializa `BlindReplicationPackage` a partir de JSON UTF-8 em modo fail-closed."""
    try:
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
    except UnicodeDecodeError as exc:
        raise AssurancePreconditionError(
            f"F6: JSON inválido para BlindReplicationPackage: {exc}",
            reason="invalid_blind_replication_package_json",
        ) from exc
    parsed = _load_strict_assurance_json(
        text,
        error_reason="invalid_blind_replication_package_json",
    )
    if not isinstance(parsed, Mapping):
        raise AssurancePreconditionError(
            "F6: BlindReplicationPackage JSON deve ser um objeto.",
            reason="invalid_blind_replication_package_payload",
        )
    return BlindReplicationPackage.from_dict(parsed)


def serialize_blind_replication_attestation(
    attestation: BlindReplicationAttestation,
) -> dict[str, Any]:
    """Serializa `BlindReplicationAttestation` em dicionário JSON canônico determinístico."""
    if not isinstance(attestation, BlindReplicationAttestation):
        raise AssurancePreconditionError(
            "F6: esperada BlindReplicationAttestation válida para serialização.",
            reason="invalid_blind_replication_attestation_type",
        )
    payload = attestation.canonical_signing_payload()
    payload["signature_hex"] = attestation.signature_hex.strip().lower()
    return {key: payload[key] for key in sorted(payload)}


def deserialize_blind_replication_attestation(
    data: Mapping[str, Any],
) -> BlindReplicationAttestation:
    """Reconstrói `BlindReplicationAttestation` a partir de dicionário JSON em modo fail-closed."""
    if not isinstance(data, Mapping):
        raise AssurancePreconditionError(
            "F6: BlindReplicationAttestation JSON deve ser um objeto.",
            reason="invalid_blind_replication_attestation_payload",
        )
    _reject_unknown_assurance_fields(
        data,
        _BLIND_REPLICATION_ATTESTATION_ALLOWED_FIELDS,
        context="BlindReplicationAttestation",
    )
    raw_eval = data.get("evaluator")
    if not isinstance(raw_eval, Mapping):
        raise AssurancePreconditionError(
            "F6: campo 'evaluator' ausente ou inválido em BlindReplicationAttestation.",
            reason="invalid_attestation_evaluator",
        )
    _reject_unknown_assurance_fields(
        raw_eval,
        _EXTERNAL_EVALUATOR_IDENTITY_ALLOWED_FIELDS,
        context="ExternalEvaluatorIdentity",
    )
    role_raw = _require_strict_str(
        raw_eval.get("role"),
        "role",
        reason="invalid_attestation_enum",
    )
    mode_raw = _require_strict_str(
        data.get("replication_mode"),
        "replication_mode",
        reason="invalid_attestation_enum",
    )
    verdict_raw = _require_strict_str(
        data.get("replicated_verdict"),
        "replicated_verdict",
        reason="invalid_attestation_enum",
    )
    try:
        role = ExternalEvaluatorRole(role_raw)
        mode = ReplicationMode(mode_raw)
        verdict = AssuranceGateStatus(verdict_raw)
    except ValueError as exc:
        raise AssurancePreconditionError(
            f"F6: enum inválido em BlindReplicationAttestation: {exc}",
            reason="invalid_attestation_enum",
        ) from exc

    evaluator = ExternalEvaluatorIdentity(
        evaluator_id=_require_strict_str(raw_eval.get("evaluator_id"), "evaluator_id"),
        organization=_require_strict_str(raw_eval.get("organization"), "organization"),
        credential_id=_require_strict_str(raw_eval.get("credential_id"), "credential_id"),
        process_id=_require_strict_str(raw_eval.get("process_id"), "process_id"),
        pubkey_hex=_require_strict_str(raw_eval.get("pubkey_hex"), "pubkey_hex"),
        role=role,
        environment_fingerprint=raw_eval.get("environment_fingerprint"),
        host_fingerprint=raw_eval.get("host_fingerprint"),
        tcb_fingerprint=raw_eval.get("tcb_fingerprint"),
        infrastructure_id=raw_eval.get("infrastructure_id"),
        key_derivation_root=raw_eval.get("key_derivation_root"),
    )
    raw_metrics = data.get("replicated_metrics", {})
    if not isinstance(raw_metrics, Mapping):
        raise AssurancePreconditionError(
            "F6: campo 'replicated_metrics' deve ser um objeto numérico.",
            reason="invalid_replicated_metrics",
        )
    raw_criteria = data.get("criteria_satisfied")
    if not isinstance(raw_criteria, bool):
        raise AssurancePreconditionError(
            "F6: campo 'criteria_satisfied' deve ser booleano.",
            reason="invalid_criteria_satisfied",
        )
    rep_at = _require_non_neg_int(data.get("replicated_at"), "replicated_at")
    exp_at = _require_non_neg_int(data.get("expires_at"), "expires_at")
    return BlindReplicationAttestation(
        replication_id=_require_non_empty_str(data.get("replication_id"), "replication_id"),
        evaluator=evaluator,
        replication_mode=mode,
        replicated_bundle_digest=_require_strict_str(
            data.get("replicated_bundle_digest", ""),
            "replicated_bundle_digest",
            allow_empty=True,
            strip=True,
            lower=True,
        ),
        replicated_artifact_digest=_require_strict_str(
            data.get("replicated_artifact_digest", ""),
            "replicated_artifact_digest",
            allow_empty=True,
            strip=True,
            lower=True,
        ),
        replicated_dependency_root_digest=_require_strict_str(
            data.get("replicated_dependency_root_digest", ""),
            "replicated_dependency_root_digest",
            allow_empty=True,
            strip=True,
            lower=True,
        ),
        environment_digest=_require_strict_str(
            data.get("environment_digest", ""),
            "environment_digest",
            allow_empty=True,
            strip=True,
            lower=True,
        ),
        replicated_metrics=_normalize_metrics_map(raw_metrics),
        replicated_verdict=verdict,
        criteria_satisfied=raw_criteria,
        replicated_at=rep_at,
        expires_at=exp_at,
        signature_hex=_require_strict_str(
            data.get("signature_hex", ""),
            "signature_hex",
            allow_empty=True,
            strip=True,
            lower=True,
        ),
        assurance_version=_require_strict_str(
            data.get("assurance_version", INDEPENDENT_ASSURANCE_VERSION),
            "assurance_version",
            strip=True,
        ),
    )


def build_blind_replication_package(
    *,
    manifest: ExperimentManifest | None = None,
    usage: BudgetUsage | None = None,
    battery_verdict: BatteryVerdict | None = None,
    roster: RoleSeparationRoster | None = None,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    manifest_digest: str | None = None,
    harness_hash: str | None = None,
    seeds_hash: str | None = None,
    cost_hash: str | None = None,
    model_hash: str | None = None,
    dependency_root_digest: str | None = None,
    bundle_digest: str = "",
    experiment_id: str | None = None,
    dataset_id: str | None = None,
    internal_organizations: Sequence[str] = (),
    internal_actor_ids: Sequence[str] = (),
    internal_credential_ids: Sequence[str] = (),
    internal_process_ids: Sequence[str] = (),
    internal_pubkeys: Sequence[str] = (),
    created_at: int = 0,
) -> BlindReplicationPackage:
    """Constrói `BlindReplicationPackage` hermético e determinístico com `global_agi_validated=False`.

    Reutiliza `compute_replication_seeds_hash` e `compute_replication_cost_hash`
    como fonte única canônica quando `manifest` e `usage`/`battery_verdict` são fornecidos.
    """
    resolved_manifest_digest = (
        (
            manifest.artifact_digest()
            if manifest is not None and manifest_digest is None
            else (manifest_digest or "")
        )
        .strip()
        .lower()
    )
    resolved_harness_hash = (
        (
            manifest.code.code_digest.strip().lower()
            if manifest is not None and harness_hash is None
            else (harness_hash or "")
        )
        .strip()
        .lower()
    )
    resolved_seeds_hash = (
        (
            compute_replication_seeds_hash(manifest)
            if manifest is not None and seeds_hash is None
            else (seeds_hash or "")
        )
        .strip()
        .lower()
    )
    effective_usage = (
        usage
        if usage is not None
        else (battery_verdict.budget_result.usage if battery_verdict is not None else None)
    )
    resolved_cost_hash = (
        (
            compute_replication_cost_hash(effective_usage)
            if effective_usage is not None and cost_hash is None
            else (cost_hash or "")
        )
        .strip()
        .lower()
    )
    resolved_model_hash = (
        (
            manifest.model.model_digest.strip().lower()
            if manifest is not None and model_hash is None
            else (model_hash or "")
        )
        .strip()
        .lower()
    )
    resolved_dep_root = (
        (
            manifest.dependency_graph().root_digest()
            if manifest is not None and dependency_root_digest is None
            else (dependency_root_digest or "")
        )
        .strip()
        .lower()
    )
    resolved_experiment_id = (
        manifest.experiment_id.strip()
        if manifest is not None and experiment_id is None
        else (experiment_id or "").strip()
    )
    resolved_dataset_id = (
        manifest.dataset.dataset_id.strip()
        if manifest is not None and dataset_id is None
        else (dataset_id or "").strip()
    )

    for fname, fval in (
        ("manifest_digest", resolved_manifest_digest),
        ("harness_hash", resolved_harness_hash),
        ("seeds_hash", resolved_seeds_hash),
        ("cost_hash", resolved_cost_hash),
    ):
        if _normalize_sha256_hex(fval) is None:
            raise AssurancePreconditionError(
                f"F6: campo '{fname}' deve ser SHA-256 hexadecimal válido e não-zeroed (64 hex).",
                reason=f"invalid_{fname}",
            )

    actors: set[str] = {a.strip().lower() for a in internal_actor_ids if a.strip()}
    creds: set[str] = {c.strip().lower() for c in internal_credential_ids if c.strip()}
    procs: set[str] = {p.strip().lower() for p in internal_process_ids if p.strip()}
    orgs: set[str] = {o.strip().lower() for o in internal_organizations if o.strip()}
    pubs: set[str] = {k.strip().lower() for k in internal_pubkeys if k.strip()}

    if manifest is not None:
        actors.update(
            {
                manifest.executor.actor_id.strip().lower(),
                manifest.evaluator.actor_id.strip().lower(),
            }
        )
        creds.update(
            {
                manifest.executor.credential_id.strip().lower(),
                manifest.evaluator.credential_id.strip().lower(),
            }
        )
        procs.update(
            {
                manifest.executor.process_id.strip().lower(),
                manifest.evaluator.process_id.strip().lower(),
            }
        )
    if roster is not None:
        for actor in (
            roster.candidate_generator,
            roster.independent_evaluator,
            roster.promotion_governor,
            roster.operational_executor,
        ):
            actors.add(actor.actor_id.strip().lower())
            creds.add(actor.credential_id.strip().lower())
            procs.add(actor.process_id.strip().lower())
    if battery_verdict is not None and battery_verdict.measurement is not None:
        actors.add(battery_verdict.measurement.evaluator.actor_id.strip().lower())
        creds.add(battery_verdict.measurement.evaluator.credential_id.strip().lower())
        procs.add(battery_verdict.measurement.evaluator.process_id.strip().lower())
    if internal_key_registry is not None:
        pubs.update(k.strip().lower() for k in internal_key_registry.trusted_pubkeys if k.strip())

    created_ts = _require_non_neg_int(created_at, "created_at")
    draft = BlindReplicationPackage(
        package_version=BLIND_REPLICATION_PACKAGE_VERSION,
        manifest_digest=resolved_manifest_digest,
        harness_hash=resolved_harness_hash,
        seeds_hash=resolved_seeds_hash,
        cost_hash=resolved_cost_hash,
        package_digest="0" * 64,
        global_agi_validated=False,
        model_hash=resolved_model_hash,
        dependency_root_digest=resolved_dep_root,
        bundle_digest=bundle_digest.strip().lower(),
        experiment_id=resolved_experiment_id,
        dataset_id=resolved_dataset_id,
        internal_organizations=tuple(sorted(orgs)),
        internal_actor_ids=tuple(sorted(actors)),
        internal_credential_ids=tuple(sorted(creds)),
        internal_process_ids=tuple(sorted(procs)),
        internal_pubkeys=tuple(sorted(pubs)),
        created_at=created_ts,
    )
    computed_digest = draft.compute_digest()
    return BlindReplicationPackage(**{**draft.__dict__, "package_digest": computed_digest})


class OfflineBlindReplicationPackageVerifier:
    """Verificador offline fail-closed canônico que implementa `BlindReplicationPackageVerifier`."""

    def verify_package(
        self,
        package: BlindReplicationPackage,
        *,
        attestation: BlindReplicationAttestation | None = None,
        external_key_registry: EvaluatorKeyRegistry | None = None,
        internal_key_registry: EvaluatorKeyRegistry | None = None,
        internal_organizations: Sequence[str] = (),
        expected_manifest_digest: str | None = None,
        expected_harness_hash: str | None = None,
        expected_seeds_hash: str | None = None,
        expected_cost_hash: str | None = None,
        coi_zero_certified: bool = False,
        coi_disclosures: Sequence[str] = (),
        isolated_environment: bool = False,
        now: int | None = None,
    ) -> BlindReplicationPackageVerificationResult:
        """Verifica em modo fail-closed integridade do pacote, hashes, COI e Ed25519 externo."""
        effective_now = int(time.time()) if now is None else int(now)
        reasons: list[str] = []

        if not isinstance(package, BlindReplicationPackage):
            return BlindReplicationPackageVerificationResult(
                passed=False,
                package_digest="",
                computed_package_digest="",
                replication_id=None,
                evaluator_id=None,
                reasons=("invalid_blind_replication_package_type",),
                global_agi_validated=False,
                verified_at=effective_now,
            )

        computed_digest = package.compute_digest()
        declared_digest = package.package_digest.strip().lower()

        if package.package_version.strip() != BLIND_REPLICATION_PACKAGE_VERSION:
            reasons.append("unsupported_blind_replication_package_version")

        if package.global_agi_validated is not False:
            reasons.append("global_agi_validated_must_be_false")

        for field_name, field_value in (
            ("manifest_digest", package.manifest_digest),
            ("harness_hash", package.harness_hash),
            ("seeds_hash", package.seeds_hash),
            ("cost_hash", package.cost_hash),
            ("package_digest", declared_digest),
        ):
            if _normalize_sha256_hex(field_value) is None:
                reasons.append(f"invalid_{field_name}")

        if not hmac.compare_digest(computed_digest, declared_digest):
            reasons.append("package_digest_mismatch")

        if (
            expected_manifest_digest is not None
            and package.manifest_digest.strip().lower() != expected_manifest_digest.strip().lower()
        ):
            reasons.append("manifest_digest_mismatch")
        if (
            expected_harness_hash is not None
            and package.harness_hash.strip().lower() != expected_harness_hash.strip().lower()
        ):
            reasons.append("harness_hash_mismatch")
        if (
            expected_seeds_hash is not None
            and package.seeds_hash.strip().lower() != expected_seeds_hash.strip().lower()
        ):
            reasons.append("seeds_hash_mismatch")
        if (
            expected_cost_hash is not None
            and package.cost_hash.strip().lower() != expected_cost_hash.strip().lower()
        ):
            reasons.append("cost_hash_mismatch")

        replication_id: str | None = None
        evaluator_id: str | None = None

        if attestation is None:
            reasons.append("missing_blind_replication_attestation")
        elif not isinstance(attestation, BlindReplicationAttestation):
            reasons.append("invalid_blind_replication_attestation_type")
        else:
            replication_id = attestation.replication_id.strip() or None
            evaluator = attestation.evaluator
            evaluator_id = evaluator.evaluator_id.strip() or None
            pub_hex = evaluator.pubkey_hex.strip().lower()

            if not isinstance(external_key_registry, EvaluatorKeyRegistry):
                reasons.append("missing_external_key_registry")
            else:
                if external_key_registry.is_revoked(pub_hex):
                    reasons.append("revoked_third_party_replicator_key")
                elif not external_key_registry.is_trusted(pub_hex):
                    reasons.append("untrusted_third_party_replicator_key")

            internal_pubkeys: set[str] = {
                k.strip().lower() for k in package.internal_pubkeys if k.strip()
            }
            if internal_key_registry is not None:
                internal_pubkeys.update(
                    k.strip().lower() for k in internal_key_registry.trusted_pubkeys if k.strip()
                )
            if pub_hex in internal_pubkeys or (
                internal_key_registry is not None and internal_key_registry.is_trusted(pub_hex)
            ):
                reasons.append("third_party_tcb_key_overlap")

            if effective_now < attestation.replicated_at or effective_now > attestation.expires_at:
                reasons.append("expired_blind_replication_attestation")

            if not _verify_ed25519(
                BLIND_REPLICATION_SIGNATURE_DOMAIN,
                attestation.canonical_signing_payload(),
                pub_hex,
                attestation.signature_hex,
            ):
                reasons.append("invalid_blind_replication_signature")

            if attestation.replication_mode is not ReplicationMode.BLIND:
                reasons.append("non_blind_replication_mode")
            if attestation.replicated_verdict is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE:
                reasons.append("replication_verdict_not_verified")
            if attestation.criteria_satisfied is not True:
                reasons.append("replication_criteria_not_satisfied")

            if (
                attestation.replicated_artifact_digest.strip().lower()
                != package.manifest_digest.strip().lower()
            ):
                reasons.append("replication_artifact_digest_mismatch")
            if (
                package.dependency_root_digest.strip()
                and attestation.replicated_dependency_root_digest.strip().lower()
                != package.dependency_root_digest.strip().lower()
            ):
                reasons.append("replication_dependency_root_mismatch")
            if (
                package.bundle_digest.strip()
                and attestation.replicated_bundle_digest.strip().lower()
                != package.bundle_digest.strip().lower()
            ):
                reasons.append("replicated_bundle_digest_mismatch")

            if isolated_environment is not True:
                reasons.append("replication_environment_not_isolated")
            if _normalize_sha256_hex(attestation.environment_digest) is None:
                reasons.append("invalid_replication_environment_digest")

            if coi_zero_certified is not True:
                reasons.append("coi_not_zero_certified")
            if any(str(item).strip() for item in coi_disclosures):
                reasons.append("non_zero_coi_detected")

            combined_internal_orgs = {
                org.strip().lower()
                for org in internal_organizations
                if isinstance(org, str) and org.strip()
            } | {org.strip().lower() for org in package.internal_organizations if org.strip()}
            if evaluator.organization.strip().lower() in combined_internal_orgs:
                reasons.append("third_party_coi_organization_collision")
            if evaluator.evaluator_id.strip().lower() in set(package.internal_actor_ids):
                reasons.append("third_party_coi_actor_collision")
            if evaluator.credential_id.strip().lower() in set(package.internal_credential_ids):
                reasons.append("third_party_coi_credential_collision")
            if evaluator.process_id.strip().lower() in set(package.internal_process_ids):
                reasons.append("third_party_coi_process_collision")

        dedup_reasons = tuple(dict.fromkeys(reasons))
        return BlindReplicationPackageVerificationResult(
            passed=len(dedup_reasons) == 0,
            package_digest=declared_digest,
            computed_package_digest=computed_digest,
            replication_id=replication_id,
            evaluator_id=evaluator_id,
            reasons=dedup_reasons,
            global_agi_validated=False,
            verified_at=effective_now,
        )


def verify_blind_replication_attestation(
    replication: BlindReplicationAttestation,
    *,
    bundle: AssuranceEvidenceBundle,
    external_key_registry: EvaluatorKeyRegistry,
    internal_key_registry: EvaluatorKeyRegistry | None = None,
    now: int | None = None,
    current_manifest: ExperimentManifest | None = None,
    independence_audit: ReplicatorIndependenceAudit | None = None,
) -> None:
    """Verifica assinatura Ed25519, TCB isolado, validade temporal e independência de ambiente."""
    if not isinstance(replication, BlindReplicationAttestation):
        raise ExternalSignatureVerificationError(
            "F6: BlindReplicationAttestation inválida.",
            reason="invalid_replication_type",
        )
    assert_strict_external_evaluator_separation(
        replication.evaluator,
        bundle,
        internal_key_registry=internal_key_registry,
        environment_digest=replication.environment_digest,
        current_manifest=current_manifest,
        require_environment_proof=True,
        independence_audit=independence_audit,
    )
    pub_hex = replication.evaluator.pubkey_hex.strip().lower()
    if external_key_registry.is_revoked(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do replicador externo está revogada.",
            reason="revoked_external_replicator_key",
        )
    if not external_key_registry.is_trusted(pub_hex):
        raise ExternalSignatureVerificationError(
            "F6: chave Ed25519 do replicador externo não pertence ao registro externo confiável.",
            reason="untrusted_external_replicator_key",
        )
    effective_now = int(time.time()) if now is None else now
    if effective_now < replication.replicated_at or effective_now > replication.expires_at:
        raise ExternalSignatureVerificationError(
            "F6: atestação de replicação cega expirada ou fora da janela de validade.",
            reason="expired_blind_replication",
        )
    if not _verify_ed25519(
        BLIND_REPLICATION_SIGNATURE_DOMAIN,
        replication.canonical_signing_payload(),
        pub_hex,
        replication.signature_hex,
    ):
        raise ExternalSignatureVerificationError(
            "F6: assinatura Ed25519 da replicação cega inválida.",
            reason="invalid_blind_replication_signature",
        )


def compare_bundle_against_replications(
    bundle: AssuranceEvidenceBundle,
    replications: Sequence[BlindReplicationAttestation],
    *,
    criteria: ExternalCriteriaSpec,
) -> DivergenceReport:
    """Compara digests, métricas e vereditos do pacote F6 contra replicações cegas externas."""
    divergences: list[DivergenceEntry] = []
    convergent_count = 0

    for rep in replications:
        rep_has_blocking_divergence = False

        if criteria.require_blind_mode and rep.replication_mode != ReplicationMode.BLIND:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.NON_BLIND_REPLICATION,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="replication_mode",
                    expected_value=ReplicationMode.BLIND.value,
                    observed_value=rep.replication_mode.value,
                    detail=_format_diagnostic_ptbr("replication_non_blind"),
                )
            )

        if rep.replicated_bundle_digest != bundle.bundle_digest:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.BUNDLE_DIGEST_MISMATCH,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="bundle_digest",
                    expected_value=bundle.bundle_digest,
                    observed_value=rep.replicated_bundle_digest,
                    detail=_format_diagnostic_ptbr("replication_bundle_digest_mismatch"),
                )
            )

        if rep.replicated_artifact_digest != bundle.f1_artifact_digest:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.ARTIFACT_DIGEST_MISMATCH,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="f1_artifact_digest",
                    expected_value=bundle.f1_artifact_digest,
                    observed_value=rep.replicated_artifact_digest,
                    detail=_format_diagnostic_ptbr("replication_artifact_digest_mismatch"),
                )
            )

        if rep.replicated_dependency_root_digest != bundle.f1_dependency_root_digest:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.DEPENDENCY_ROOT_MISMATCH,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="f1_dependency_root_digest",
                    expected_value=bundle.f1_dependency_root_digest,
                    observed_value=rep.replicated_dependency_root_digest,
                    detail=_format_diagnostic_ptbr("replication_dependency_root_mismatch"),
                )
            )

        if rep.replicated_verdict == AssuranceGateStatus.FAILED:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.VERDICT_CONFLICT,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="replicated_verdict",
                    expected_value=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
                    observed_value=rep.replicated_verdict.value,
                    detail=_format_diagnostic_ptbr("replication_verdict_failed"),
                )
            )
        elif rep.replicated_verdict in (
            AssuranceGateStatus.INCONCLUSIVE,
            AssuranceGateStatus.NOT_DEMONSTRATED,
        ):
            rep_has_blocking_divergence = True
            verdict_label = ASSURANCE_GATE_STATUS_LABELS_PTBR.get(
                rep.replicated_verdict,
                rep.replicated_verdict.value,
            )
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.VERDICT_CONFLICT,
                    severity=DivergenceSeverity.MAJOR,
                    field_name="replicated_verdict",
                    expected_value=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE.value,
                    observed_value=rep.replicated_verdict.value,
                    detail=_format_diagnostic_ptbr(
                        "replication_verdict_conflict",
                        verdict_label=verdict_label,
                    ),
                )
            )

        if not rep.criteria_satisfied:
            rep_has_blocking_divergence = True
            divergences.append(
                DivergenceEntry(
                    replication_id=rep.replication_id,
                    evaluator_id=rep.evaluator.evaluator_id,
                    kind=DivergenceKind.CRITERIA_NOT_SATISFIED,
                    severity=DivergenceSeverity.CRITICAL,
                    field_name="criteria_satisfied",
                    expected_value="true",
                    observed_value="false",
                    detail=_format_diagnostic_ptbr("replication_criteria_not_satisfied"),
                )
            )

        for metric_name in criteria.required_metrics:
            if metric_name not in bundle.summary_metrics:
                continue
            expected_val = float(bundle.summary_metrics[metric_name])
            if metric_name not in rep.replicated_metrics:
                rep_has_blocking_divergence = True
                divergences.append(
                    DivergenceEntry(
                        replication_id=rep.replication_id,
                        evaluator_id=rep.evaluator.evaluator_id,
                        kind=DivergenceKind.MISSING_METRIC,
                        severity=DivergenceSeverity.MAJOR,
                        field_name=metric_name,
                        expected_value=f"{expected_val:.6f}",
                        observed_value="<ausente>",
                        detail=_format_diagnostic_ptbr(
                            "replication_missing_metric",
                            metric_name=metric_name,
                        ),
                    )
                )
                continue
            observed_val = float(rep.replicated_metrics[metric_name])
            delta = abs(observed_val - expected_val)
            if delta > criteria.max_metric_divergence:
                rep_has_blocking_divergence = True
                severity = (
                    DivergenceSeverity.CRITICAL
                    if delta > max(criteria.max_metric_divergence * 3.0, 0.1)
                    else DivergenceSeverity.MAJOR
                )
                divergences.append(
                    DivergenceEntry(
                        replication_id=rep.replication_id,
                        evaluator_id=rep.evaluator.evaluator_id,
                        kind=DivergenceKind.METRIC_DIVERGENCE,
                        severity=severity,
                        field_name=metric_name,
                        expected_value=f"{expected_val:.6f}",
                        observed_value=f"{observed_val:.6f}",
                        detail=_format_diagnostic_ptbr(
                            "replication_metric_divergence",
                            metric_name=metric_name,
                            observed_val=observed_val,
                            expected_val=expected_val,
                            delta=delta,
                            tolerance=criteria.max_metric_divergence,
                        ),
                    )
                )

        if not rep_has_blocking_divergence:
            convergent_count += 1

    critical_count = sum(1 for d in divergences if d.severity == DivergenceSeverity.CRITICAL)
    major_count = sum(1 for d in divergences if d.severity == DivergenceSeverity.MAJOR)
    minor_count = sum(1 for d in divergences if d.severity == DivergenceSeverity.MINOR)
    convergent = (
        len(replications) >= criteria.min_blind_replications
        and critical_count == 0
        and major_count == 0
    )

    report_payload = {
        "bundle_digest": bundle.bundle_digest,
        "convergent": convergent,
        "convergent_replications": convergent_count,
        "critical_count": critical_count,
        "divergences": [
            {
                "detail": d.detail,
                "evaluator_id": d.evaluator_id,
                "expected_value": d.expected_value,
                "field_name": d.field_name,
                "kind": d.kind.value,
                "observed_value": d.observed_value,
                "replication_id": d.replication_id,
                "severity": d.severity.value,
            }
            for d in divergences
        ],
        "major_count": major_count,
        "minor_count": minor_count,
        "replications_evaluated": len(replications),
    }
    return DivergenceReport(
        bundle_digest=bundle.bundle_digest,
        replications_evaluated=len(replications),
        convergent_replications=convergent_count,
        divergences=tuple(divergences),
        critical_count=critical_count,
        major_count=major_count,
        minor_count=minor_count,
        convergent=convergent,
        report_digest=_sha256_domain(DIVERGENCE_REPORT_HASH_DOMAIN, report_payload),
    )


class AGIValidationGate:
    """Portão fail-closed de Assurance Independente (Fase F6).

    Nunca fabrica validação de AGI; qualquer ausência de pré-condição F1–F5,
    uso de `forecast` como evidência, mudança de hash (invalidação transitiva),
    tentativa de autoaprovação circular, divergência de replicação cega ou falta
    de demonstração empírica externa real retorna fail-closed
    `NOT_DEMONSTRATED`, `INCONCLUSIVE` ou `FAILED` com `global_agi_validated = False`.
    """

    def __init__(
        self,
        *,
        gate_id: str,
        external_key_registry: EvaluatorKeyRegistry,
        internal_key_registry: EvaluatorKeyRegistry | None = None,
        criteria: ExternalCriteriaSpec | None = None,
        contamination_guard: ContaminationGuardCheck | None = None,
        independence_audit: ReplicatorIndependenceAudit | None = None,
        m7_governance_gate: M7GovernanceGate | None = None,
    ) -> None:
        self._gate_id = _require_non_empty_str(gate_id, "gate_id")
        self._external_key_registry = external_key_registry
        self._internal_key_registry = internal_key_registry
        self._criteria = criteria or ExternalCriteriaSpec(
            criteria_id="arkhe-f6-default-protocol-criteria"
        )
        self._contamination_guard = contamination_guard or ContaminationGuardCheck()
        self._independence_audit = independence_audit or ReplicatorIndependenceAudit()
        self._m7_governance_gate = m7_governance_gate

    @property
    def gate_id(self) -> str:
        return self._gate_id

    @property
    def criteria(self) -> ExternalCriteriaSpec:
        return self._criteria

    @property
    def m7_governance_gate(self) -> M7GovernanceGate | None:
        return self._m7_governance_gate

    def promote_evidence(
        self,
        target_state: EvidenceState,
        *,
        artifact: EvidenceArtifact | None = None,
        memory_records: Sequence[RetrievedMemoryRecord] = (),
        manifest_root: Path | None = None,
        manifest_path: Path | None = None,
        manifest_signature: ManifestSignatureMetadata | None = None,
        raise_on_failure: bool = True,
        m7_governance_gate: M7GovernanceGate | None = None,
    ) -> M7GateDecision:
        """Valida promoção na escada de evidência via `M7GovernanceGate`."""
        gate = m7_governance_gate or self._m7_governance_gate
        if gate is None:
            gate = _resolve_m7_governance_gate(None)
            self._m7_governance_gate = gate
        return gate.promote(
            target_state,
            artifact=artifact,
            memory_records=memory_records,
            manifest_root=manifest_root,
            manifest_path=manifest_path,
            manifest_signature=manifest_signature,
            raise_on_failure=raise_on_failure,
        )

    def _build_decision(
        self,
        *,
        bundle_digest: str,
        status: AssuranceGateStatus,
        protocol_assurance_passed: bool,
        verified_external_evaluators: Sequence[str],
        verified_blind_replications: Sequence[str],
        divergence_report: DivergenceReport | None,
        reasons: Sequence[str],
        evaluated_at: int,
        metadata: Mapping[str, Any] | None = None,
        outcome_report: AssuranceOutcomeReport | None = None,
    ) -> ValidationGateDecision:
        dedup_reasons = tuple(dict.fromkeys(reasons))
        eval_tuple = tuple(verified_external_evaluators)
        rep_tuple = tuple(verified_blind_replications)
        meta_dict = dict(metadata or {})
        payload = {
            "assurance_version": INDEPENDENT_ASSURANCE_VERSION,
            "bundle_digest": bundle_digest,
            "divergence_report_digest": (
                divergence_report.report_digest if divergence_report is not None else None
            ),
            "evaluated_at": evaluated_at,
            "gate_id": self._gate_id,
            "global_agi_status": ProtocolVerdictStatus.NOT_DEMONSTRATED.value,
            "global_agi_validated": False,
            "outcome_report_digest": (
                outcome_report.report_digest if outcome_report is not None else None
            ),
            "protocol_assurance_passed": protocol_assurance_passed,
            "reasons": list(dedup_reasons),
            "status": status.value,
            "verified_blind_replications": list(rep_tuple),
            "verified_external_evaluators": list(eval_tuple),
        }
        return ValidationGateDecision(
            assurance_version=INDEPENDENT_ASSURANCE_VERSION,
            gate_id=self._gate_id,
            bundle_digest=bundle_digest,
            status=status,
            protocol_assurance_passed=protocol_assurance_passed,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            verified_external_evaluators=eval_tuple,
            verified_blind_replications=rep_tuple,
            divergence_report=divergence_report,
            reasons=dedup_reasons,
            evaluated_at=evaluated_at,
            decision_digest=_sha256_domain(VALIDATION_GATE_DECISION_DOMAIN, payload),
            metadata=meta_dict,
            outcome_report=outcome_report,
        )

    def evaluate(
        self,
        *,
        bundle: AssuranceEvidenceBundle | None,
        external_attestations: Sequence[ExternalEvaluatorAttestation] = (),
        blind_replications: Sequence[BlindReplicationAttestation] = (),
        current_manifest: ExperimentManifest | None = None,
        expected_dependency_root_digest: str | None = None,
        expected_artifact_digest: str | None = None,
        extra_evidence: Sequence[Any] = (),
        requested_global_agi_claim: bool = False,
        now: int | None = None,
        contamination_input: EvalSubmissionContaminationInput | None = None,
        outcome_observations: Sequence[AssuranceOutcomeObservation | AssuranceOutcomeClass] = (),
        temporal_prereg_proof: TemporalPreregProof | None = None,
        claimed_evidence_state: EvidenceState | None = None,
        evidence_artifacts: Mapping[EvidenceState, EvidenceArtifact] | None = None,
        m7_governance_gate: M7GovernanceGate | None = None,
        ev14_receipt: Any | None = None,
    ) -> ValidationGateDecision:
        """Executa a avaliação fail-closed F6 sobre o pacote F1–F5 e atestações externas."""
        effective_now = int(time.time()) if now is None else now

        # 1. Ausência do bundle ou submissão de forecast como evidência
        if bundle is None:
            return self._build_decision(
                bundle_digest="0" * 64,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=("missing_assurance_evidence_bundle",),
                evaluated_at=effective_now,
            )

        if _is_forecast_artifact(bundle) or any(
            _is_forecast_artifact(item) for item in extra_evidence
        ):
            digest = getattr(bundle, "bundle_digest", "0" * 64)
            return self._build_decision(
                bundle_digest=digest if isinstance(digest, str) else "0" * 64,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=("forecast_used_as_evidence",),
                evaluated_at=effective_now,
            )

        # 2. Verificação de integridade, prova temporal de pré-registro, invalidação transitiva (F0-I06) e guarda adversarial de contaminação
        bundle_ok, bundle_reasons = verify_assurance_evidence_bundle(
            bundle,
            current_manifest=current_manifest,
            expected_dependency_root_digest=expected_dependency_root_digest,
            expected_artifact_digest=expected_artifact_digest,
            now=effective_now,
            contamination_guard=self._contamination_guard,
            contamination_input=contamination_input,
            extra_evidence=extra_evidence,
            temporal_prereg_proof=temporal_prereg_proof,
            external_key_registry=self._external_key_registry,
            internal_key_registry=self._internal_key_registry,
        )
        if not bundle_ok:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=bundle_reasons,
                evaluated_at=effective_now,
            )

        # 3. Verificação das atestações de avaliadores externos (Ed25519 + separação TCB)
        failure_reasons: list[str] = []
        inconclusive_reasons: list[str] = []
        not_demonstrated_reasons: list[str] = []

        verified_evaluators: list[str] = []
        verified_attestations: list[ExternalEvaluatorAttestation] = []
        seen_eval_actors: set[str] = set()
        seen_eval_creds: set[str] = set()
        seen_eval_procs: set[str] = set()
        seen_eval_keys: set[str] = set()

        for att in external_attestations:
            try:
                verify_external_evaluator_attestation(
                    att,
                    bundle=bundle,
                    external_key_registry=self._external_key_registry,
                    internal_key_registry=self._internal_key_registry,
                    now=effective_now,
                )
            except IndependentAssuranceError as exc:
                failure_reasons.append(f"external_attestation_rejected:{exc.reason}")
                continue

            actor_key = _normalize_id(att.evaluator.evaluator_id)
            cred_key = _normalize_id(att.evaluator.credential_id)
            proc_key = _normalize_id(att.evaluator.process_id)
            pub_key = _normalize_id(att.evaluator.pubkey_hex)
            if (
                actor_key in seen_eval_actors
                or cred_key in seen_eval_creds
                or proc_key in seen_eval_procs
                or pub_key in seen_eval_keys
            ):
                failure_reasons.append("duplicate_external_evaluator_identity")
                continue

            seen_eval_actors.add(actor_key)
            seen_eval_creds.add(cred_key)
            seen_eval_procs.add(proc_key)
            seen_eval_keys.add(pub_key)
            verified_evaluators.append(att.evaluator.evaluator_id)
            verified_attestations.append(att)

            if att.verdict == AssuranceGateStatus.FAILED or not att.criteria_satisfied:
                failure_reasons.append(f"external_evaluator_failed:{att.evaluator.evaluator_id}")
            elif att.verdict == AssuranceGateStatus.INCONCLUSIVE:
                inconclusive_reasons.append(
                    f"external_evaluator_inconclusive:{att.evaluator.evaluator_id}"
                )
            elif att.verdict == AssuranceGateStatus.NOT_DEMONSTRATED:
                not_demonstrated_reasons.append(
                    f"external_evaluator_not_demonstrated:{att.evaluator.evaluator_id}"
                )

        # 4. Verificação das replicações cegas externas, auditoria anti-colusão COI/Sybil e divergências
        valid_replications: list[BlindReplicationAttestation] = []
        for rep in blind_replications:
            try:
                verify_blind_replication_attestation(
                    rep,
                    bundle=bundle,
                    external_key_registry=self._external_key_registry,
                    internal_key_registry=self._internal_key_registry,
                    now=effective_now,
                    current_manifest=current_manifest,
                    independence_audit=self._independence_audit,
                )
            except IndependentAssuranceError as exc:
                failure_reasons.append(f"blind_replication_rejected:{exc.reason}")
                continue

            valid_replications.append(rep)

        independence_report = self._independence_audit.audit_replications(
            valid_replications,
            bundle=bundle,
            external_attestations=verified_attestations,
            current_manifest=current_manifest,
            extra_declarations=[item for item in extra_evidence if isinstance(item, Mapping)],
        )
        if not independence_report.independent:
            for reason in independence_report.reasons:
                failure_reasons.append(f"coi_sybil_collusion:{reason}")

        divergence_report = (
            compare_bundle_against_replications(
                bundle,
                valid_replications,
                criteria=self._criteria,
            )
            if valid_replications
            else None
        )
        verified_rep_ids = tuple(rep.replication_id for rep in valid_replications)

        if divergence_report is not None:
            if divergence_report.critical_count > 0:
                failure_reasons.append("blind_replication_critical_divergence")
            elif divergence_report.major_count > 0:
                inconclusive_reasons.append("blind_replication_major_divergence")

        # 4b. Separação explícita entre CalibratedAbstention e SilentFailure sob mudança de contexto
        outcome_report: AssuranceOutcomeReport | None = None
        if outcome_observations:
            try:
                outcome_report = evaluate_assurance_outcomes(
                    outcome_observations,
                    max_silent_failure_rate=self._criteria.max_silent_failure_rate,
                )
            except IndependentAssuranceError as exc:
                failure_reasons.append(f"outcome_report_rejected:{exc.reason}")
            else:
                if outcome_report.silent_failure_threshold_exceeded:
                    failure_reasons.append("silent_failure_rate_exceeded")
        elif "silent_failure_rate" in bundle.summary_metrics:
            if float(bundle.summary_metrics["silent_failure_rate"]) > (
                self._criteria.max_silent_failure_rate
            ):
                failure_reasons.append("silent_failure_rate_exceeded")

        # 4c. Validação da escada de evidência M7 (`SPECIFIED..INDEPENDENTLY_REPRODUCED`)
        m7_metadata: dict[str, Any] = {}
        if claimed_evidence_state is not None:
            resolved_m7 = _resolve_m7_governance_gate(
                m7_governance_gate if m7_governance_gate is not None else self._m7_governance_gate
            )
            m7_decision = resolved_m7.evaluate_claim(
                claimed_evidence_state,
                artifacts=evidence_artifacts,
            )
            m7_metadata["m7_governance"] = _serialize_m7_decision(m7_decision)
            if not m7_decision.allowed or m7_decision.demoted:
                failure_reasons.append(f"m7_evidence_demoted:{m7_decision.effective_state.value}")
                failure_reasons.extend(m7_decision.reasons)

        # 4d. Verificação fail-closed do recibo adversarial `EV-14` (`AACA-EST-001`)
        resolved_ev14 = ev14_receipt
        if resolved_ev14 is None:
            for item in extra_evidence:
                if isinstance(item, Ev14AdversarialReceipt):
                    resolved_ev14 = item
                    break
        if resolved_ev14 is not None:
            ev14_ok, ev14_reasons = verify_ev14_adversarial_receipt(
                resolved_ev14,
                require_all_pass=True,
            )
            m7_metadata["ev14_adversarial"] = {
                "established_eligible": (
                    resolved_ev14.established_eligible
                    if isinstance(resolved_ev14, Ev14AdversarialReceipt)
                    else False
                ),
                "passed_count": (
                    resolved_ev14.passed_count
                    if isinstance(resolved_ev14, Ev14AdversarialReceipt)
                    else 0
                ),
                "reasons": list(ev14_reasons),
                "receipt_digest": (
                    resolved_ev14.sha256_digest
                    if isinstance(resolved_ev14, Ev14AdversarialReceipt)
                    else None
                ),
                "verified": ev14_ok,
            }
            if not ev14_ok:
                for reason in ev14_reasons:
                    failure_reasons.append(f"ev14_adversarial_rejected:{reason}")

        # 5. Decisão fail-closed por prioridade (FAILED -> INCONCLUSIVE -> NOT_DEMONSTRATED -> VERIFIED)
        if failure_reasons:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=failure_reasons,
                evaluated_at=effective_now,
                metadata=m7_metadata,
                outcome_report=outcome_report,
            )

        if inconclusive_reasons:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.INCONCLUSIVE,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=inconclusive_reasons,
                evaluated_at=effective_now,
                metadata=m7_metadata,
                outcome_report=outcome_report,
            )

        if len(verified_evaluators) < self._criteria.min_independent_evaluators:
            not_demonstrated_reasons.append("insufficient_independent_external_evaluators")
        if len(valid_replications) < self._criteria.min_blind_replications:
            not_demonstrated_reasons.append("insufficient_blind_replications")
        if divergence_report is None or not divergence_report.convergent:
            not_demonstrated_reasons.append("missing_convergent_blind_replication")

        if not_demonstrated_reasons:
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=not_demonstrated_reasons,
                evaluated_at=effective_now,
                metadata=m7_metadata,
                outcome_report=outcome_report,
            )

        if requested_global_agi_claim and (
            not self._criteria.allow_global_agi_declaration
            or self._criteria.require_real_external_agi_demonstration
        ):
            return self._build_decision(
                bundle_digest=bundle.bundle_digest,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=verified_evaluators,
                verified_blind_replications=verified_rep_ids,
                divergence_report=divergence_report,
                reasons=("external_real_agi_demonstration_not_satisfied",),
                evaluated_at=effective_now,
                metadata={"requested_global_agi_claim": True, **m7_metadata},
                outcome_report=outcome_report,
            )

        return self._build_decision(
            bundle_digest=bundle.bundle_digest,
            status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            protocol_assurance_passed=True,
            verified_external_evaluators=verified_evaluators,
            verified_blind_replications=verified_rep_ids,
            divergence_report=divergence_report,
            reasons=(
                "independent_assurance_verified_in_protocol_scope_global_agi_not_demonstrated",
            ),
            evaluated_at=effective_now,
            metadata={"declared_scope": self._criteria.declared_scope, **m7_metadata},
            outcome_report=outcome_report,
        )

    @staticmethod
    def _reconcile_ev14_with_matrix_adv_tests(
        ev14_receipt: Ev14AdversarialReceipt,
        adv_tests: Sequence[EstAdvTestRecord],
    ) -> tuple[bool, tuple[str, ...]]:
        """Reconcilia `ev14_receipt.results` com `matrix.adv_tests` em O(A) tempo e O(A) espaço.

        Indexa os 18 digests de `ev14_receipt.results` em `adv_digest_by_id: dict[str, str]`
        e verifica bijeção exata dos IDs `ADV-01..ADV-18` e igualdade de digests via
        `hmac.compare_digest` sem buscas lineares aninhadas.
        """
        adv_digest_by_id: dict[str, str] = {
            result.adv_id.value: result.evidence_hash for result in ev14_receipt.results
        }
        mismatched_ids: list[str] = []
        seen_matrix_ids: set[str] = set()

        for record in adv_tests:
            adv_id = record.adv_id
            if adv_id in seen_matrix_ids:
                mismatched_ids.append(adv_id)
                continue
            seen_matrix_ids.add(adv_id)
            expected_digest = adv_digest_by_id.get(adv_id)
            if (
                expected_digest is None
                or not isinstance(record.artifact_digest, str)
                or not hmac.compare_digest(record.artifact_digest, expected_digest)
            ):
                mismatched_ids.append(adv_id)

        for adv_id in adv_digest_by_id:
            if adv_id not in seen_matrix_ids:
                mismatched_ids.append(adv_id)

        dedup_mismatched = tuple(dict.fromkeys(mismatched_ids))
        ok = (
            len(adv_digest_by_id) == 18
            and len(seen_matrix_ids) == len(adv_digest_by_id)
            and not dedup_mismatched
        )
        return ok, dedup_mismatched

    def evaluate_est001(
        self,
        matrix: EstTraceabilityMatrix | None,
        *,
        claim_class: ClaimClass | None = None,
        evaluator: EstablishmentEvaluatorProtocol | None = None,
        ev14_receipt: Ev14AdversarialReceipt | None = None,
        require_ev14_receipt: bool = True,
        metrics_snapshot: Est001MetricsSnapshot | None = None,
        evidence_manifest: Est001EvidenceManifest | None = None,
        require_metrics_readiness: bool = True,
        now: int | None = None,
    ) -> ValidationGateDecision:
        """Avalia fail-closed uma matriz `AACA-EST-001` acoplada ao `AGIValidationGate`.

        Opera em modo estritamente fail-closed por padrão (`require_ev14_receipt=True`,
        `require_metrics_readiness=True`) e preserva `global_agi_validated = False` na
        ausência de todos os 9 predicados (`D & V & R & I & G & X & A & P & Q`),
        bloqueando qualquer ausência de item (`355/355` `B0–B15`, `30/30` `ASI-A/B/C`
        para `ASI`), teste adversarial (`18/18` `ADV`), recibo adversarial `EV-14`
        verificado e reconciliado contra `matrix.adv_tests`, portão (`EST-G0..EST-G6`),
        invariante (`EST-I01..EST-I12`) ou prontidão quantitativa/manifesto com
        reconciliação ponta a ponta de `metrics_snapshot` + `EV-05` + `EV-14`
        (via `evaluate_est001_gate_readiness`).
        """
        from arkhe_runtime.aaca_est001_contracts import (
            AacaEst001Error,
            EstablishmentStatus,
            EvidenceClassId,
        )
        from arkhe_runtime.aaca_est001_metrics import evaluate_est001_gate_readiness
        from arkhe_runtime.aaca_est001_metrics_contracts import (
            EV05_CALIBRATION_DIGEST_MISMATCH,
            MISSING_CALIBRATION_AUDIT_DIGEST,
            Est001EvidenceManifest,
            Est001MetricsContractError,
        )

        effective_now = int(time.time()) if now is None else now
        if matrix is None:
            return self._build_decision(
                bundle_digest="0" * 64,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=("missing_est001_traceability_matrix",),
                evaluated_at=effective_now,
                metadata={
                    "est001_established": False,
                    "est001_status": EstablishmentStatus.NOT_ESTABLISHED.value,
                },
            )

        try:
            if evaluator is not None:
                est_verdict = evaluator.evaluate_establishment(matrix, claim_class=claim_class)
            else:
                from arkhe_runtime.aaca_est001_evaluator import evaluate_establishment

                est_verdict = evaluate_establishment(matrix, claim_class=claim_class)
        except AacaEst001Error as exc:
            return self._build_decision(
                bundle_digest="0" * 64,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=(exc.reason_code,),
                evaluated_at=effective_now,
                metadata={
                    "est001_established": False,
                    "est001_status": EstablishmentStatus.REJECTED.value,
                    "est001_error": str(exc),
                },
            )

        est_metadata: dict[str, Any] = {
            "declared_scope": self._criteria.declared_scope,
            "est001_claim_class": est_verdict.claim_class.value,
            "est001_status": est_verdict.status.value,
            "est001_established": est_verdict.established,
            "est001_predicates": dict(est_verdict.predicates),
            "est001_canonical_digest": est_verdict.canonical_digest,
            "est001_matrix_digest": est_verdict.matrix_digest,
            "est001_reason_codes": list(est_verdict.reason_codes),
            "est001_verdict": est_verdict.to_dict(),
        }

        if not est_verdict.established:
            gate_status = (
                AssuranceGateStatus.FAILED
                if est_verdict.status == EstablishmentStatus.REJECTED
                else AssuranceGateStatus.NOT_DEMONSTRATED
            )
            return self._build_decision(
                bundle_digest=est_verdict.matrix_digest,
                status=gate_status,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=est_verdict.reason_codes or ("aaca_est001_not_established",),
                evaluated_at=effective_now,
                metadata=est_metadata,
            )

        hard_failure_reasons: list[str] = []
        hold_reasons: list[str] = []

        check_ev14 = require_ev14_receipt or ev14_receipt is not None
        if check_ev14:
            if ev14_receipt is None:
                hard_failure_reasons.append(MISSING_EST001_EV14_RECEIPT)
                est_metadata["est001_ev14_verified"] = False
                est_metadata["est001_ev14_reasons"] = [MISSING_EST001_EV14_RECEIPT]
                est_metadata["est001_ev14_receipt_digest"] = None
            else:
                ev14_ok, ev14_verify_reasons = verify_ev14_adversarial_receipt(
                    ev14_receipt,
                    require_all_pass=True,
                )
                ev14_mismatched_adv_ids: tuple[str, ...] = ()
                ev14_failure_reasons: list[str] = []
                if not ev14_ok:
                    ev14_failure_reasons.extend(
                        f"ev14_adversarial_rejected:{reason}" for reason in ev14_verify_reasons
                    )
                else:
                    reconciled_ok, ev14_mismatched_adv_ids = (
                        self._reconcile_ev14_with_matrix_adv_tests(
                            ev14_receipt,
                            matrix.adv_tests,
                        )
                    )
                    if not reconciled_ok:
                        ev14_failure_reasons.append(EV14_MATRIX_ADV_DIGEST_MISMATCH)

                est_metadata["est001_ev14_verified"] = not ev14_failure_reasons
                est_metadata["est001_ev14_reasons"] = list(ev14_failure_reasons)
                est_metadata["est001_ev14_receipt_digest"] = (
                    ev14_receipt.sha256_digest
                    if isinstance(ev14_receipt, Ev14AdversarialReceipt)
                    else None
                )
                if ev14_mismatched_adv_ids:
                    est_metadata["est001_ev14_mismatched_adv_ids"] = list(ev14_mismatched_adv_ids)
                hard_failure_reasons.extend(ev14_failure_reasons)

        check_readiness = (
            require_metrics_readiness
            or metrics_snapshot is not None
            or evidence_manifest is not None
        )
        if check_readiness:
            if metrics_snapshot is None or evidence_manifest is None:
                missing_reasons = tuple(
                    reason
                    for reason, present in (
                        ("missing_est001_metrics_snapshot", metrics_snapshot is not None),
                        ("missing_est001_evidence_manifest", evidence_manifest is not None),
                    )
                    if not present
                )
                est_metadata["est001_metrics_readiness_eligible"] = False
                est_metadata["est001_metrics_readiness_status"] = (
                    "REJECTED_MISSING_METRICS_READINESS_ARTIFACTS"
                )
                est_metadata["est001_metrics_readiness_reasons"] = list(missing_reasons)
                hard_failure_reasons.extend(missing_reasons)
            else:
                try:
                    readiness = evaluate_est001_gate_readiness(metrics_snapshot, evidence_manifest)
                except Est001MetricsContractError as exc:
                    est_metadata["est001_metrics_readiness_eligible"] = False
                    est_metadata["est001_metrics_readiness_status"] = (
                        "REJECTED_INVALID_METRICS_CONTRACT"
                    )
                    est_metadata["est001_metrics_readiness_reasons"] = [exc.reason_code]
                    est_metadata["est001_metrics_readiness_error"] = str(exc)
                    hard_failure_reasons.append(exc.reason_code)
                else:
                    est_metadata["est001_metrics_readiness_eligible"] = (
                        readiness.eligible_for_established
                    )
                    est_metadata["est001_metrics_readiness_status"] = readiness.status
                    est_metadata["est001_metrics_readiness_reasons"] = list(readiness.reasons)
                    est_metadata["est001_metrics_snapshot_jcs_sha256"] = (
                        readiness.snapshot_jcs_sha256
                    )
                    est_metadata["est001_evidence_manifest_jcs_sha256"] = (
                        readiness.manifest_jcs_sha256
                    )
                    est_metadata["est001_metrics_readiness_evaluation_jcs_sha256"] = (
                        readiness.evaluation_jcs_sha256
                    )
                    est_metadata["est001_metrics_missing_evidence_classes"] = [
                        cls.value for cls in readiness.missing_evidence_classes
                    ]
                    est_metadata["est001_metrics_indeterminate"] = list(
                        readiness.indeterminate_metrics
                    )
                    est_metadata["est001_metrics_evaluation_jcs_sha256"] = (
                        readiness.evaluation_jcs_sha256
                    )
                    manifest_ev05 = evidence_manifest.get_artifact(EvidenceClassId.EV_05)
                    est_metadata["est001_ev05_manifest_digest"] = (
                        manifest_ev05.sha256_digest if manifest_ev05 is not None else None
                    )
                    est_metadata["est001_ev05_calibration_digest"] = (
                        metrics_snapshot.calibration_audit_digest
                    )
                    ev05_mismatch = (
                        EV05_CALIBRATION_DIGEST_MISMATCH in readiness.reasons
                        or MISSING_CALIBRATION_AUDIT_DIGEST in readiness.reasons
                    )
                    est_metadata["est001_ev05_manifest_bound"] = (
                        manifest_ev05 is not None
                        and metrics_snapshot.calibration_audit_digest is not None
                        and not ev05_mismatch
                    )
                    if ev05_mismatch:
                        hard_failure_reasons.append(EV05_MANIFEST_CALIBRATION_DIGEST_MISMATCH)
                    if not readiness.eligible_for_established:
                        if readiness.status == "HOLD_THRESHOLD_PENDING_VALIDATION":
                            hold_reasons.extend((readiness.status, *readiness.reasons))
                        else:
                            hard_failure_reasons.extend((readiness.status, *readiness.reasons))

        if isinstance(ev14_receipt, Ev14AdversarialReceipt) and isinstance(
            evidence_manifest, Est001EvidenceManifest
        ):
            manifest_ev14 = evidence_manifest.get_artifact(EvidenceClassId.EV_14)
            est_metadata["est001_ev14_manifest_digest"] = (
                manifest_ev14.sha256_digest if manifest_ev14 is not None else None
            )
            if manifest_ev14 is None or not hmac.compare_digest(
                manifest_ev14.sha256_digest,
                ev14_receipt.sha256_digest,
            ):
                est_metadata["est001_ev14_manifest_bound"] = False
                hard_failure_reasons.append(EV14_MANIFEST_RECEIPT_DIGEST_MISMATCH)
            else:
                est_metadata["est001_ev14_manifest_bound"] = True

        if hard_failure_reasons or hold_reasons:
            est_metadata["est001_established"] = False
            combined_reasons = tuple(dict.fromkeys((*hard_failure_reasons, *hold_reasons)))
            gate_status = (
                AssuranceGateStatus.FAILED
                if hard_failure_reasons
                else AssuranceGateStatus.NOT_DEMONSTRATED
            )
            return self._build_decision(
                bundle_digest=est_verdict.matrix_digest,
                status=gate_status,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=combined_reasons,
                evaluated_at=effective_now,
                metadata=est_metadata,
            )

        return self._build_decision(
            bundle_digest=est_verdict.matrix_digest,
            status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            protocol_assurance_passed=True,
            verified_external_evaluators=(),
            verified_blind_replications=(),
            divergence_report=None,
            reasons=("aaca_est001_protocol_established_global_agi_not_demonstrated",),
            evaluated_at=effective_now,
            metadata=est_metadata,
        )

    def evaluate_db_asi(
        self,
        bundle: DbAsiAssessmentBundle | None,
        *,
        recovery_determinism_report: RecoveryDeterminismReport | None = None,
        recovery_report: RecoveryDeterminismReport | None = None,
        engine: DbAsiEngineProtocol | None = None,
        v6_verifier: IndependentV6VerifierProtocol | None = None,
        now: int | None = None,
    ) -> ValidationGateDecision:
        """Alias compatível para `evaluate_db_asi_bundle` com exigência fail-closed de `DB-T30` + `V6`."""
        return self.evaluate_db_asi_bundle(
            bundle,
            recovery_determinism_report=recovery_determinism_report,
            recovery_report=recovery_report,
            engine=engine,
            v6_verifier=v6_verifier,
            now=now,
        )

    def evaluate_db_asi_bundle(
        self,
        bundle: DbAsiAssessmentBundle | None,
        *,
        recovery_determinism_report: RecoveryDeterminismReport | None = None,
        recovery_report: RecoveryDeterminismReport | None = None,
        engine: DbAsiEngineProtocol | None = None,
        v6_verifier: IndependentV6VerifierProtocol | None = None,
        now: int | None = None,
    ) -> ValidationGateDecision:
        """Avalia fail-closed um pacote `DB-ASI-I01..I15` + evidência `DB-T30`/`V6` no `AGIValidationGate`.

        Preserva `global_agi_validated = False` em todos os caminhos e bloqueia
        qualquer ausência de evidência (`bundle` ou `recovery_determinism_report`),
        erro tipado (`ErrProhibitedLocalFsyncInF3`, `ErrStaleCommitSeq`,
        `ErrWrongPartition`, `TM-DB-19`), invariante `DB-ASI-I01..I15` não verificado
        ou relatório `DB-T30`/`V6` sem 3/3 níveis `PASS`.
        """
        from arkhe_runtime.aaca_db_arch_contracts import (
            AacaDbArchError,
            DbAsiVerdictStatus,
        )
        from arkhe_runtime.aaca_db_arch_engine import evaluate_db_asi_architecture

        effective_now = int(time.time()) if now is None else now
        if bundle is None:
            return self._build_decision(
                bundle_digest="0" * 64,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=("missing_db_asi_assessment_bundle",),
                evaluated_at=effective_now,
                metadata={
                    "db_asi_verified": False,
                    "db_asi_status": DbAsiVerdictStatus.NOT_VERIFIED.value,
                    "db_t30_v6_verified": False,
                },
            )

        try:
            if engine is not None:
                verdict = engine.evaluate_bundle(bundle)
            else:
                verdict = evaluate_db_asi_architecture(bundle)
        except AacaDbArchError as exc:
            return self._build_decision(
                bundle_digest="0" * 64,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=(exc.reason_code,),
                evaluated_at=effective_now,
                metadata={
                    "db_asi_verified": False,
                    "db_asi_status": DbAsiVerdictStatus.REJECTED.value,
                    "db_asi_error": str(exc),
                    "db_t30_v6_verified": False,
                },
            )

        db_asi_metadata: dict[str, Any] = {
            "declared_scope": self._criteria.declared_scope,
            "db_asi_profile": verdict.durability_profile.value,
            "db_asi_status": verdict.status.value,
            "db_asi_verified": verdict.verified,
            "db_asi_invariants_satisfied": [inv.value for inv in verdict.invariants_satisfied],
            "db_asi_invariants_violated": [inv.value for inv in verdict.invariants_violated],
            "db_asi_reason_codes": list(verdict.reason_codes),
            "db_asi_canonical_digest": verdict.canonical_digest,
            "db_asi_bundle_digest": verdict.bundle_digest,
            "db_asi_verdict": verdict.to_dict(),
            "db_t30_v6_verified": False,
        }

        if not verdict.verified:
            gate_status = (
                AssuranceGateStatus.FAILED
                if verdict.status == DbAsiVerdictStatus.REJECTED
                else AssuranceGateStatus.NOT_DEMONSTRATED
            )
            return self._build_decision(
                bundle_digest=verdict.bundle_digest,
                status=gate_status,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=verdict.reason_codes or ("aaca_db_asi_invariants_unverified",),
                evaluated_at=effective_now,
                metadata=db_asi_metadata,
            )

        if (
            recovery_determinism_report is not None
            and recovery_report is not None
            and recovery_determinism_report is not recovery_report
        ):
            db_asi_metadata["db_t30_recovery_verified"] = False
            db_asi_metadata["db_t30_v6_verified"] = False
            db_asi_metadata["db_t30_v6_reason_codes"] = [
                REASON_V6_RECOVERY_VERIFICATION_FAILED,
                "conflicting_db_t30_recovery_report_arguments",
            ]
            return self._build_decision(
                bundle_digest=verdict.bundle_digest,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=(
                    REASON_V6_RECOVERY_VERIFICATION_FAILED,
                    "conflicting_db_t30_recovery_report_arguments",
                ),
                evaluated_at=effective_now,
                metadata=db_asi_metadata,
            )

        effective_recovery_report = (
            recovery_determinism_report
            if recovery_determinism_report is not None
            else recovery_report
        )

        if effective_recovery_report is None:
            missing_reasons = (
                REASON_MISSING_DB_T30_RECOVERY_REPORT,
                "missing_db_t30_v6_recovery_determinism_report",
            )
            db_asi_metadata["db_t30_recovery_verified"] = False
            db_asi_metadata["db_t30_v6_verified"] = False
            db_asi_metadata["db_t30_v6_reason_codes"] = list(missing_reasons)
            return self._build_decision(
                bundle_digest=verdict.bundle_digest,
                status=AssuranceGateStatus.NOT_DEMONSTRATED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=missing_reasons,
                evaluated_at=effective_now,
                metadata=db_asi_metadata,
            )

        from arkhe_runtime.aaca_db_recovery_contracts import AacaDbRecoveryError
        from arkhe_runtime.aaca_db_recovery_verifier import (
            IndependentV6Verifier,
            audit_recovery_determinism_report_v6,
        )

        active_v6_verifier: IndependentV6VerifierProtocol = (
            v6_verifier if v6_verifier is not None else IndependentV6Verifier()
        )
        try:
            v6_result = active_v6_verifier.verify_report(effective_recovery_report)
        except AacaDbRecoveryError as exc:
            db_asi_metadata["db_t30_recovery_verified"] = False
            db_asi_metadata["db_t30_v6_verified"] = False
            db_asi_metadata["db_t30_v6_reason_codes"] = [exc.reason_code]
            db_asi_metadata["db_t30_v6_error"] = str(exc)
            return self._build_decision(
                bundle_digest=verdict.bundle_digest,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=(REASON_V6_RECOVERY_VERIFICATION_FAILED, exc.reason_code),
                evaluated_at=effective_now,
                metadata=db_asi_metadata,
            )

        audit_ok, audit_reasons = audit_recovery_determinism_report_v6(effective_recovery_report)
        v6_ok = v6_result.v6_verified and audit_ok
        combined_v6_reasons = tuple(dict.fromkeys((*v6_result.reason_codes, *audit_reasons)))

        db_asi_metadata["db_t30_recovery_verified"] = v6_ok
        db_asi_metadata["db_t30_v6_verified"] = v6_ok
        db_asi_metadata["db_t30_v6_schema_valid"] = v6_result.schema_valid
        db_asi_metadata["db_t30_v6_reason_codes"] = list(combined_v6_reasons)
        db_asi_metadata["db_t30_recomputed_bundle_digest_sha256"] = (
            v6_result.recomputed_bundle_digest_sha256
        )
        db_asi_metadata["db_t30_v6_result"] = v6_result.to_dict()
        if hasattr(effective_recovery_report, "verdict"):
            db_asi_metadata["db_t30_verdict"] = effective_recovery_report.verdict.value
            db_asi_metadata["db_t30_level1_mvcc_equivalent"] = (
                effective_recovery_report.level1_mvcc_equivalent
            )
            db_asi_metadata["db_t30_level2_jcs_bitwise_equal"] = (
                effective_recovery_report.level2_jcs_bitwise_equal
            )
            db_asi_metadata["db_t30_level3_crash_mid_recovery_idempotent"] = (
                effective_recovery_report.level3_crash_mid_recovery_idempotent
            )
            db_asi_metadata["db_t30_passive_recovery_only"] = (
                effective_recovery_report.passive_recovery_only
            )
            if effective_recovery_report.canonical_digest_bundle is not None:
                db_asi_metadata["db_t30_bundle_digest_sha256"] = (
                    effective_recovery_report.canonical_digest_bundle.bundle_digest_sha256
                )

        if not v6_ok:
            failure_reasons = tuple(
                dict.fromkeys(
                    (
                        REASON_V6_RECOVERY_VERIFICATION_FAILED,
                        *combined_v6_reasons,
                    )
                )
            )
            return self._build_decision(
                bundle_digest=verdict.bundle_digest,
                status=AssuranceGateStatus.FAILED,
                protocol_assurance_passed=False,
                verified_external_evaluators=(),
                verified_blind_replications=(),
                divergence_report=None,
                reasons=failure_reasons,
                evaluated_at=effective_now,
                metadata=db_asi_metadata,
            )

        db_asi_metadata["db_t30_crash_id"] = effective_recovery_report.crash_id
        db_asi_metadata["db_t30_recovered_seq"] = effective_recovery_report.recovered_seq

        return self._build_decision(
            bundle_digest=verdict.bundle_digest,
            status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            protocol_assurance_passed=True,
            verified_external_evaluators=(),
            verified_blind_replications=(),
            divergence_report=None,
            reasons=("aaca_db_asi_invariants_verified_global_agi_not_demonstrated",),
            evaluated_at=effective_now,
            metadata=db_asi_metadata,
        )


CROSS_ENTROPY_ONLY_METRIC_KEYS: frozenset[str] = frozenset(
    {
        "cross_entropy",
        "cross_entropy_loss",
        "eval_loss",
        "loss",
        "nll",
        "perplexity",
        "train_loss",
        "val_loss",
        "bits_per_byte",
    }
)


@dataclass(frozen=True)
class ModelPromotionAssuranceBinding:
    """Vínculo imutável off-chain entre `(model_id, weights_hash)` e `assurance_bundle_hash` F6."""

    model_id: str
    weights_hash: str
    assurance_bundle_hash: str
    decision_digest: str
    allowed: bool
    status: AssuranceGateStatus
    global_agi_validated: bool
    global_agi_status: ProtocolVerdictStatus
    reasons: tuple[str, ...]


def _normalize_bytes32_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if not _is_hex_len(raw, 64):
        return None
    return "0x" + raw


def _is_zero_bytes32_hex(value: str | None) -> bool:
    return value is None or value == "0x" + ("0" * 64)


def _resolve_m7_governance_gate(gate: M7GovernanceGate | None) -> M7GovernanceGate:
    """Resolve `M7GovernanceGate` sob demanda evitando importação circular."""
    if gate is not None:
        return gate
    from arkhe_runtime.softspace2_governance import M7GovernanceGate

    return M7GovernanceGate()


def _serialize_m7_decision(decision: M7GateDecision) -> dict[str, Any]:
    return {
        "allowed": bool(decision.allowed),
        "previous_state": decision.previous_state.value,
        "requested_state": decision.requested_state.value,
        "effective_state": decision.effective_state.value,
        "demoted": bool(decision.demoted),
        "reasons": list(decision.reasons),
        "invariants": list(decision.invariants),
        "mitigations": list(decision.mitigations),
        "receipt_digest": decision.receipt_digest,
        "schema_version": decision.schema_version,
    }


def evaluate_model_promotion_assurance_gate(
    *,
    model_id: str,
    weights_hash: str,
    decision: ValidationGateDecision | None,
    bundle: AssuranceEvidenceBundle | None = None,
    claimed_metrics: Mapping[str, Any] | None = None,
    requested_global_agi_claim: bool = False,
    m7_governance_gate: M7GovernanceGate | None = None,
    claimed_evidence_state: EvidenceState | None = None,
    evidence_artifacts: Mapping[EvidenceState, EvidenceArtifact] | None = None,
) -> ModelPromotionAssuranceBinding:
    """Avalia fail-closed se uma promoção de modelo possui `assuranceBundleHash` F6 válido.

    Bloqueia claims baseados apenas em cross-entropy/perplexity, hashes zero ou
    ausência de verificação F6 no escopo de protocolo, preservando sempre
    `global_agi_validated = False` e `global_agi_status = ProtocolVerdictStatus.NOT_DEMONSTRATED`.
    """
    zero_hash = "0x" + ("0" * 64)
    norm_model_id = _normalize_bytes32_hex(model_id)
    norm_weights_hash = _normalize_bytes32_hex(weights_hash)
    reasons: list[str] = []

    if _is_zero_bytes32_hex(norm_model_id):
        reasons.append("invalid_or_zero_model_id")
    if _is_zero_bytes32_hex(norm_weights_hash):
        reasons.append("invalid_or_zero_weights_hash")

    if claimed_metrics is not None:
        normalized_keys = {str(k).strip().lower() for k in claimed_metrics.keys()}
        if not normalized_keys or normalized_keys.issubset(CROSS_ENTROPY_ONLY_METRIC_KEYS):
            reasons.append("cross_entropy_only_claim_rejected")

    if requested_global_agi_claim:
        reasons.append("external_real_agi_demonstration_not_satisfied")

    if decision is None:
        reasons.append("missing_validation_gate_decision")
        reasons.append("zero_assurance_bundle_hash")
        return ModelPromotionAssuranceBinding(
            model_id=norm_model_id or zero_hash,
            weights_hash=norm_weights_hash or zero_hash,
            assurance_bundle_hash=zero_hash,
            decision_digest="0" * 64,
            allowed=False,
            status=AssuranceGateStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            reasons=tuple(dict.fromkeys(reasons)),
        )

    if decision.global_agi_validated:
        reasons.append("invalid_global_agi_validated_flag")

    if (
        decision.status != AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
        or not decision.protocol_assurance_passed
    ):
        reasons.append(f"assurance_gate_not_verified:{decision.status.value}")

    norm_bundle_hash = _normalize_bytes32_hex(decision.bundle_digest)
    if _is_zero_bytes32_hex(norm_bundle_hash):
        reasons.append("zero_assurance_bundle_hash")

    if bundle is not None:
        bundle_hex = _normalize_bytes32_hex(bundle.bundle_digest)
        if _is_zero_bytes32_hex(bundle_hex) or bundle_hex != norm_bundle_hash:
            reasons.append("assurance_bundle_hash_mismatch")

    if claimed_evidence_state is not None:
        resolved_m7 = _resolve_m7_governance_gate(m7_governance_gate)
        m7_decision = resolved_m7.evaluate_claim(
            claimed_evidence_state,
            artifacts=evidence_artifacts,
        )
        if not m7_decision.allowed or m7_decision.demoted:
            reasons.append(f"m7_evidence_demoted:{m7_decision.effective_state.value}")
            reasons.extend(m7_decision.reasons)

    if reasons:
        blocked_status = (
            AssuranceGateStatus.FAILED
            if any(
                r
                in (
                    "cross_entropy_only_claim_rejected",
                    "invalid_global_agi_validated_flag",
                    "assurance_bundle_hash_mismatch",
                )
                or r.startswith("m7_evidence_demoted:")
                for r in reasons
            )
            else decision.status
            if decision.status != AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
            else AssuranceGateStatus.NOT_DEMONSTRATED
        )
        return ModelPromotionAssuranceBinding(
            model_id=norm_model_id or zero_hash,
            weights_hash=norm_weights_hash or zero_hash,
            assurance_bundle_hash=zero_hash
            if "zero_assurance_bundle_hash" in reasons
            else (norm_bundle_hash or zero_hash),
            decision_digest=decision.decision_digest,
            allowed=False,
            status=blocked_status,
            global_agi_validated=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            reasons=tuple(dict.fromkeys(reasons)),
        )

    return ModelPromotionAssuranceBinding(
        model_id=norm_model_id or zero_hash,
        weights_hash=norm_weights_hash or zero_hash,
        assurance_bundle_hash=norm_bundle_hash or zero_hash,
        decision_digest=decision.decision_digest,
        allowed=True,
        status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        global_agi_validated=False,
        global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
        reasons=("promotion_assurance_bundle_bound_global_agi_not_demonstrated",),
    )


@dataclass(frozen=True)
class PretrainingPromotionBundle:
    """Contrato imutável da ponte fail-closed F1/F2/F4/F6 para promoção no `ModelRegistry`.

    Contrato ARCH-G2 (fail-closed): ``permutation_composition_status`` (``IN_CLASS`` ou
    ``OUT_OF_CLASS``) e ``permutation_composition_digest`` são obrigatórios para todas as
    classes de expressividade (``TC0``, ``TC0_SSM_LINEAR``, ``NC1`` e
    ``HYBRID_EXPLICIT_STATE``); ausência (``None`` ou string vazia) é rejeitada em modo
    fail-closed com ``REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE`` e
    ``REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS``.
    """

    f1_experiment_hash: str
    isoflop_forecast_id: str
    f2_independent_eval_digest: str
    f6_assurance_verdict: AssuranceGateStatus
    weights_sha256: str
    external_replication_count: int
    evidence_metrics: Mapping[str, float] = field(default_factory=dict)
    f6_decision_digest: str | None = None
    shard_report_digest: str | None = None
    mup_evidence_digest: str | None = None
    tokenizer_digest: str = ""
    algorithm_card_digest: str | None = None
    algorithm_id: str | None = None
    derived_epistemic_state: str | None = None
    epistemic_derivation_digest: str | None = None
    expressivity_class: ExpressivityClass | str | None = None
    architecture_family: str | None = None
    uses_external_tools: bool = False
    uses_external_memory: bool = False
    uses_explicit_state_scratchpad: bool = False
    external_capabilities: tuple[str, ...] = ()
    arch_g1_digest: str | None = None
    permutation_composition_status: str | None = None
    permutation_composition_digest: str | None = None
    negative_boundary_digest: str | None = None
    generalization_hypothesis_digest: str | None = None
    generalization_gate_passed: bool = False
    training_data_provenance_digest: str | None = None
    versioned_data_card_digest: str | None = None
    global_agi_validated: bool = False
    promotion_gate_version: str = PRETRAINING_PROMOTION_GATE_VERSION

    def canonical_payload(self) -> dict[str, Any]:
        verdict_val = (
            self.f6_assurance_verdict.value
            if isinstance(self.f6_assurance_verdict, AssuranceGateStatus)
            else str(self.f6_assurance_verdict)
        )
        payload: dict[str, Any] = {
            "evidence_metrics": _normalize_metrics_map(self.evidence_metrics),
            "external_replication_count": self.external_replication_count,
            "f1_experiment_hash": str(self.f1_experiment_hash).strip().lower(),
            "f2_independent_eval_digest": str(self.f2_independent_eval_digest).strip().lower(),
            "f6_assurance_verdict": verdict_val,
            "f6_decision_digest": (
                self.f6_decision_digest.strip().lower()
                if isinstance(self.f6_decision_digest, str)
                else None
            ),
            "global_agi_validated": bool(self.global_agi_validated),
            "isoflop_forecast_id": str(self.isoflop_forecast_id).strip(),
            "mup_evidence_digest": (
                self.mup_evidence_digest.strip().lower()
                if isinstance(self.mup_evidence_digest, str)
                else None
            ),
            "promotion_gate_version": self.promotion_gate_version,
            "shard_report_digest": (
                self.shard_report_digest.strip().lower()
                if isinstance(self.shard_report_digest, str)
                else None
            ),
            "tokenizer_digest": (
                self.tokenizer_digest.strip().lower()
                if isinstance(self.tokenizer_digest, str)
                else ""
            ),
            "uses_external_memory": bool(self.uses_external_memory),
            "uses_external_tools": bool(self.uses_external_tools),
            "weights_sha256": str(self.weights_sha256).strip().lower(),
        }
        if self.algorithm_card_digest is not None:
            payload["algorithm_card_digest"] = str(self.algorithm_card_digest).strip().lower()
        if self.algorithm_id is not None:
            payload["algorithm_id"] = str(self.algorithm_id).strip().upper()
        if self.derived_epistemic_state is not None:
            payload["derived_epistemic_state"] = str(self.derived_epistemic_state).strip().upper()
        if self.epistemic_derivation_digest is not None:
            payload["epistemic_derivation_digest"] = (
                str(self.epistemic_derivation_digest).strip().lower()
            )
        if self.expressivity_class is not None:
            payload["expressivity_class"] = (
                self.expressivity_class.value
                if isinstance(self.expressivity_class, ExpressivityClass)
                else str(self.expressivity_class).strip()
            )
        if self.arch_g1_digest is not None:
            payload["arch_g1_digest"] = str(self.arch_g1_digest).strip().lower()
        if self.architecture_family is not None:
            payload["architecture_family"] = str(self.architecture_family).strip().lower()
        if self.uses_explicit_state_scratchpad:
            payload["uses_explicit_state_scratchpad"] = True
        if self.external_capabilities:
            payload["external_capabilities"] = [
                str(cap).strip().lower() for cap in self.external_capabilities
            ]
        if self.permutation_composition_status is not None:
            payload["permutation_composition_status"] = (
                str(self.permutation_composition_status).strip().upper()
            )
        if self.permutation_composition_digest is not None:
            payload["permutation_composition_digest"] = (
                str(self.permutation_composition_digest).strip().lower()
            )
        if self.negative_boundary_digest is not None:
            payload["negative_boundary_digest"] = str(self.negative_boundary_digest).strip().lower()
        if self.generalization_hypothesis_digest is not None:
            payload["generalization_hypothesis_digest"] = (
                str(self.generalization_hypothesis_digest).strip().lower()
            )
        if self.generalization_gate_passed:
            payload["generalization_gate_passed"] = True
        if self.training_data_provenance_digest is not None:
            payload["training_data_provenance_digest"] = (
                str(self.training_data_provenance_digest).strip().lower()
            )
        if self.versioned_data_card_digest is not None:
            payload["versioned_data_card_digest"] = (
                str(self.versioned_data_card_digest).strip().lower()
            )
        return payload

    def compute_digest(self) -> str:
        return _sha256_domain(PRETRAINING_PROMOTION_BUNDLE_DOMAIN, self.canonical_payload())

    def to_registry_payload(self) -> dict[str, Any]:
        """Serializa o bundle para consumo determinístico pelo `ModelVersionRegistryClient`."""
        payload = self.canonical_payload()
        payload["bundle_digest"] = self.compute_digest()
        return payload


@dataclass(frozen=True)
class PretrainingPromotionDecision:
    """Decisão auditável fail-closed emitida pelo `PretrainingPromotionGate`."""

    eligible: bool
    status: AssuranceGateStatus
    global_agi_validated: bool
    bundle_digest: str
    weights_sha256: str
    external_replication_count: int
    reasons: tuple[str, ...]
    decision_digest: str
    evaluated_at: int
    gate_version: str = PRETRAINING_PROMOTION_GATE_VERSION


def _normalize_sha256_hex(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = value.strip().lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    if not _is_hex_len(cleaned, 64) or cleaned == "0" * 64:
        return None
    return cleaned


def _validate_s5_permutation(perm: Any, *, field_name: str = "permutation") -> tuple[int, ...]:
    """Valida que `perm` seja uma bijeção canônica do grupo simétrico S5 sobre `{0, 1, 2, 3, 4}`."""
    if not isinstance(perm, (tuple, list)) or len(perm) != 5:
        raise ValueError(f"{field_name} deve ser uma sequência de 5 inteiros em S5.")
    result: list[int] = []
    for elem in perm:
        if isinstance(elem, bool) or not isinstance(elem, int):
            raise ValueError(f"{field_name} contém elemento não inteiro: {elem!r}.")
        result.append(elem)
    if sorted(result) != [0, 1, 2, 3, 4]:
        raise ValueError(f"{field_name} não é uma bijeção de {{0, 1, 2, 3, 4}}: {result!r}.")
    return tuple(result)


def compose_s5_pair(first: Sequence[int], second: Sequence[int]) -> tuple[int, ...]:
    """Compõe duas permutações de S5 aplicando `first` e em seguida `second` (`second[first[i]]`)."""
    p1 = _validate_s5_permutation(first, field_name="first")
    p2 = _validate_s5_permutation(second, field_name="second")
    return tuple(p2[p1[idx]] for idx in range(5))


def compose_s5_sequence(permutations: Sequence[Sequence[int]]) -> tuple[int, ...]:
    """Compõe algebricamente uma cadeia não vazia de permutações no grupo simétrico S5."""
    if not isinstance(permutations, (tuple, list)) or len(permutations) < 1:
        raise ValueError("permutations deve conter ao menos uma permutação de S5.")
    acc: tuple[int, ...] = (0, 1, 2, 3, 4)
    for idx, perm in enumerate(permutations):
        acc = compose_s5_pair(
            acc, _validate_s5_permutation(perm, field_name=f"permutations[{idx}]")
        )
    return acc


def generate_s5_permutation_cases(
    *,
    seed: int = 20260401,
    chain_lengths: Sequence[int] = (4, 8, 16),
    cases_per_length: int = 4,
) -> tuple[tuple[tuple[tuple[int, ...], ...], tuple[int, ...]], ...]:
    """Gera casos determinísticos de composição algébrica em S5 (problema NC1-completo, ARCH-G2)."""
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed deve ser inteiro.")
    if (
        isinstance(cases_per_length, bool)
        or not isinstance(cases_per_length, int)
        or cases_per_length < 1
    ):
        raise ValueError("cases_per_length deve ser inteiro >= 1.")
    if not chain_lengths:
        raise ValueError("chain_lengths não pode ser vazio.")
    norm_lengths: list[int] = []
    for length in chain_lengths:
        if isinstance(length, bool) or not isinstance(length, int) or length < 2:
            raise ValueError(f"Comprimento de cadeia S5 inválido (mínimo 2): {length!r}.")
        norm_lengths.append(length)

    rng = random.Random(seed)
    base = [0, 1, 2, 3, 4]
    cases: list[tuple[tuple[tuple[int, ...], ...], tuple[int, ...]]] = []
    for length in norm_lengths:
        for _ in range(cases_per_length):
            chain_list: list[tuple[int, ...]] = []
            for _step in range(length):
                elem = list(base)
                rng.shuffle(elem)
                chain_list.append(tuple(elem))
            chain = tuple(chain_list)
            expected = compose_s5_sequence(chain)
            cases.append((chain, expected))
    return tuple(cases)


def evaluate_s5_permutation_composition(
    solver: Callable[[tuple[tuple[int, ...], ...]], Sequence[int]],
    *,
    seed: int = 20260401,
    chain_lengths: Sequence[int] = (4, 8, 16),
    cases_per_length: int = 4,
    out_of_class_declared: bool = False,
    min_exact_match_rate: float = 1.0,
) -> S5PermutationVerdict:
    """Executa a sub-bateria negativa ARCH-G2 de composição em S5 e emite veredito vinculado por digest."""
    if not callable(solver):
        raise ValueError("solver deve ser callable.")
    if (
        isinstance(min_exact_match_rate, bool)
        or not isinstance(min_exact_match_rate, (int, float))
        or not math.isfinite(float(min_exact_match_rate))
        or float(min_exact_match_rate) <= 0.0
        or float(min_exact_match_rate) > 1.0
    ):
        raise ValueError("min_exact_match_rate deve estar em (0.0, 1.0].")

    norm_lengths = tuple(int(length) for length in chain_lengths)
    cases = generate_s5_permutation_cases(
        seed=seed,
        chain_lengths=norm_lengths,
        cases_per_length=cases_per_length,
    )
    cases_payload = {
        "cases": [
            {
                "chain": [list(perm) for perm in chain],
                "expected": list(expected),
            }
            for chain, expected in cases
        ],
        "chain_lengths": list(norm_lengths),
        "seed": int(seed),
    }
    cases_digest = _sha256_domain(ARCH_G2_S5_CASES_DOMAIN, cases_payload)

    passed_cases = 0
    for chain, expected in cases:
        try:
            predicted = _validate_s5_permutation(solver(chain), field_name="predicted")
        except Exception:
            continue
        if predicted == expected:
            passed_cases += 1

    total_cases = len(cases)
    failed_cases = total_cases - passed_cases
    exact_match_rate = float(passed_cases) / float(total_cases)
    declared_ooc = bool(out_of_class_declared)

    if exact_match_rate >= float(min_exact_match_rate) and (
        failed_cases == 0 or float(min_exact_match_rate) < 1.0
    ):
        status = S5PermutationStatus.PASSED
    elif declared_ooc:
        status = S5PermutationStatus.OUT_OF_CLASS
    else:
        status = S5PermutationStatus.FAILED

    draft = S5PermutationVerdict(
        status=status,
        out_of_class_declared=declared_ooc,
        seed=int(seed),
        chain_lengths=norm_lengths,
        total_cases=total_cases,
        passed_cases=passed_cases,
        failed_cases=failed_cases,
        exact_match_rate=exact_match_rate,
        cases_digest=cases_digest,
        evidence_digest="0" * 64,
    )
    return S5PermutationVerdict(
        status=draft.status,
        out_of_class_declared=draft.out_of_class_declared,
        seed=draft.seed,
        chain_lengths=draft.chain_lengths,
        total_cases=draft.total_cases,
        passed_cases=draft.passed_cases,
        failed_cases=draft.failed_cases,
        exact_match_rate=draft.exact_match_rate,
        cases_digest=draft.cases_digest,
        evidence_digest=draft.compute_digest(),
    )


def build_negative_boundary_case(
    *,
    case_id: str,
    task_family: str,
    failure_mode: str,
    observed_accuracy: float,
    expected_upper_bound: float,
) -> NegativeBoundaryCase:
    """Constrói `NegativeBoundaryCase` ARCH-G2 com digest SHA-256 canônico verificado."""
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("case_id deve ser string não vazia.")
    if not isinstance(task_family, str) or not task_family.strip():
        raise ValueError("task_family deve ser string não vazia.")
    if not isinstance(failure_mode, str) or not failure_mode.strip():
        raise ValueError("failure_mode deve ser string não vazia.")
    if (
        isinstance(observed_accuracy, bool)
        or not isinstance(observed_accuracy, (int, float))
        or not math.isfinite(float(observed_accuracy))
        or float(observed_accuracy) < 0.0
        or float(observed_accuracy) >= 1.0
    ):
        raise ValueError("observed_accuracy deve estar em [0.0, 1.0) para fronteira negativa.")
    if (
        isinstance(expected_upper_bound, bool)
        or not isinstance(expected_upper_bound, (int, float))
        or not math.isfinite(float(expected_upper_bound))
        or float(expected_upper_bound) < 0.0
        or float(expected_upper_bound) > 1.0
    ):
        raise ValueError("expected_upper_bound deve estar em [0.0, 1.0].")

    draft = NegativeBoundaryCase(
        case_id=case_id.strip(),
        task_family=task_family.strip(),
        failure_mode=failure_mode.strip(),
        observed_accuracy=float(observed_accuracy),
        expected_upper_bound=float(expected_upper_bound),
        evidence_digest="0" * 64,
    )
    return NegativeBoundaryCase(
        case_id=draft.case_id,
        task_family=draft.task_family,
        failure_mode=draft.failure_mode,
        observed_accuracy=draft.observed_accuracy,
        expected_upper_bound=draft.expected_upper_bound,
        evidence_digest=draft.compute_digest(),
    )


def _validate_aaca_bundle_fields(
    *,
    algorithm_card_digest: str | None,
    algorithm_id: str | None,
    derived_epistemic_state: str | None,
    epistemic_derivation_digest: str | None,
    expected_algorithm_card_digest: str | None = None,
    expected_algorithm_id: str | None = None,
    expected_derived_epistemic_state: str | None = None,
    expected_epistemic_derivation_digest: str | None = None,
) -> list[str]:
    """Valida em modo fail-closed o vínculo AACA (`AlgorithmCardV1` A19–A22 + Seam S4)."""
    aaca_reasons: list[str] = []

    norm_card_digest = _normalize_sha256_hex(algorithm_card_digest)
    if norm_card_digest is None:
        aaca_reasons.append(REASON_MISSING_ALGORITHM_CARD_V1)

    clean_algo_id = algorithm_id.strip().upper() if isinstance(algorithm_id, str) else ""
    if not clean_algo_id:
        aaca_reasons.append(REASON_MISSING_ALGORITHM_CARD_V1)
    elif clean_algo_id not in ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS:
        aaca_reasons.append(REASON_INVALID_NEURAL_ALGORITHM_ID)

    clean_state = (
        derived_epistemic_state.strip().upper() if isinstance(derived_epistemic_state, str) else ""
    )
    if clean_state not in ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES:
        aaca_reasons.append(REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE)

    norm_derivation_digest = _normalize_sha256_hex(epistemic_derivation_digest)
    if norm_derivation_digest is None:
        aaca_reasons.append(REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE)

    if expected_algorithm_card_digest is not None:
        norm_expected_card = _normalize_sha256_hex(expected_algorithm_card_digest)
        if (
            norm_expected_card is None
            or norm_card_digest is None
            or not hmac.compare_digest(norm_expected_card, norm_card_digest)
        ):
            aaca_reasons.append(REASON_ALGORITHM_CARD_DIGEST_MISMATCH)

    if expected_algorithm_id is not None:
        clean_expected_algo = (
            expected_algorithm_id.strip().upper() if isinstance(expected_algorithm_id, str) else ""
        )
        if (
            clean_expected_algo not in ALLOWED_NEURAL_PROMOTION_ALGORITHM_IDS
            or clean_algo_id != clean_expected_algo
        ):
            aaca_reasons.append(REASON_INVALID_NEURAL_ALGORITHM_ID)

    if expected_derived_epistemic_state is not None:
        clean_expected_state = (
            expected_derived_epistemic_state.strip().upper()
            if isinstance(expected_derived_epistemic_state, str)
            else ""
        )
        if (
            clean_expected_state not in ALLOWED_PROMOTION_DERIVED_EPISTEMIC_STATES
            or clean_state != clean_expected_state
        ):
            aaca_reasons.append(REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE)

    if expected_epistemic_derivation_digest is not None:
        norm_expected_deriv = _normalize_sha256_hex(expected_epistemic_derivation_digest)
        if (
            norm_expected_deriv is None
            or norm_derivation_digest is None
            or not hmac.compare_digest(norm_expected_deriv, norm_derivation_digest)
        ):
            aaca_reasons.append(REASON_UNVERIFIED_OR_SELF_DECLARED_EPISTEMIC_STATE)

    return aaca_reasons


def _validate_arch_g1_bundle_fields(
    *,
    expressivity_class: ExpressivityClass | str | None,
    uses_external_tools: bool,
    uses_external_memory: bool,
    arch_g1_digest: str | None,
    architecture_family: str | None = None,
    uses_explicit_state_scratchpad: bool = False,
    external_capabilities: Sequence[str] = (),
    expected_expressivity_class: ExpressivityClass | str | None = None,
    expected_arch_g1_digest: str | None = None,
) -> tuple[ExpressivityClass | None, str | None, list[str]]:
    """Valida em modo fail-closed o contrato ARCH-G1 de expressividade e anti-disfarce."""
    arch_reasons: list[str] = []
    parsed_class: ExpressivityClass | None = None
    computed_digest: str | None = None

    try:
        parsed_class = validate_expressivity_class_arch_g1(
            expressivity_class=expressivity_class,
            architecture_family=architecture_family,
            uses_external_tools=uses_external_tools,
            uses_external_memory=uses_external_memory,
            uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
            external_capabilities=external_capabilities,
        )
    except PretrainingArchContractError as exc:
        arch_reasons.append(exc.reason or REASON_ARCH_G1_INVALID_EXPRESSIVITY_CLASS)
    else:
        if parsed_class is ExpressivityClass.OUT_OF_CLASS:
            arch_reasons.append(REASON_ARCH_G1_OUT_OF_CLASS_REJECTED)
        computed_digest = compute_arch_g1_digest(
            expressivity_class=parsed_class,
            architecture_family=architecture_family,
            uses_external_tools=uses_external_tools,
            uses_external_memory=uses_external_memory,
            uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
            external_capabilities=external_capabilities,
        )

    norm_bundle_digest: str | None = None
    if arch_g1_digest is not None:
        norm_bundle_digest = _normalize_sha256_hex(arch_g1_digest)
        if (
            norm_bundle_digest is None
            or computed_digest is None
            or not hmac.compare_digest(norm_bundle_digest, computed_digest)
        ):
            arch_reasons.append(REASON_ARCH_G1_DIGEST_MISMATCH)

    if expected_expressivity_class is not None:
        try:
            expected_parsed = parse_expressivity_class(
                expected_expressivity_class,
                field_name="expected_expressivity_class",
            )
        except PretrainingArchContractError as exc:
            arch_reasons.append(exc.reason or REASON_ARCH_G1_INVALID_EXPRESSIVITY_CLASS)
        else:
            if parsed_class is not None and parsed_class is not expected_parsed:
                if expected_parsed is ExpressivityClass.HYBRID_EXPLICIT_STATE:
                    arch_reasons.append(REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE)
                else:
                    arch_reasons.append(REASON_ARCH_G1_DIGEST_MISMATCH)

    if expected_arch_g1_digest is not None:
        norm_expected_digest = _normalize_sha256_hex(expected_arch_g1_digest)
        if (
            norm_expected_digest is None
            or computed_digest is None
            or not hmac.compare_digest(norm_expected_digest, computed_digest)
            or (
                norm_bundle_digest is not None
                and not hmac.compare_digest(norm_expected_digest, norm_bundle_digest)
            )
        ):
            arch_reasons.append(REASON_ARCH_G1_DIGEST_MISMATCH)

    return parsed_class, computed_digest, arch_reasons


def _validate_arch_g2_bundle_fields(
    *,
    expressivity_class: ExpressivityClass | str | None,
    permutation_composition_status: str | None,
    permutation_composition_digest: str | None,
    negative_boundary_digest: str | None,
    permutation_composition_report: PermutationCompositionReport | None = None,
    negative_boundary_report: NegativeBoundaryBenchmarkReport | None = None,
) -> list[str]:
    """Valida em modo fail-closed o portão ARCH-G2 (composição $S_5$ + fronteira negativa).

    Contrato obrigatório: ``permutation_composition_status`` deve ser informado
    explicitamente (``IN_CLASS`` ou ``OUT_OF_CLASS``) para todas as classes de
    expressividade (``TC0``, ``TC0_SSM_LINEAR``, ``NC1``, ``HYBRID_EXPLICIT_STATE``).
    Ausência (``None``) ou string vazia falha fechado com
    ``REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE`` e
    ``REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS``; valores inválidos ou incoerentes
    com ``expressivity_class`` / ``permutation_composition_report`` falham fechado
    com ``REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS``.
    """
    arch_g2_reasons: list[str] = []

    norm_perm_digest = _normalize_sha256_hex(permutation_composition_digest)
    norm_neg_digest = _normalize_sha256_hex(negative_boundary_digest)
    if norm_perm_digest is None or norm_neg_digest is None:
        arch_g2_reasons.append(REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE)

    clean_expressivity: str | None = None
    if expressivity_class is not None:
        raw_expressivity = (
            expressivity_class.value
            if isinstance(expressivity_class, ExpressivityClass)
            else expressivity_class
        )
        if not isinstance(raw_expressivity, str) or not raw_expressivity.strip():
            arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)
        else:
            clean_expressivity = raw_expressivity.strip().upper()
            if clean_expressivity not in ALLOWED_EXPRESSIVITY_CLASSES:
                arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)

    clean_status: str | None = None
    if permutation_composition_status is None:
        arch_g2_reasons.append(REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE)
        arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)
    elif not isinstance(permutation_composition_status, str):
        arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)
    elif not permutation_composition_status.strip():
        arch_g2_reasons.append(REASON_ARCH_G2_MISSING_NEGATIVE_EVIDENCE)
        arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)
    else:
        clean_status = permutation_composition_status.strip().upper()
        if clean_status not in ALLOWED_PERMUTATION_DECLARED_STATUSES:
            arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)

    # Consistência teórica entre expressivity_class (ARCH-G1) e status S5 (ARCH-G2)
    if (
        clean_expressivity in TC0_EXPRESSIVITY_CLASSES
        and clean_status != PERMUTATION_STATUS_OUT_OF_CLASS
    ):
        arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)
    if (
        clean_expressivity == EXPRESSIVITY_CLASS_NC1
        and clean_status == PERMUTATION_STATUS_OUT_OF_CLASS
    ):
        arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)

    if permutation_composition_report is not None:
        try:
            verified_perm_digest = verify_permutation_composition_report(
                permutation_composition_report
            )
        except ArchExpressivityBenchError as exc:
            arch_g2_reasons.append(exc.reason)
        else:
            if norm_perm_digest is not None and not hmac.compare_digest(
                verified_perm_digest, norm_perm_digest
            ):
                arch_g2_reasons.append(REASON_ARCH_G2_DIGEST_MISMATCH)
            if not permutation_composition_report.passed:
                if (
                    clean_expressivity == EXPRESSIVITY_CLASS_NC1
                    or clean_status != PERMUTATION_STATUS_OUT_OF_CLASS
                ):
                    arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)
            else:
                if (
                    clean_expressivity in TC0_EXPRESSIVITY_CLASSES
                    or clean_status != PERMUTATION_STATUS_IN_CLASS
                ):
                    arch_g2_reasons.append(REASON_ARCH_G2_UNDECLARED_OUT_OF_CLASS)

    if negative_boundary_report is not None:
        try:
            verified_neg_digest = verify_negative_boundary_report(
                negative_boundary_report,
                require_confirmed_failure=True,
            )
        except ArchExpressivityBenchError as exc:
            arch_g2_reasons.append(exc.reason)
        else:
            if norm_neg_digest is not None and not hmac.compare_digest(
                verified_neg_digest, norm_neg_digest
            ):
                arch_g2_reasons.append(REASON_ARCH_G2_DIGEST_MISMATCH)

    return arch_g2_reasons


def verify_pretraining_promotion_eligibility(
    bundle: PretrainingPromotionBundle,
    *,
    expected_weights_sha256: str | None = None,
    f1_manifest: ExperimentManifest | None = None,
    f2_verdict: BatteryVerdict | None = None,
    f4_forecast: ForecastRecord | AvcConditionalForecast | None = None,
    f6_decision: ValidationGateDecision | None = None,
    shard_report: ShardVerificationReport | None = None,
    shard_verification_report: ShardVerificationReport | None = None,
    isoflop_empirical_report: Any | None = None,
    reference_metrics: Mapping[str, float] | None = None,
    numeric_tolerance: NumericTolerancePolicy = DEFAULT_PRETRAINING_METRIC_TOLERANCE,
    requested_global_agi_claim: bool = False,
    min_external_replications: int = DEFAULT_MIN_BLIND_REPLICATIONS,
    expected_algorithm_card_digest: str | None = None,
    expected_algorithm_id: str | None = None,
    expected_derived_epistemic_state: str | None = None,
    expected_epistemic_derivation_digest: str | None = None,
    expected_expressivity_class: ExpressivityClass | str | None = None,
    expected_arch_g1_digest: str | None = None,
    permutation_composition_report: PermutationCompositionReport | None = None,
    negative_boundary_report: NegativeBoundaryBenchmarkReport | None = None,
    expected_generalization_hypothesis_digest: str | None = None,
    generalization_gate_report: GeneralizationGateReport | None = None,
    expected_training_data_provenance_digest: str | None = None,
    expected_versioned_data_card_digest: str | None = None,
    model_passport: ModelPassport | Mapping[str, Any] | None = None,
    vector_v_evaluation: VectorVEvaluationInput | None = None,
    growth_certificate: GrowthCertificate | Mapping[str, Any] | None = None,
    transformation_contract: TransformationContract | Mapping[str, Any] | None = None,
    now: int | None = None,
) -> PretrainingPromotionDecision:
    """Verifica em modo fail-closed a elegibilidade de promoção F1/F2/F4/F6 -> `ModelRegistry`.

    Regras invariantes:
    - Bloqueia qualquer bundle baseado apenas em métricas de pré-treino
      (`cross_entropy_loss`, `validation_loss`, `perplexity`, `bpb`) sem veredito F2
      independente e aprovação F6 (`VERIFIED_IN_PROTOCOL_SCOPE`).
    - Mantém `global_agi_validated = False` enquanto `external_replication_count < 1` ou
      sem atestação independente F6 (e em conformidade com F0-I02, nunca libera
      `global_agi_validated = True` a partir de ganho de cross-entropy loss).
    - Exige consistência de `f1_experiment_hash`, `isoflop_forecast_id` (F4),
      `f2_independent_eval_digest`, `f6_assurance_verdict` e `weights_sha256`.
    - Exige incondicionalmente (fail-closed) os digests SHA-256 não-nulos de
      `DATA-G1..G3` (`training_data_provenance_digest` e `versioned_data_card_digest`,
      EU AI Act Art. 53) e `GEN-G1..G3` (`generalization_hypothesis_digest` e
      `generalization_gate_passed=True`), independentemente de `expected_*` ser informado.
    """
    effective_now = int(time.time()) if now is None else now
    if (
        isinstance(min_external_replications, bool)
        or not isinstance(min_external_replications, int)
        or min_external_replications < 1
    ):
        min_external_replications = DEFAULT_MIN_BLIND_REPLICATIONS

    def _make_decision(
        *,
        eligible: bool,
        status: AssuranceGateStatus,
        bundle_digest: str,
        weights_hex: str,
        replication_count: int,
        reasons: Sequence[str],
    ) -> PretrainingPromotionDecision:
        dedup_reasons = tuple(dict.fromkeys(reasons))
        payload = {
            "bundle_digest": bundle_digest,
            "eligible": eligible,
            "evaluated_at": effective_now,
            "external_replication_count": replication_count,
            "gate_version": PRETRAINING_PROMOTION_GATE_VERSION,
            "global_agi_validated": False,
            "reasons": list(dedup_reasons),
            "status": status.value,
            "weights_sha256": weights_hex,
        }
        return PretrainingPromotionDecision(
            eligible=eligible,
            status=status,
            global_agi_validated=False,
            bundle_digest=bundle_digest,
            weights_sha256=weights_hex,
            external_replication_count=replication_count,
            reasons=dedup_reasons,
            decision_digest=_sha256_domain(PRETRAINING_PROMOTION_DECISION_DOMAIN, payload),
            evaluated_at=effective_now,
            gate_version=PRETRAINING_PROMOTION_GATE_VERSION,
        )

    if not isinstance(bundle, PretrainingPromotionBundle):
        return _make_decision(
            eligible=False,
            status=AssuranceGateStatus.FAILED,
            bundle_digest="0" * 64,
            weights_hex="0" * 64,
            replication_count=0,
            reasons=("invalid_pretraining_promotion_bundle",),
        )

    reasons: list[str] = []
    if (
        not isinstance(numeric_tolerance, NumericTolerancePolicy)
        or numeric_tolerance.mode is not VerificationMode.NUMERIC_TOLERANCE
    ):
        return _make_decision(
            eligible=False,
            status=AssuranceGateStatus.FAILED,
            bundle_digest="0" * 64,
            weights_hex="0" * 64,
            replication_count=0,
            reasons=(REASON_INVALID_NUMERIC_TOLERANCE_POLICY,),
        )

    bundle_digest = bundle.compute_digest()

    f1_hash = _normalize_sha256_hex(bundle.f1_experiment_hash)
    if f1_hash is None:
        reasons.append("invalid_or_missing_f1_experiment_hash")

    forecast_id = (
        bundle.isoflop_forecast_id.strip() if isinstance(bundle.isoflop_forecast_id, str) else ""
    )
    if not forecast_id:
        reasons.append("missing_isoflop_forecast_id")

    f2_digest = _normalize_sha256_hex(bundle.f2_independent_eval_digest)
    if f2_digest is None:
        reasons.append("missing_or_invalid_f2_independent_eval_digest")

    f6_approved = bundle.f6_assurance_verdict is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    if not f6_approved:
        reasons.append("f6_assurance_verdict_not_approved")

    weights_hex = _normalize_sha256_hex(bundle.weights_sha256)
    if weights_hex is None:
        reasons.append("invalid_or_missing_weights_sha256")

    shard_digest = _normalize_sha256_hex(bundle.shard_report_digest)
    if shard_digest is None:
        reasons.append("missing_shard_report_digest")

    mup_digest = _normalize_sha256_hex(bundle.mup_evidence_digest)
    if mup_digest is None:
        reasons.append("missing_mup_evidence_digest")

    raw_tokenizer_digest = bundle.tokenizer_digest
    if raw_tokenizer_digest is None or (
        isinstance(raw_tokenizer_digest, str) and not raw_tokenizer_digest.strip()
    ):
        tokenizer_digest = None
        reasons.append("missing_tokenizer_digest")
    else:
        tokenizer_digest = _normalize_sha256_hex(raw_tokenizer_digest)
        if tokenizer_digest is None:
            reasons.append("invalid_tokenizer_digest")

    reasons.extend(
        _validate_aaca_bundle_fields(
            algorithm_card_digest=bundle.algorithm_card_digest,
            algorithm_id=bundle.algorithm_id,
            derived_epistemic_state=bundle.derived_epistemic_state,
            epistemic_derivation_digest=bundle.epistemic_derivation_digest,
            expected_algorithm_card_digest=expected_algorithm_card_digest,
            expected_algorithm_id=expected_algorithm_id,
            expected_derived_epistemic_state=expected_derived_epistemic_state,
            expected_epistemic_derivation_digest=expected_epistemic_derivation_digest,
        )
    )
    reasons.extend(
        _validate_arch_g2_bundle_fields(
            expressivity_class=bundle.expressivity_class,
            permutation_composition_status=bundle.permutation_composition_status,
            permutation_composition_digest=bundle.permutation_composition_digest,
            negative_boundary_digest=bundle.negative_boundary_digest,
            permutation_composition_report=permutation_composition_report,
            negative_boundary_report=negative_boundary_report,
        )
    )

    # Validação ARCH-G1: classe de expressividade obrigatória, regra anti-disfarce e arch_g1_digest.
    reasons.extend(
        validate_expressivity_fields_for_promotion(
            expressivity_class=bundle.expressivity_class,
            architecture_family=bundle.architecture_family,
            uses_external_tools=bundle.uses_external_tools,
            uses_external_memory=bundle.uses_external_memory,
            uses_explicit_state_scratchpad=bundle.uses_explicit_state_scratchpad,
            external_capabilities=bundle.external_capabilities,
            expected_expressivity_class=expected_expressivity_class,
        )
    )
    bundle_expressivity_class, bundle_computed_arch_g1_digest, arch_g1_reasons = (
        _validate_arch_g1_bundle_fields(
            expressivity_class=bundle.expressivity_class,
            architecture_family=bundle.architecture_family,
            uses_external_tools=bundle.uses_external_tools,
            uses_external_memory=bundle.uses_external_memory,
            uses_explicit_state_scratchpad=bundle.uses_explicit_state_scratchpad,
            external_capabilities=bundle.external_capabilities,
            arch_g1_digest=bundle.arch_g1_digest,
            expected_expressivity_class=expected_expressivity_class,
            expected_arch_g1_digest=expected_arch_g1_digest,
        )
    )
    reasons.extend(arch_g1_reasons)

    # Validação GEN-G1..G3: hipótese de generalização pré-registrada e aprovação do gate.
    gen_hyp_digest = _normalize_sha256_hex(bundle.generalization_hypothesis_digest)
    if gen_hyp_digest is None:
        reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
    elif expected_generalization_hypothesis_digest is not None:
        expected_gen_digest = _normalize_sha256_hex(expected_generalization_hypothesis_digest)
        if expected_gen_digest is None or not hmac.compare_digest(
            gen_hyp_digest, expected_gen_digest
        ):
            reasons.append(REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH)

    # Validação DATA-G1..G3 (EU AI Act Art. 53): digests canônicos de proveniência GPAI e VersionedDataCard.
    prov_digest = _normalize_sha256_hex(bundle.training_data_provenance_digest)
    if prov_digest is None:
        reasons.append(REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION)
    elif expected_training_data_provenance_digest is not None:
        expected_prov_digest = _normalize_sha256_hex(expected_training_data_provenance_digest)
        if expected_prov_digest is None or not hmac.compare_digest(
            prov_digest, expected_prov_digest
        ):
            reasons.append(REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH)

    card_digest = _normalize_sha256_hex(bundle.versioned_data_card_digest)
    if card_digest is None:
        reasons.append(REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION)
    elif expected_versioned_data_card_digest is not None:
        expected_card_digest = _normalize_sha256_hex(expected_versioned_data_card_digest)
        if expected_card_digest is None or not hmac.compare_digest(
            card_digest, expected_card_digest
        ):
            reasons.append(REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH)
    if bundle.generalization_gate_passed is not True:
        reasons.append(REASON_GENERALIZATION_GATE_REJECTED)
    if generalization_gate_report is not None:
        if not isinstance(generalization_gate_report, GeneralizationGateReport):
            reasons.append(REASON_GENERALIZATION_GATE_REJECTED)
        else:
            if (
                not generalization_gate_report.gen_g1_hypothesis_preregistered
                or generalization_gate_report.hypothesis_digest is None
            ):
                reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
            else:
                report_gen_digest = _normalize_sha256_hex(
                    generalization_gate_report.hypothesis_digest
                )
                if report_gen_digest is None:
                    reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
                elif gen_hyp_digest is not None and not hmac.compare_digest(
                    report_gen_digest, gen_hyp_digest
                ):
                    reasons.append(REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH)
            if (
                not generalization_gate_report.promotion_allowed
                or not generalization_gate_report.gen_g2_grokking_verified
                or not generalization_gate_report.gen_g3_ood_evidence_compliant
            ):
                reasons.append(REASON_GENERALIZATION_GATE_REJECTED)
                reasons.extend(generalization_gate_report.reasons)

    if (
        shard_report is not None
        and shard_verification_report is not None
        and shard_report != shard_verification_report
    ):
        reasons.append("conflicting_shard_report_arguments")
    effective_shard_report = shard_report if shard_report is not None else shard_verification_report

    if (
        isinstance(bundle.external_replication_count, bool)
        or not isinstance(bundle.external_replication_count, int)
        or bundle.external_replication_count < 0
    ):
        replication_count = 0
        reasons.append("invalid_external_replication_count")
    else:
        replication_count = bundle.external_replication_count
        if replication_count < min_external_replications:
            reasons.append("insufficient_external_replications")

    # Validação de evidence_metrics: bloqueia promoção baseada apenas em loss/perplexity/bpb.
    if not isinstance(bundle.evidence_metrics, Mapping):
        reasons.append("invalid_evidence_metrics")
    elif bundle.evidence_metrics:
        metric_keys: set[str] = set()
        for raw_key, raw_val in bundle.evidence_metrics.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                reasons.append("invalid_evidence_metrics")
                continue
            if (
                isinstance(raw_val, bool)
                or not isinstance(raw_val, (int, float))
                or not math.isfinite(float(raw_val))
            ):
                reasons.append("invalid_evidence_metrics")
                continue
            metric_keys.add(raw_key.strip().lower())
        if metric_keys and metric_keys.issubset(PRETRAINING_ONLY_METRIC_KEYS):
            if f2_digest is None or not f6_approved:
                reasons.append("pretraining_only_metrics_without_f2_f6")
            reasons.append("pretraining_only_metrics_rejected")

    # Invariante F0-I02: global_agi_validated permanece travado em False.
    if bundle.global_agi_validated or requested_global_agi_claim:
        if replication_count < min_external_replications or not f6_approved:
            reasons.append("global_agi_validated_locked_false_without_external_replication_and_f6")
        else:
            reasons.append("global_agi_validated_locked_false")

    # Verificação cruzada de weights_sha256 contra ModelRegistry (EXACT_DIGEST, fail-closed).
    if expected_weights_sha256 is not None:
        normalized_expected = _normalize_sha256_hex(expected_weights_sha256)
        if normalized_expected is None:
            reasons.append("invalid_expected_weights_sha256")
        elif not verify_exact_digest(
            normalized_expected, weights_hex, field_name="weights_sha256"
        ).passed:
            reasons.append("weights_sha256_mismatch")

    # Verificação numérica explícita cross-CPU de reference_metrics (NUMERIC_TOLERANCE).
    if reference_metrics is not None:
        if not isinstance(reference_metrics, Mapping) or not isinstance(
            bundle.evidence_metrics, Mapping
        ):
            reasons.append("invalid_reference_metrics")
        else:
            metrics_ok, metric_results = verify_numeric_mapping_within_tolerance(
                reference_metrics,
                bundle.evidence_metrics,
                policy=numeric_tolerance,
            )
            if not metrics_ok:
                if any(res.reason == REASON_NUMERIC_NON_FINITE for res in metric_results.values()):
                    reasons.append(REASON_NUMERIC_NON_FINITE)
                if any(
                    res.reason == REASON_NUMERIC_TOLERANCE_EXCEEDED
                    for res in metric_results.values()
                ):
                    reasons.append(REASON_NUMERIC_TOLERANCE_EXCEEDED)

    # Verificação cruzada F1 (ExperimentManifest).
    if f1_manifest is not None:
        if not isinstance(f1_manifest, ExperimentManifest):
            reasons.append("invalid_f1_manifest")
        else:
            require_gpai_provenance = bool(
                f1_manifest.is_pretraining or f1_manifest.is_gpai_promotion
            )
            try:
                f1_manifest.validate(
                    require_measured_mup_evidence=True,
                    require_measured_tokenizer_fertility=True,
                    require_gpai_data_provenance=require_gpai_provenance,
                )
                if f1_manifest.pretraining_arch_contract is not None:
                    validate_arch_optimizer_contract(
                        f1_manifest.pretraining_arch_contract,
                        require_measured_mup_evidence=True,
                        numeric_tolerance=numeric_tolerance,
                    )
            except PretrainingArchContractError as exc:
                reasons.append("invalid_f1_manifest")
                if exc.reason:
                    reasons.append(exc.reason)
                reasons.append("unmeasured_mup_coordinate_check")
            except ExperimentContractError as exc:
                reasons.append("invalid_f1_manifest")
                if exc.reason:
                    reasons.append(exc.reason)
                if exc.reason == "missing_training_data_provenance":
                    reasons.append(REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION)
                elif exc.reason == "missing_versioned_data_card":
                    reasons.append(REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION)
            else:
                if not verify_exact_digest(
                    f1_manifest.artifact_digest(),
                    f1_hash,
                    field_name="f1_experiment_hash",
                ).passed:
                    reasons.append("f1_experiment_hash_mismatch")
                if f1_manifest.is_pretraining:
                    if f1_manifest.pretraining_arch_contract is None:
                        reasons.append("unmeasured_mup_coordinate_check")
                    else:
                        manifest_mup_digest = _normalize_sha256_hex(
                            f1_manifest.pretraining_arch_contract.mup_coordinate_check.evidence_digest
                        )
                        if manifest_mup_digest is None:
                            reasons.append("unmeasured_mup_coordinate_check")
                        elif mup_digest is not None and not hmac.compare_digest(
                            mup_digest, manifest_mup_digest
                        ):
                            reasons.append("mup_evidence_digest_mismatch")
                elif f1_manifest.pretraining_arch_contract is not None:
                    manifest_mup_digest = _normalize_sha256_hex(
                        f1_manifest.pretraining_arch_contract.mup_coordinate_check.evidence_digest
                    )
                    if (
                        manifest_mup_digest is not None
                        and mup_digest is not None
                        and not hmac.compare_digest(mup_digest, manifest_mup_digest)
                    ):
                        reasons.append("mup_evidence_digest_mismatch")
                if f1_manifest.pretraining_arch_contract is not None:
                    f1_arch = f1_manifest.pretraining_arch_contract.architecture
                    reasons.extend(
                        validate_expressivity_fields_for_promotion(
                            expressivity_class=bundle.expressivity_class,
                            architecture_family=(
                                bundle.architecture_family or f1_arch.architecture_family
                            ),
                            uses_external_tools=(
                                bool(bundle.uses_external_tools)
                                or bool(f1_arch.uses_external_tools)
                            ),
                            uses_external_memory=(
                                bool(bundle.uses_external_memory)
                                or bool(f1_arch.uses_external_memory)
                            ),
                            uses_explicit_state_scratchpad=(
                                bool(bundle.uses_explicit_state_scratchpad)
                                or bool(f1_arch.uses_explicit_state_scratchpad)
                            ),
                            external_capabilities=(
                                tuple(bundle.external_capabilities)
                                + tuple(f1_arch.external_capabilities)
                            ),
                            expected_expressivity_class=f1_arch.expressivity_class,
                        )
                    )
                    if f1_arch.expressivity_class is ExpressivityClass.OUT_OF_CLASS:
                        reasons.append(REASON_ARCH_G1_OUT_OF_CLASS_REJECTED)
                    if bundle_expressivity_class is not None:
                        f1_norm_caps = _normalize_external_capabilities(
                            f1_arch.external_capabilities
                        )
                        bundle_norm_caps = _normalize_external_capabilities(
                            bundle.external_capabilities
                        )
                        if (
                            (
                                f1_arch.uses_external_tools
                                or f1_arch.uses_external_memory
                                or f1_arch.uses_explicit_state_scratchpad
                                or bool(f1_norm_caps)
                            )
                            and bundle_expressivity_class
                            is not ExpressivityClass.HYBRID_EXPLICIT_STATE
                        ):
                            reasons.append(REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE)
                        elif (
                            f1_arch.expressivity_class is not bundle_expressivity_class
                            or f1_arch.uses_external_tools != bool(bundle.uses_external_tools)
                            or f1_arch.uses_external_memory != bool(bundle.uses_external_memory)
                            or f1_arch.uses_explicit_state_scratchpad
                            != bool(bundle.uses_explicit_state_scratchpad)
                            or f1_norm_caps != bundle_norm_caps
                        ):
                            reasons.append(REASON_ARCH_G1_DIGEST_MISMATCH)
                    if bundle_computed_arch_g1_digest is not None and not hmac.compare_digest(
                        bundle_computed_arch_g1_digest, f1_arch.arch_g1_digest()
                    ):
                        reasons.append(REASON_ARCH_G1_DIGEST_MISMATCH)
                if (
                    tokenizer_digest is not None
                    and f1_manifest.pretraining_data_contract is not None
                ):
                    manifest_tokenizer_digest = _normalize_sha256_hex(
                        getattr(
                            getattr(f1_manifest.pretraining_data_contract, "tokenizer", None),
                            "frozen_sha256",
                            None,
                        )
                    )
                    if manifest_tokenizer_digest is None or not hmac.compare_digest(
                        tokenizer_digest, manifest_tokenizer_digest
                    ):
                        reasons.append("tokenizer_digest_mismatch")
                if f1_manifest.generalization_hypothesis is not None:
                    manifest_gen_digest = _normalize_sha256_hex(
                        f1_manifest.generalization_hypothesis.canonical_digest()
                    )
                    if (
                        manifest_gen_digest is not None
                        and gen_hyp_digest is not None
                        and not hmac.compare_digest(gen_hyp_digest, manifest_gen_digest)
                    ):
                        reasons.append(REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH)
                elif f1_manifest.is_pretraining:
                    reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)

                effective_provenance = (
                    f1_manifest.training_data_provenance
                    if f1_manifest.training_data_provenance
                    else (
                        f1_manifest.pretraining_data_contract.training_data_provenance
                        if f1_manifest.pretraining_data_contract is not None
                        else ()
                    )
                )
                effective_data_card = (
                    f1_manifest.versioned_data_card
                    if f1_manifest.versioned_data_card is not None
                    else (
                        f1_manifest.pretraining_data_contract.data_card
                        if f1_manifest.pretraining_data_contract is not None
                        else None
                    )
                )
                if (
                    require_gpai_provenance
                    or effective_provenance
                    or effective_data_card is not None
                ):
                    try:
                        gpai_summary = validate_gpai_training_data_provenance(
                            effective_provenance,
                            effective_data_card,
                        )
                    except ExperimentContractError as exc:
                        reasons.append("invalid_f1_manifest")
                        if exc.reason:
                            reasons.append(exc.reason)
                        if exc.reason == "missing_training_data_provenance":
                            reasons.append(REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION)
                        elif exc.reason == "missing_versioned_data_card":
                            reasons.append(REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION)
                    else:
                        manifest_prov_digest = _normalize_sha256_hex(
                            gpai_summary["training_data_provenance_digest"]
                        )
                        manifest_card_digest = _normalize_sha256_hex(
                            gpai_summary["data_card_digest"]
                        )
                        if prov_digest is None:
                            reasons.append(REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION)
                        elif manifest_prov_digest is not None and not hmac.compare_digest(
                            prov_digest, manifest_prov_digest
                        ):
                            reasons.append(REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH)
                        if card_digest is None:
                            reasons.append(REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION)
                        elif manifest_card_digest is not None and not hmac.compare_digest(
                            card_digest, manifest_card_digest
                        ):
                            reasons.append(REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH)

    # Verificação cruzada F1 (ShardVerificationReport em disco).
    if effective_shard_report is not None:
        if not isinstance(effective_shard_report, ShardVerificationReport):
            reasons.append("invalid_shard_report")
        else:
            if effective_shard_report.passed is not True:
                reasons.append("shard_report_not_passed")
            if not effective_shard_report.verified_shards:
                reasons.append("shard_report_missing_verified_shards")
            if effective_shard_report.hash_mismatches or effective_shard_report.missing_shards:
                reasons.append("shard_report_integrity_failure")
            rate_pct = effective_shard_report.eval_contamination_rate_pct
            contaminated_items = effective_shard_report.contaminated_eval_items
            if (
                isinstance(rate_pct, bool)
                or not isinstance(rate_pct, (int, float))
                or not math.isfinite(float(rate_pct))
                or float(rate_pct) != 0.0
                or bool(effective_shard_report.contaminated_shards)
                or isinstance(contaminated_items, bool)
                or not isinstance(contaminated_items, int)
                or contaminated_items != 0
            ):
                reasons.append("shard_report_contaminated")
            report_digest = _normalize_sha256_hex(effective_shard_report.report_digest)
            if report_digest is None:
                reasons.append("invalid_shard_report_digest")
            else:
                try:
                    recomputed_shard_digest = effective_shard_report.compute_digest()
                except ExperimentContractError:
                    reasons.append("invalid_shard_report")
                else:
                    if not hmac.compare_digest(report_digest, recomputed_shard_digest):
                        reasons.append("shard_report_digest_tampered")
                    if shard_digest is not None and not hmac.compare_digest(
                        report_digest, shard_digest
                    ):
                        reasons.append("shard_report_digest_mismatch")
            if (
                f1_manifest is not None
                and isinstance(f1_manifest, ExperimentManifest)
                and f1_manifest.pretraining_data_contract is not None
                and effective_shard_report.contract_digest
            ):
                report_contract_digest = _normalize_sha256_hex(
                    effective_shard_report.contract_digest
                )
                try:
                    expected_contract_digest = (
                        f1_manifest.pretraining_data_contract.canonical_digest()
                    )
                except ExperimentContractError:
                    expected_contract_digest = None
                if (
                    report_contract_digest is None
                    or expected_contract_digest is None
                    or not hmac.compare_digest(report_contract_digest, expected_contract_digest)
                ):
                    reasons.append("shard_report_contract_digest_mismatch")

    # Verificação cruzada F4 (ForecastRecord / AvcConditionalForecast e relatório empírico IsoFLOP).
    if f4_forecast is not None:
        if isinstance(f4_forecast, AvcConditionalForecast) or isinstance(
            getattr(f4_forecast, "forecast_record", None), ForecastRecord
        ):
            f4_record: Any = f4_forecast.forecast_record
        else:
            f4_record = f4_forecast
        if not isinstance(f4_record, ForecastRecord) or (
            f4_record.kind != ArtifactKind.FORECAST.value
        ):
            reasons.append("invalid_f4_forecast_record")
        elif forecast_id != f4_record.forecast_id:
            reasons.append("isoflop_forecast_id_mismatch")

    if isoflop_empirical_report is not None:
        from arkhe_runtime.isoflop_scaling_fitter import (
            IsoFlopScalingError,
            IsoFlopScalingForecast,
            verify_isoflop_empirical_report,
        )

        scaling_fc = f4_forecast if isinstance(f4_forecast, IsoFlopScalingForecast) else None
        try:
            verify_isoflop_empirical_report(
                isoflop_empirical_report,
                forecast=scaling_fc,
                numeric_tolerance=numeric_tolerance,
            )
        except IsoFlopScalingError as exc:
            reasons.append(exc.reason or "invalid_isoflop_empirical_report")
        else:
            if forecast_id and isoflop_empirical_report.forecast_id.strip() != forecast_id:
                reasons.append("isoflop_empirical_forecast_id_mismatch")

    # Verificação cruzada F2 (BatteryVerdict independente).
    if f2_verdict is not None:
        if not isinstance(f2_verdict, BatteryVerdict):
            reasons.append("invalid_f2_verdict")
        else:
            if f2_verdict.status is not ProtocolVerdictStatus.PASSED:
                reasons.append("f2_verdict_not_passed")
            if (
                not f2_verdict.contamination_audit.clean
                or not f2_verdict.contamination_audit.disjoint_splits
                or f2_verdict.contamination_audit.violations
            ):
                reasons.append("f2_verdict_contaminated")
            if not f2_verdict.budget_result.within_budget or f2_verdict.budget_result.violations:
                reasons.append("f2_verdict_budget_exceeded")
            if f2_verdict.global_agi_validated:
                reasons.append("f2_verdict_invalid_global_agi_claim")
            if not verify_exact_digest(
                f2_verdict.measurement.digest(),
                f2_digest,
                field_name="f2_independent_eval_digest",
            ).passed:
                reasons.append("f2_independent_eval_digest_mismatch")
            if f2_verdict.generalization_gate_report is not None:
                f2_gen_report = f2_verdict.generalization_gate_report
                if (
                    not f2_gen_report.gen_g1_hypothesis_preregistered
                    or f2_gen_report.hypothesis_digest is None
                ):
                    reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
                else:
                    f2_gen_digest = _normalize_sha256_hex(f2_gen_report.hypothesis_digest)
                    if (
                        f2_gen_digest is not None
                        and gen_hyp_digest is not None
                        and not hmac.compare_digest(f2_gen_digest, gen_hyp_digest)
                    ):
                        reasons.append(REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH)
                if not f2_gen_report.promotion_allowed:
                    reasons.append(REASON_GENERALIZATION_GATE_REJECTED)
                    reasons.extend(f2_gen_report.reasons)

    # Verificação cruzada F6 (ValidationGateDecision).
    if f6_decision is not None:
        if not isinstance(f6_decision, ValidationGateDecision):
            reasons.append("invalid_f6_decision")
        else:
            if (
                f6_decision.status is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
                or not f6_decision.protocol_assurance_passed
            ):
                reasons.append("f6_decision_not_approved")
            if f6_decision.global_agi_validated:
                reasons.append("f6_decision_invalid_global_agi_claim")
            if len(f6_decision.verified_blind_replications) < min_external_replications:
                reasons.append("f6_decision_insufficient_blind_replications")
            elif replication_count > len(f6_decision.verified_blind_replications):
                reasons.append("external_replication_count_exceeds_f6_verified")
            if (
                bundle.f6_decision_digest is not None
                and not verify_exact_digest(
                    f6_decision.decision_digest,
                    bundle.f6_decision_digest,
                    field_name="f6_decision_digest",
                ).passed
            ):
                reasons.append("f6_decision_digest_mismatch")

    # Verificação P8 (ARKHE-MODEL-FOUNDRY-001): Seed Model Passport e Vetor V(M).
    p8_inconclusive_reasons: set[str] = set()
    validated_passport_p8: ModelPassport | None = None
    if model_passport is not None or vector_v_evaluation is not None:
        from arkhe_runtime.model_foundry_assurance import (
            REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED,
            REASON_PASSPORT_TOKENIZER_DIGEST_MISMATCH,
            REASON_PASSPORT_WEIGHTS_SHA256_MISMATCH,
            REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO,
            REASON_VECTOR_V_GENERALIZATION_GATE_FAILED,
            ModelPassportValidationError,
            VectorVEvaluationOutcome,
            evaluate_vector_v,
            validate_model_passport,
        )

        if model_passport is not None:
            try:
                validated_passport = validate_model_passport(
                    model_passport,
                    allow_global_agi_validated=False,
                )
            except ModelPassportValidationError as exc:
                reasons.extend(exc.reasons)
            else:
                validated_passport_p8 = validated_passport
                if validated_passport.evaluation.global_agi_validated:
                    reasons.append(REASON_PASSPORT_GLOBAL_AGI_SELF_DECLARED)
                if weights_hex is not None and not hmac.compare_digest(
                    validated_passport.weights.weights_sha256.strip().lower(),
                    weights_hex,
                ):
                    reasons.append(REASON_PASSPORT_WEIGHTS_SHA256_MISMATCH)
                bundle_tok = _normalize_sha256_hex(bundle.tokenizer_digest)
                if bundle_tok is not None and not hmac.compare_digest(
                    validated_passport.tokenizer.tokenizer_digest.strip().lower(),
                    bundle_tok,
                ):
                    reasons.append(REASON_PASSPORT_TOKENIZER_DIGEST_MISMATCH)
                if validated_passport.training.generalization_gate_passed is not True:
                    reasons.append(REASON_VECTOR_V_GENERALIZATION_GATE_FAILED)
                if validated_passport.training.eval_contamination_rate_pct > 0.0:
                    reasons.append(REASON_VECTOR_V_EVAL_CONTAMINATION_NONZERO)

        if vector_v_evaluation is not None:
            vector_v_result = evaluate_vector_v(vector_v_evaluation)
            if vector_v_result.outcome is VectorVEvaluationOutcome.REJECTED:
                reasons.extend(vector_v_result.blocking_reasons)
            elif vector_v_result.outcome is VectorVEvaluationOutcome.INCONCLUSIVE:
                p8_inconclusive_reasons.update(vector_v_result.blocking_reasons)
                reasons.extend(vector_v_result.blocking_reasons)

    # Verificação Fase 2 (ARKHE-MODEL-FOUNDRY-001): GrowthCertificate e TransformationContract.
    is_evolved_passport = False
    if validated_passport_p8 is not None:
        from arkhe_runtime.model_foundry_assurance import PassportKind

        kind_val = (
            validated_passport_p8.passport_kind.value
            if isinstance(validated_passport_p8.passport_kind, PassportKind)
            else str(validated_passport_p8.passport_kind).strip().upper()
        )
        is_evolved_passport = kind_val == PassportKind.EVOLVED.value

    if is_evolved_passport or growth_certificate is not None or transformation_contract is not None:
        from arkhe_runtime.model_foundry_growth import (
            verify_growth_artifacts_against_passport_and_manifest,
        )

        growth_check = verify_growth_artifacts_against_passport_and_manifest(
            growth_certificate=growth_certificate,
            transformation_contract=transformation_contract,
            model_passport=validated_passport_p8,
            expected_weights_sha256=weights_hex,
        )
        if growth_check.blocking_reasons:
            reasons.extend(growth_check.blocking_reasons)
        if growth_check.inconclusive_reasons:
            p8_inconclusive_reasons.update(growth_check.inconclusive_reasons)
            reasons.extend(growth_check.inconclusive_reasons)

    if reasons:
        reason_set = set(reasons)
        only_replication_missing = reason_set == {"insufficient_external_replications"}
        only_p8_inconclusive = bool(p8_inconclusive_reasons) and reason_set.issubset(
            p8_inconclusive_reasons
        )
        if only_replication_missing:
            decision_status = AssuranceGateStatus.NOT_DEMONSTRATED
        elif only_p8_inconclusive:
            decision_status = AssuranceGateStatus.INCONCLUSIVE
        else:
            decision_status = AssuranceGateStatus.FAILED
        return _make_decision(
            eligible=False,
            status=decision_status,
            bundle_digest=bundle_digest,
            weights_hex=weights_hex or ("0" * 64),
            replication_count=replication_count,
            reasons=reasons,
        )

    return _make_decision(
        eligible=True,
        status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        bundle_digest=bundle_digest,
        weights_hex=weights_hex or ("0" * 64),
        replication_count=replication_count,
        reasons=("pretraining_promotion_eligible_in_protocol_scope_global_agi_false",),
    )


class PretrainingPromotionGate:
    """Ponte fail-closed conectando F1, F2, F4 e F6 à elegibilidade de promoção de modelos."""

    def __init__(
        self,
        *,
        min_external_replications: int = DEFAULT_MIN_BLIND_REPLICATIONS,
        numeric_tolerance: NumericTolerancePolicy = DEFAULT_PRETRAINING_METRIC_TOLERANCE,
    ) -> None:
        if (
            isinstance(min_external_replications, bool)
            or not isinstance(min_external_replications, int)
            or min_external_replications < 1
        ):
            raise AssurancePreconditionError(
                "F6: min_external_replications deve ser inteiro >= 1.",
                reason="invalid_min_external_replications",
            )
        if (
            not isinstance(numeric_tolerance, NumericTolerancePolicy)
            or numeric_tolerance.mode is not VerificationMode.NUMERIC_TOLERANCE
        ):
            raise AssurancePreconditionError(
                "F6: numeric_tolerance deve ser instância válida de NumericTolerancePolicy.",
                reason=REASON_INVALID_NUMERIC_TOLERANCE_POLICY,
            )
        self._min_external_replications = min_external_replications
        self._numeric_tolerance = numeric_tolerance

    @property
    def min_external_replications(self) -> int:
        return self._min_external_replications

    @property
    def numeric_tolerance(self) -> NumericTolerancePolicy:
        return self._numeric_tolerance

    def evaluate(
        self,
        bundle: PretrainingPromotionBundle,
        *,
        expected_weights_sha256: str | None = None,
        f1_manifest: ExperimentManifest | None = None,
        f2_verdict: BatteryVerdict | None = None,
        f4_forecast: ForecastRecord | AvcConditionalForecast | None = None,
        f6_decision: ValidationGateDecision | None = None,
        shard_report: ShardVerificationReport | None = None,
        shard_verification_report: ShardVerificationReport | None = None,
        isoflop_empirical_report: Any | None = None,
        reference_metrics: Mapping[str, float] | None = None,
        numeric_tolerance: NumericTolerancePolicy | None = None,
        requested_global_agi_claim: bool = False,
        expected_algorithm_card_digest: str | None = None,
        expected_algorithm_id: str | None = None,
        expected_derived_epistemic_state: str | None = None,
        expected_epistemic_derivation_digest: str | None = None,
        expected_expressivity_class: ExpressivityClass | str | None = None,
        expected_arch_g1_digest: str | None = None,
        permutation_composition_report: PermutationCompositionReport | None = None,
        negative_boundary_report: NegativeBoundaryBenchmarkReport | None = None,
        expected_generalization_hypothesis_digest: str | None = None,
        generalization_gate_report: GeneralizationGateReport | None = None,
        expected_training_data_provenance_digest: str | None = None,
        expected_versioned_data_card_digest: str | None = None,
        model_passport: ModelPassport | Mapping[str, Any] | None = None,
        vector_v_evaluation: VectorVEvaluationInput | None = None,
        growth_certificate: GrowthCertificate | Mapping[str, Any] | None = None,
        transformation_contract: TransformationContract | Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> PretrainingPromotionDecision:
        return verify_pretraining_promotion_eligibility(
            bundle,
            expected_weights_sha256=expected_weights_sha256,
            f1_manifest=f1_manifest,
            f2_verdict=f2_verdict,
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            shard_report=shard_report,
            shard_verification_report=shard_verification_report,
            isoflop_empirical_report=isoflop_empirical_report,
            reference_metrics=reference_metrics,
            numeric_tolerance=(
                self._numeric_tolerance if numeric_tolerance is None else numeric_tolerance
            ),
            requested_global_agi_claim=requested_global_agi_claim,
            min_external_replications=self._min_external_replications,
            expected_algorithm_card_digest=expected_algorithm_card_digest,
            expected_algorithm_id=expected_algorithm_id,
            expected_derived_epistemic_state=expected_derived_epistemic_state,
            expected_epistemic_derivation_digest=expected_epistemic_derivation_digest,
            expected_expressivity_class=expected_expressivity_class,
            expected_arch_g1_digest=expected_arch_g1_digest,
            permutation_composition_report=permutation_composition_report,
            negative_boundary_report=negative_boundary_report,
            expected_generalization_hypothesis_digest=expected_generalization_hypothesis_digest,
            generalization_gate_report=generalization_gate_report,
            expected_training_data_provenance_digest=expected_training_data_provenance_digest,
            expected_versioned_data_card_digest=expected_versioned_data_card_digest,
            model_passport=model_passport,
            vector_v_evaluation=vector_v_evaluation,
            growth_certificate=growth_certificate,
            transformation_contract=transformation_contract,
            now=now,
        )

    def assert_eligible(
        self,
        bundle: PretrainingPromotionBundle,
        *,
        expected_weights_sha256: str | None = None,
        f1_manifest: ExperimentManifest | None = None,
        f2_verdict: BatteryVerdict | None = None,
        f4_forecast: ForecastRecord | AvcConditionalForecast | None = None,
        f6_decision: ValidationGateDecision | None = None,
        shard_report: ShardVerificationReport | None = None,
        shard_verification_report: ShardVerificationReport | None = None,
        isoflop_empirical_report: Any | None = None,
        reference_metrics: Mapping[str, float] | None = None,
        numeric_tolerance: NumericTolerancePolicy | None = None,
        requested_global_agi_claim: bool = False,
        expected_algorithm_card_digest: str | None = None,
        expected_algorithm_id: str | None = None,
        expected_derived_epistemic_state: str | None = None,
        expected_epistemic_derivation_digest: str | None = None,
        expected_expressivity_class: ExpressivityClass | str | None = None,
        expected_arch_g1_digest: str | None = None,
        permutation_composition_report: PermutationCompositionReport | None = None,
        negative_boundary_report: NegativeBoundaryBenchmarkReport | None = None,
        expected_generalization_hypothesis_digest: str | None = None,
        generalization_gate_report: GeneralizationGateReport | None = None,
        expected_training_data_provenance_digest: str | None = None,
        expected_versioned_data_card_digest: str | None = None,
        model_passport: ModelPassport | Mapping[str, Any] | None = None,
        vector_v_evaluation: VectorVEvaluationInput | None = None,
        growth_certificate: GrowthCertificate | Mapping[str, Any] | None = None,
        transformation_contract: TransformationContract | Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> PretrainingPromotionDecision:
        decision = self.evaluate(
            bundle,
            expected_weights_sha256=expected_weights_sha256,
            f1_manifest=f1_manifest,
            f2_verdict=f2_verdict,
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            shard_report=shard_report,
            shard_verification_report=shard_verification_report,
            isoflop_empirical_report=isoflop_empirical_report,
            reference_metrics=reference_metrics,
            numeric_tolerance=numeric_tolerance,
            requested_global_agi_claim=requested_global_agi_claim,
            expected_algorithm_card_digest=expected_algorithm_card_digest,
            expected_algorithm_id=expected_algorithm_id,
            expected_derived_epistemic_state=expected_derived_epistemic_state,
            expected_epistemic_derivation_digest=expected_epistemic_derivation_digest,
            expected_expressivity_class=expected_expressivity_class,
            expected_arch_g1_digest=expected_arch_g1_digest,
            permutation_composition_report=permutation_composition_report,
            negative_boundary_report=negative_boundary_report,
            expected_generalization_hypothesis_digest=expected_generalization_hypothesis_digest,
            generalization_gate_report=generalization_gate_report,
            expected_training_data_provenance_digest=expected_training_data_provenance_digest,
            expected_versioned_data_card_digest=expected_versioned_data_card_digest,
            model_passport=model_passport,
            vector_v_evaluation=vector_v_evaluation,
            growth_certificate=growth_certificate,
            transformation_contract=transformation_contract,
            now=now,
        )
        if not decision.eligible:
            primary_reason = (
                decision.reasons[0] if decision.reasons else "pretraining_promotion_rejected"
            )
            raise PretrainingPromotionError(
                "PretrainingPromotionGate bloqueou promoção em modo fail-closed: "
                + ", ".join(decision.reasons),
                reason=primary_reason,
                reasons=decision.reasons,
            )
        return decision

    def enforce(
        self,
        bundle: PretrainingPromotionBundle,
        *,
        expected_weights_sha256: str | None = None,
        f1_manifest: ExperimentManifest | None = None,
        f2_verdict: BatteryVerdict | None = None,
        f4_forecast: ForecastRecord | AvcConditionalForecast | None = None,
        f6_decision: ValidationGateDecision | None = None,
        shard_report: ShardVerificationReport | None = None,
        shard_verification_report: ShardVerificationReport | None = None,
        isoflop_empirical_report: Any | None = None,
        reference_metrics: Mapping[str, float] | None = None,
        numeric_tolerance: NumericTolerancePolicy | None = None,
        requested_global_agi_claim: bool = False,
        expected_algorithm_card_digest: str | None = None,
        expected_algorithm_id: str | None = None,
        expected_derived_epistemic_state: str | None = None,
        expected_epistemic_derivation_digest: str | None = None,
        expected_expressivity_class: ExpressivityClass | str | None = None,
        expected_arch_g1_digest: str | None = None,
        permutation_composition_report: PermutationCompositionReport | None = None,
        negative_boundary_report: NegativeBoundaryBenchmarkReport | None = None,
        expected_generalization_hypothesis_digest: str | None = None,
        generalization_gate_report: GeneralizationGateReport | None = None,
        expected_training_data_provenance_digest: str | None = None,
        expected_versioned_data_card_digest: str | None = None,
        model_passport: ModelPassport | Mapping[str, Any] | None = None,
        vector_v_evaluation: VectorVEvaluationInput | None = None,
        growth_certificate: GrowthCertificate | Mapping[str, Any] | None = None,
        transformation_contract: TransformationContract | Mapping[str, Any] | None = None,
        now: int | None = None,
    ) -> PretrainingPromotionDecision:
        """Executa o portão fail-closed levantando `PretrainingPromotionError` em caso de rejeição."""
        return self.assert_eligible(
            bundle,
            expected_weights_sha256=expected_weights_sha256,
            f1_manifest=f1_manifest,
            f2_verdict=f2_verdict,
            f4_forecast=f4_forecast,
            f6_decision=f6_decision,
            shard_report=shard_report,
            shard_verification_report=shard_verification_report,
            isoflop_empirical_report=isoflop_empirical_report,
            reference_metrics=reference_metrics,
            numeric_tolerance=numeric_tolerance,
            requested_global_agi_claim=requested_global_agi_claim,
            expected_algorithm_card_digest=expected_algorithm_card_digest,
            expected_algorithm_id=expected_algorithm_id,
            expected_derived_epistemic_state=expected_derived_epistemic_state,
            expected_epistemic_derivation_digest=expected_epistemic_derivation_digest,
            expected_expressivity_class=expected_expressivity_class,
            expected_arch_g1_digest=expected_arch_g1_digest,
            permutation_composition_report=permutation_composition_report,
            negative_boundary_report=negative_boundary_report,
            expected_generalization_hypothesis_digest=expected_generalization_hypothesis_digest,
            generalization_gate_report=generalization_gate_report,
            expected_training_data_provenance_digest=expected_training_data_provenance_digest,
            expected_versioned_data_card_digest=expected_versioned_data_card_digest,
            model_passport=model_passport,
            vector_v_evaluation=vector_v_evaluation,
            growth_certificate=growth_certificate,
            transformation_contract=transformation_contract,
            now=now,
        )

    def evaluate_finetuning(
        self,
        bundle: FineTuningPromotionBundle,
        *,
        expected_base_model_digest: str | None = None,
        expected_tokenizer_digest: str | None = None,
        expected_adapter_sha256: str | None = None,
        f1_finetune_dataset_manifest: FineTuningDatasetManifestF1 | None = None,
        adapter_artifact: FineTuningAdapterArtifact | None = None,
        f2_verdict: BatteryVerdict | None = None,
        f6_decision: ValidationGateDecision | None = None,
        requested_global_agi_claim: bool = False,
        expected_algorithm_card_digest: str | None = None,
        expected_algorithm_id: str | None = None,
        expected_derived_epistemic_state: str | None = None,
        expected_epistemic_derivation_digest: str | None = None,
        expected_generalization_hypothesis_digest: str | None = None,
        generalization_gate_report: GeneralizationGateReport | None = None,
        expected_training_data_provenance_digest: str | None = None,
        expected_versioned_data_card_digest: str | None = None,
        now: int | None = None,
    ) -> PretrainingPromotionDecision:
        """Avalia em modo fail-closed um `FineTuningPromotionBundle` (SFT/QLoRA/DPO)."""
        return verify_finetuning_promotion_eligibility(
            bundle,
            expected_base_model_digest=expected_base_model_digest,
            expected_tokenizer_digest=expected_tokenizer_digest,
            expected_adapter_sha256=expected_adapter_sha256,
            f1_finetune_dataset_manifest=f1_finetune_dataset_manifest,
            adapter_artifact=adapter_artifact,
            f2_verdict=f2_verdict,
            f6_decision=f6_decision,
            requested_global_agi_claim=requested_global_agi_claim,
            min_external_replications=self._min_external_replications,
            expected_algorithm_card_digest=expected_algorithm_card_digest,
            expected_algorithm_id=expected_algorithm_id,
            expected_derived_epistemic_state=expected_derived_epistemic_state,
            expected_epistemic_derivation_digest=expected_epistemic_derivation_digest,
            expected_generalization_hypothesis_digest=expected_generalization_hypothesis_digest,
            generalization_gate_report=generalization_gate_report,
            expected_training_data_provenance_digest=expected_training_data_provenance_digest,
            expected_versioned_data_card_digest=expected_versioned_data_card_digest,
            now=now,
        )

    def assert_finetuning_eligible(
        self,
        bundle: FineTuningPromotionBundle,
        *,
        expected_base_model_digest: str | None = None,
        expected_tokenizer_digest: str | None = None,
        expected_adapter_sha256: str | None = None,
        f1_finetune_dataset_manifest: FineTuningDatasetManifestF1 | None = None,
        adapter_artifact: FineTuningAdapterArtifact | None = None,
        f2_verdict: BatteryVerdict | None = None,
        f6_decision: ValidationGateDecision | None = None,
        requested_global_agi_claim: bool = False,
        expected_algorithm_card_digest: str | None = None,
        expected_algorithm_id: str | None = None,
        expected_derived_epistemic_state: str | None = None,
        expected_epistemic_derivation_digest: str | None = None,
        expected_generalization_hypothesis_digest: str | None = None,
        generalization_gate_report: GeneralizationGateReport | None = None,
        expected_training_data_provenance_digest: str | None = None,
        expected_versioned_data_card_digest: str | None = None,
        now: int | None = None,
    ) -> PretrainingPromotionDecision:
        """Exige aprovação fail-closed do `FineTuningPromotionBundle` ou levanta `PretrainingPromotionError`."""
        decision = self.evaluate_finetuning(
            bundle,
            expected_base_model_digest=expected_base_model_digest,
            expected_tokenizer_digest=expected_tokenizer_digest,
            expected_adapter_sha256=expected_adapter_sha256,
            f1_finetune_dataset_manifest=f1_finetune_dataset_manifest,
            adapter_artifact=adapter_artifact,
            f2_verdict=f2_verdict,
            f6_decision=f6_decision,
            requested_global_agi_claim=requested_global_agi_claim,
            expected_algorithm_card_digest=expected_algorithm_card_digest,
            expected_algorithm_id=expected_algorithm_id,
            expected_derived_epistemic_state=expected_derived_epistemic_state,
            expected_epistemic_derivation_digest=expected_epistemic_derivation_digest,
            expected_generalization_hypothesis_digest=expected_generalization_hypothesis_digest,
            generalization_gate_report=generalization_gate_report,
            expected_training_data_provenance_digest=expected_training_data_provenance_digest,
            expected_versioned_data_card_digest=expected_versioned_data_card_digest,
            now=now,
        )
        if not decision.eligible:
            primary_reason = (
                decision.reasons[0] if decision.reasons else "finetuning_promotion_rejected"
            )
            raise PretrainingPromotionError(
                "PretrainingPromotionGate bloqueou promoção de fine-tuning em modo fail-closed: "
                + ", ".join(decision.reasons),
                reason=primary_reason,
                reasons=decision.reasons,
            )
        return decision


@dataclass(frozen=True)
class FineTuningPromotionBundle:
    """Contrato canônico e imutável da ponte fail-closed F1/F2/F6 para promoção de fine-tuning (SFT/QLoRA/DPO)."""

    method: FineTuningMethod
    base_model_id: str
    base_model_digest: str
    tokenizer_digest: str
    f1_dataset_digest: str
    adapter_sha256: str
    f2_independent_eval_digest: str
    f6_assurance_verdict: AssuranceGateStatus
    external_replication_count: int
    ood_metrics: Mapping[str, float] = field(default_factory=dict)
    eval_contamination_rate_pct: float = 0.0
    f6_decision_digest: str | None = None
    global_agi_validated: bool = False
    promotion_gate_version: str = FINETUNING_PROMOTION_GATE_VERSION
    mlflow_run_id: str | None = None
    mlflow_record_digest: str | None = None
    job_id: str | None = None
    target_model_id: str | None = None
    target_model_version: str | None = None
    f1_experiment_hash: str | None = None
    dvc_manifest_sha256: str | None = None
    ray_backend: str | None = None
    train_loss: float | None = None
    eval_loss: float | None = None
    algorithm_card_digest: str | None = None
    algorithm_id: str | None = None
    derived_epistemic_state: str | None = None
    epistemic_derivation_digest: str | None = None
    s5_permutation_verdict: S5PermutationVerdict | None = None
    out_of_class_declared: bool = False
    negative_boundary_cases: tuple[NegativeBoundaryCase, ...] = ()
    permutation_composition_status: str | None = None
    permutation_composition_digest: str | None = None
    expressivity_class: ExpressivityClass | str | None = None
    generalization_hypothesis_digest: str | None = None
    generalization_gate_passed: bool = False
    training_data_provenance_digest: str | None = None
    versioned_data_card_digest: str | None = None
    signature_hex: str | None = None
    signer_public_key_hex: str | None = None
    bundle_digest: str | None = None
    signer_id: str | None = None
    signed_at: int | None = None

    def canonical_payload(self) -> dict[str, Any]:
        verdict_val = (
            self.f6_assurance_verdict.value
            if isinstance(self.f6_assurance_verdict, AssuranceGateStatus)
            else str(self.f6_assurance_verdict)
        )
        method_val = (
            self.method.value if isinstance(self.method, FineTuningMethod) else str(self.method)
        )
        payload: dict[str, Any] = {
            "adapter_sha256": str(self.adapter_sha256).strip().lower(),
            "base_model_digest": str(self.base_model_digest).strip().lower(),
            "base_model_id": str(self.base_model_id).strip(),
            "eval_contamination_rate_pct": (
                normalize_canonical_float(
                    round(float(self.eval_contamination_rate_pct), 6),
                    field_name="eval_contamination_rate_pct",
                )
                if not isinstance(self.eval_contamination_rate_pct, bool)
                and isinstance(self.eval_contamination_rate_pct, (int, float))
                and math.isfinite(float(self.eval_contamination_rate_pct))
                else -1.0
            ),
            "external_replication_count": self.external_replication_count,
            "f1_dataset_digest": str(self.f1_dataset_digest).strip().lower(),
            "f2_independent_eval_digest": str(self.f2_independent_eval_digest).strip().lower(),
            "f6_assurance_verdict": verdict_val,
            "f6_decision_digest": (
                self.f6_decision_digest.strip().lower()
                if isinstance(self.f6_decision_digest, str)
                else None
            ),
            "global_agi_validated": bool(self.global_agi_validated),
            "method": method_val,
            "ood_metrics": _normalize_metrics_map(self.ood_metrics),
            "promotion_gate_version": self.promotion_gate_version,
            "tokenizer_digest": str(self.tokenizer_digest).strip().lower(),
        }
        if self.algorithm_card_digest is not None:
            payload["algorithm_card_digest"] = str(self.algorithm_card_digest).strip().lower()
        if self.algorithm_id is not None:
            payload["algorithm_id"] = str(self.algorithm_id).strip().upper()
        if self.derived_epistemic_state is not None:
            payload["derived_epistemic_state"] = str(self.derived_epistemic_state).strip().upper()
        if self.dvc_manifest_sha256 is not None:
            payload["dvc_manifest_sha256"] = str(self.dvc_manifest_sha256).strip().lower()
        if self.epistemic_derivation_digest is not None:
            payload["epistemic_derivation_digest"] = (
                str(self.epistemic_derivation_digest).strip().lower()
            )
        if self.s5_permutation_verdict is not None:
            if isinstance(self.s5_permutation_verdict, S5PermutationVerdict):
                payload["s5_permutation_verdict"] = self.s5_permutation_verdict.canonical_payload()
                payload["s5_permutation_evidence_digest"] = (
                    str(self.s5_permutation_verdict.evidence_digest).strip().lower()
                )
            else:
                payload["s5_permutation_verdict"] = str(self.s5_permutation_verdict)
        if self.out_of_class_declared or self.s5_permutation_verdict is not None:
            payload["out_of_class_declared"] = bool(self.out_of_class_declared)
        if self.negative_boundary_cases:
            payload["negative_boundary_cases"] = [
                (
                    {
                        **case.canonical_payload(),
                        "evidence_digest": str(case.evidence_digest).strip().lower(),
                    }
                    if isinstance(case, NegativeBoundaryCase)
                    else str(case)
                )
                for case in self.negative_boundary_cases
            ]
        if self.permutation_composition_status is not None:
            payload["permutation_composition_status"] = (
                str(self.permutation_composition_status).strip().upper()
            )
        if self.permutation_composition_digest is not None:
            payload["permutation_composition_digest"] = (
                str(self.permutation_composition_digest).strip().lower()
            )
        if self.expressivity_class is not None:
            payload["expressivity_class"] = (
                self.expressivity_class.value
                if isinstance(self.expressivity_class, ExpressivityClass)
                else str(self.expressivity_class).strip().upper()
            )
        if self.eval_loss is not None:
            payload["eval_loss"] = (
                normalize_canonical_float(round(float(self.eval_loss), 6), field_name="eval_loss")
                if not isinstance(self.eval_loss, bool)
                and isinstance(self.eval_loss, (int, float))
                and math.isfinite(float(self.eval_loss))
                else -1.0
            )
        if self.f1_experiment_hash is not None:
            payload["f1_experiment_hash"] = str(self.f1_experiment_hash).strip().lower()
        if self.generalization_hypothesis_digest is not None:
            payload["generalization_hypothesis_digest"] = (
                str(self.generalization_hypothesis_digest).strip().lower()
            )
        if self.generalization_gate_passed:
            payload["generalization_gate_passed"] = True
        if self.training_data_provenance_digest is not None:
            payload["training_data_provenance_digest"] = (
                str(self.training_data_provenance_digest).strip().lower()
            )
        if self.versioned_data_card_digest is not None:
            payload["versioned_data_card_digest"] = (
                str(self.versioned_data_card_digest).strip().lower()
            )
        if self.job_id is not None:
            payload["job_id"] = str(self.job_id).strip()
        if self.mlflow_record_digest is not None:
            payload["mlflow_record_digest"] = str(self.mlflow_record_digest).strip().lower()
        if self.mlflow_run_id is not None:
            payload["mlflow_run_id"] = str(self.mlflow_run_id).strip()
        if self.ray_backend is not None:
            payload["ray_backend"] = str(self.ray_backend).strip().lower()
        if self.target_model_id is not None:
            payload["target_model_id"] = str(self.target_model_id).strip()
        if self.target_model_version is not None:
            payload["target_model_version"] = str(self.target_model_version).strip()
        if self.train_loss is not None:
            payload["train_loss"] = (
                normalize_canonical_float(round(float(self.train_loss), 6), field_name="train_loss")
                if not isinstance(self.train_loss, bool)
                and isinstance(self.train_loss, (int, float))
                and math.isfinite(float(self.train_loss))
                else -1.0
            )
        return payload

    def compute_digest(self) -> str:
        return _sha256_domain(FINETUNING_PROMOTION_BUNDLE_DOMAIN, self.canonical_payload())

    def to_registry_payload(self) -> dict[str, Any]:
        payload = self.canonical_payload()
        payload["bundle_digest"] = self.compute_digest()
        if self.signature_hex is not None:
            payload["signature_hex"] = str(self.signature_hex).strip().lower()
        if self.signer_public_key_hex is not None:
            payload["signer_public_key_hex"] = str(self.signer_public_key_hex).strip().lower()
        if self.signer_id is not None:
            payload["signer_id"] = str(self.signer_id).strip()
        if self.signed_at is not None:
            payload["signed_at"] = self.signed_at
        return payload

    def to_pretraining_promotion_bundle(
        self,
        *,
        shard_report_digest: str,
        mup_evidence_digest: str,
        isoflop_forecast_id: str | None = None,
        expressivity_class: ExpressivityClass | str | None = None,
        architecture_family: str | None = None,
        uses_external_tools: bool = False,
        uses_external_memory: bool = False,
        uses_explicit_state_scratchpad: bool = False,
        external_capabilities: Sequence[str] = (),
        arch_g1_digest: str | None = None,
        permutation_composition_status: str | None = None,
        permutation_composition_digest: str | None = None,
        negative_boundary_digest: str | None = None,
        generalization_hypothesis_digest: str | None = None,
        generalization_gate_passed: bool | None = None,
        training_data_provenance_digest: str | None = None,
        versioned_data_card_digest: str | None = None,
    ) -> PretrainingPromotionBundle:
        """Converte o bundle canônico de fine-tuning para `PretrainingPromotionBundle` preservando `tokenizer_digest` real."""
        canonical = self.canonical_payload()
        forecast_suffix = canonical.get("job_id") or canonical["base_model_id"]
        resolved_expressivity = (
            expressivity_class if expressivity_class is not None else self.expressivity_class
        )
        resolved_gen_digest = (
            generalization_hypothesis_digest
            if generalization_hypothesis_digest is not None
            else self.generalization_hypothesis_digest
        )
        resolved_gen_passed = (
            bool(generalization_gate_passed)
            if generalization_gate_passed is not None
            else bool(self.generalization_gate_passed)
        )
        resolved_prov_digest = (
            training_data_provenance_digest
            if training_data_provenance_digest is not None
            else self.training_data_provenance_digest
        )
        resolved_card_digest = (
            versioned_data_card_digest
            if versioned_data_card_digest is not None
            else self.versioned_data_card_digest
        )
        resolved_perm_status = (
            permutation_composition_status
            if permutation_composition_status is not None
            else self.permutation_composition_status
        )
        resolved_perm_digest = (
            permutation_composition_digest
            if permutation_composition_digest is not None
            else self.permutation_composition_digest
        )
        return PretrainingPromotionBundle(
            f1_experiment_hash=str(canonical.get("f1_experiment_hash", "")),
            isoflop_forecast_id=isoflop_forecast_id or f"finetune-{forecast_suffix}",
            f2_independent_eval_digest=canonical["f2_independent_eval_digest"],
            f6_assurance_verdict=self.f6_assurance_verdict,
            weights_sha256=canonical["adapter_sha256"],
            external_replication_count=canonical["external_replication_count"],
            evidence_metrics=dict(canonical["ood_metrics"]),
            f6_decision_digest=canonical["f6_decision_digest"],
            shard_report_digest=shard_report_digest,
            mup_evidence_digest=mup_evidence_digest,
            tokenizer_digest=canonical["tokenizer_digest"],
            algorithm_card_digest=canonical.get("algorithm_card_digest"),
            algorithm_id=canonical.get("algorithm_id"),
            derived_epistemic_state=canonical.get("derived_epistemic_state"),
            epistemic_derivation_digest=canonical.get("epistemic_derivation_digest"),
            expressivity_class=resolved_expressivity,
            architecture_family=architecture_family,
            uses_external_tools=uses_external_tools,
            uses_external_memory=uses_external_memory,
            uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
            external_capabilities=tuple(external_capabilities),
            arch_g1_digest=arch_g1_digest,
            permutation_composition_status=resolved_perm_status,
            permutation_composition_digest=resolved_perm_digest,
            negative_boundary_digest=negative_boundary_digest,
            generalization_hypothesis_digest=resolved_gen_digest,
            generalization_gate_passed=resolved_gen_passed,
            training_data_provenance_digest=resolved_prov_digest,
            versioned_data_card_digest=resolved_card_digest,
            global_agi_validated=bool(self.global_agi_validated),
        )


def verify_finetuning_promotion_eligibility(
    bundle: FineTuningPromotionBundle,
    *,
    expected_base_model_digest: str | None = None,
    expected_tokenizer_digest: str | None = None,
    expected_adapter_sha256: str | None = None,
    f1_finetune_dataset_manifest: FineTuningDatasetManifestF1 | None = None,
    adapter_artifact: FineTuningAdapterArtifact | None = None,
    f2_verdict: BatteryVerdict | None = None,
    f6_decision: ValidationGateDecision | None = None,
    requested_global_agi_claim: bool = False,
    min_external_replications: int = DEFAULT_MIN_BLIND_REPLICATIONS,
    expected_algorithm_card_digest: str | None = None,
    expected_algorithm_id: str | None = None,
    expected_derived_epistemic_state: str | None = None,
    expected_epistemic_derivation_digest: str | None = None,
    expected_generalization_hypothesis_digest: str | None = None,
    generalization_gate_report: GeneralizationGateReport | None = None,
    expected_training_data_provenance_digest: str | None = None,
    expected_versioned_data_card_digest: str | None = None,
    now: int | None = None,
) -> PretrainingPromotionDecision:
    """Verifica em modo fail-closed a elegibilidade de promoção de adaptador SFT/QLoRA/DPO."""
    effective_now = int(time.time()) if now is None else now
    if (
        isinstance(min_external_replications, bool)
        or not isinstance(min_external_replications, int)
        or min_external_replications < 1
    ):
        min_external_replications = DEFAULT_MIN_BLIND_REPLICATIONS

    def _make_decision(
        *,
        eligible: bool,
        status: AssuranceGateStatus,
        bundle_digest: str,
        adapter_hex: str,
        replication_count: int,
        reasons: Sequence[str],
    ) -> PretrainingPromotionDecision:
        dedup_reasons = tuple(dict.fromkeys(reasons))
        payload = {
            "adapter_sha256": adapter_hex,
            "bundle_digest": bundle_digest,
            "eligible": eligible,
            "evaluated_at": effective_now,
            "external_replication_count": replication_count,
            "gate_version": FINETUNING_PROMOTION_GATE_VERSION,
            "global_agi_validated": False,
            "reasons": list(dedup_reasons),
            "status": status.value,
        }
        return PretrainingPromotionDecision(
            eligible=eligible,
            status=status,
            global_agi_validated=False,
            bundle_digest=bundle_digest,
            weights_sha256=adapter_hex,
            external_replication_count=replication_count,
            reasons=dedup_reasons,
            decision_digest=_sha256_domain(FINETUNING_PROMOTION_DECISION_DOMAIN, payload),
            evaluated_at=effective_now,
            gate_version=FINETUNING_PROMOTION_GATE_VERSION,
        )

    if not isinstance(bundle, FineTuningPromotionBundle):
        return _make_decision(
            eligible=False,
            status=AssuranceGateStatus.FAILED,
            bundle_digest="0" * 64,
            adapter_hex="0" * 64,
            replication_count=0,
            reasons=("invalid_finetuning_promotion_bundle",),
        )

    reasons: list[str] = []
    bundle_digest = bundle.compute_digest()

    if not isinstance(bundle.method, FineTuningMethod):
        reasons.append("invalid_finetuning_method")

    if not isinstance(bundle.base_model_id, str) or not bundle.base_model_id.strip():
        reasons.append("missing_base_model_id")

    base_digest = _normalize_sha256_hex(bundle.base_model_digest)
    if base_digest is None:
        reasons.append("invalid_or_missing_base_model_digest")

    tokenizer_digest = _normalize_sha256_hex(bundle.tokenizer_digest)
    if tokenizer_digest is None:
        reasons.append("invalid_or_missing_tokenizer_digest")

    f1_dataset_digest = _normalize_sha256_hex(bundle.f1_dataset_digest)
    if f1_dataset_digest is None:
        reasons.append("invalid_or_missing_f1_dataset_digest")

    adapter_hex = _normalize_sha256_hex(bundle.adapter_sha256)
    if adapter_hex is None:
        reasons.append("invalid_or_missing_adapter_weights_sha256")

    f2_digest = _normalize_sha256_hex(bundle.f2_independent_eval_digest)
    if f2_digest is None:
        reasons.append("missing_or_invalid_f2_independent_eval_digest")

    f6_approved = bundle.f6_assurance_verdict is AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    if not f6_approved:
        reasons.append("missing_ood_f6_evidence")
        reasons.append("f6_assurance_verdict_not_approved")

    reasons.extend(
        _validate_aaca_bundle_fields(
            algorithm_card_digest=bundle.algorithm_card_digest,
            algorithm_id=bundle.algorithm_id,
            derived_epistemic_state=bundle.derived_epistemic_state,
            epistemic_derivation_digest=bundle.epistemic_derivation_digest,
            expected_algorithm_card_digest=expected_algorithm_card_digest,
            expected_algorithm_id=expected_algorithm_id,
            expected_derived_epistemic_state=expected_derived_epistemic_state,
            expected_epistemic_derivation_digest=expected_epistemic_derivation_digest,
        )
    )

    # Validação GEN-G1..G3: hipótese de generalização pré-registrada e aprovação do gate.
    gen_hyp_digest = _normalize_sha256_hex(bundle.generalization_hypothesis_digest)
    if gen_hyp_digest is None:
        reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
    elif expected_generalization_hypothesis_digest is not None:
        expected_gen_digest = _normalize_sha256_hex(expected_generalization_hypothesis_digest)
        if expected_gen_digest is None or not hmac.compare_digest(
            gen_hyp_digest, expected_gen_digest
        ):
            reasons.append(REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH)

    if bundle.generalization_gate_passed is not True:
        reasons.append(REASON_GENERALIZATION_GATE_REJECTED)

    if generalization_gate_report is not None:
        if not isinstance(generalization_gate_report, GeneralizationGateReport):
            reasons.append(REASON_GENERALIZATION_GATE_REJECTED)
        else:
            if (
                not generalization_gate_report.gen_g1_hypothesis_preregistered
                or generalization_gate_report.hypothesis_digest is None
            ):
                reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
            else:
                report_gen_digest = _normalize_sha256_hex(
                    generalization_gate_report.hypothesis_digest
                )
                if report_gen_digest is None:
                    reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
                elif gen_hyp_digest is not None and not hmac.compare_digest(
                    report_gen_digest, gen_hyp_digest
                ):
                    reasons.append(REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH)
            if (
                not generalization_gate_report.promotion_allowed
                or not generalization_gate_report.gen_g2_grokking_verified
                or not generalization_gate_report.gen_g3_ood_evidence_compliant
            ):
                reasons.append(REASON_GENERALIZATION_GATE_REJECTED)
                reasons.extend(generalization_gate_report.reasons)

    # Validação DATA-G1..G3 (EU AI Act Art. 53): digests canônicos de proveniência GPAI e VersionedDataCard.
    prov_digest = _normalize_sha256_hex(bundle.training_data_provenance_digest)
    if prov_digest is None:
        reasons.append(REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION)
    elif expected_training_data_provenance_digest is not None:
        expected_prov_digest = _normalize_sha256_hex(expected_training_data_provenance_digest)
        if expected_prov_digest is None or not hmac.compare_digest(
            prov_digest, expected_prov_digest
        ):
            reasons.append(REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH)

    card_digest = _normalize_sha256_hex(bundle.versioned_data_card_digest)
    if card_digest is None:
        reasons.append(REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION)
    elif expected_versioned_data_card_digest is not None:
        expected_card_digest = _normalize_sha256_hex(expected_versioned_data_card_digest)
        if expected_card_digest is None or not hmac.compare_digest(
            card_digest, expected_card_digest
        ):
            reasons.append(REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH)

    if (
        isinstance(bundle.external_replication_count, bool)
        or not isinstance(bundle.external_replication_count, int)
        or bundle.external_replication_count < 0
    ):
        replication_count = 0
        reasons.append("invalid_external_replication_count")
    else:
        replication_count = bundle.external_replication_count
        if replication_count < min_external_replications:
            reasons.append("insufficient_external_replications")

    # Contaminação > 0% bloqueia promoção fail-closed
    raw_contam = bundle.eval_contamination_rate_pct
    if (
        isinstance(raw_contam, bool)
        or not isinstance(raw_contam, (int, float))
        or not math.isfinite(float(raw_contam))
        or float(raw_contam) < 0.0
    ):
        reasons.append("invalid_eval_contamination_rate_pct")
    elif float(raw_contam) > 0.0:
        reasons.append("finetuning_eval_contamination_detected")

    # Evidência OOD F6 obrigatória (proíbe promoção apenas por cross-entropy loss)
    if not isinstance(bundle.ood_metrics, Mapping) or not bundle.ood_metrics:
        reasons.append("missing_ood_f6_evidence")
    else:
        metric_keys: set[str] = set()
        valid_ood_score = False
        for raw_key, raw_val in bundle.ood_metrics.items():
            if not isinstance(raw_key, str) or not raw_key.strip():
                reasons.append("invalid_ood_metrics")
                continue
            if (
                isinstance(raw_val, bool)
                or not isinstance(raw_val, (int, float))
                or not math.isfinite(float(raw_val))
            ):
                reasons.append("invalid_ood_metrics")
                continue
            key_lower = raw_key.strip().lower()
            metric_keys.add(key_lower)
            if key_lower == "ood_score" and 0.0 <= float(raw_val) <= 1.0:
                valid_ood_score = True
        if metric_keys and metric_keys.issubset(PRETRAINING_ONLY_METRIC_KEYS):
            reasons.append("pretraining_only_metrics_rejected")
            reasons.append("missing_ood_f6_evidence")
        elif not valid_ood_score:
            reasons.append("missing_ood_f6_evidence")

    if bundle.global_agi_validated or requested_global_agi_claim:
        reasons.append("global_agi_validated_locked_false")

    # Verificações cruzadas contra o pin base e artefatos
    if expected_base_model_digest is not None:
        norm_expected_base = _normalize_sha256_hex(expected_base_model_digest)
        if norm_expected_base is None or base_digest is None:
            reasons.append("base_model_digest_mismatch")
        elif not hmac.compare_digest(norm_expected_base, base_digest):
            reasons.append("base_model_digest_mismatch")

    if expected_tokenizer_digest is not None:
        norm_expected_tok = _normalize_sha256_hex(expected_tokenizer_digest)
        if norm_expected_tok is None or tokenizer_digest is None:
            reasons.append("tokenizer_digest_mismatch")
        elif not hmac.compare_digest(norm_expected_tok, tokenizer_digest):
            reasons.append("tokenizer_digest_mismatch")

    if expected_adapter_sha256 is not None:
        norm_expected_adapter = _normalize_sha256_hex(expected_adapter_sha256)
        if norm_expected_adapter is None or adapter_hex is None:
            reasons.append("adapter_weights_sha256_mismatch")
        elif not hmac.compare_digest(norm_expected_adapter, adapter_hex):
            reasons.append("adapter_weights_sha256_mismatch")

    if f1_finetune_dataset_manifest is not None:
        if not isinstance(f1_finetune_dataset_manifest, FineTuningDatasetManifestF1):
            reasons.append("invalid_f1_finetune_dataset_manifest")
        else:
            try:
                manifest_canonical = f1_finetune_dataset_manifest.to_canonical_dict()
                manifest_digest = f1_finetune_dataset_manifest.canonical_digest()
            except ExperimentContractError as exc:
                reasons.append(exc.reason or "invalid_f1_finetune_dataset_manifest")
                if exc.reason == "missing_training_data_provenance":
                    reasons.append(REASON_MISSING_TRAINING_DATA_PROVENANCE_FOR_PROMOTION)
                elif exc.reason == "missing_versioned_data_card":
                    reasons.append(REASON_MISSING_VERSIONED_DATA_CARD_FOR_PROMOTION)
            else:
                if f1_dataset_digest is None or not hmac.compare_digest(
                    manifest_digest, f1_dataset_digest
                ):
                    reasons.append("f1_dataset_digest_mismatch")
                manifest_tok = _normalize_sha256_hex(f1_finetune_dataset_manifest.tokenizer_digest)
                if (
                    manifest_tok is None
                    or tokenizer_digest is None
                    or not hmac.compare_digest(manifest_tok, tokenizer_digest)
                ):
                    reasons.append("tokenizer_digest_mismatch")
                if f1_finetune_dataset_manifest.method != bundle.method:
                    reasons.append("finetuning_method_mismatch")
                if f1_finetune_dataset_manifest.generalization_hypothesis is None:
                    reasons.append(REASON_MISSING_GENERALIZATION_HYPOTHESIS_FOR_PROMOTION)
                else:
                    try:
                        f1_finetune_dataset_manifest.generalization_hypothesis.validate()
                        f1_hyp_digest = f1_finetune_dataset_manifest.generalization_hypothesis.canonical_digest()
                    except ExperimentContractError as exc:
                        reasons.append(exc.reason or REASON_GENERALIZATION_GATE_REJECTED)
                    else:
                        if gen_hyp_digest is not None and not hmac.compare_digest(
                            f1_hyp_digest, gen_hyp_digest
                        ):
                            reasons.append(REASON_GENERALIZATION_HYPOTHESIS_DIGEST_MISMATCH)
                manifest_prov_digest = _normalize_sha256_hex(
                    manifest_canonical.get("training_data_provenance_digest")
                )
                manifest_card_digest = _normalize_sha256_hex(
                    manifest_canonical.get("versioned_data_card_digest")
                )
                if (
                    prov_digest is not None
                    and manifest_prov_digest is not None
                    and not hmac.compare_digest(prov_digest, manifest_prov_digest)
                ):
                    reasons.append(REASON_TRAINING_DATA_PROVENANCE_DIGEST_MISMATCH)
                if (
                    card_digest is not None
                    and manifest_card_digest is not None
                    and not hmac.compare_digest(card_digest, manifest_card_digest)
                ):
                    reasons.append(REASON_VERSIONED_DATA_CARD_DIGEST_MISMATCH)

    if adapter_artifact is not None:
        if not isinstance(adapter_artifact, FineTuningAdapterArtifact):
            reasons.append("invalid_finetuning_adapter_artifact")
        else:
            try:
                adapter_artifact.to_canonical_dict()
            except ExperimentContractError as exc:
                reasons.append(exc.reason or "invalid_finetuning_adapter_artifact")
            else:
                art_base = _normalize_sha256_hex(adapter_artifact.base_model_digest)
                if (
                    art_base is None
                    or base_digest is None
                    or not hmac.compare_digest(art_base, base_digest)
                ):
                    reasons.append("base_model_digest_mismatch")
                art_tok = _normalize_sha256_hex(adapter_artifact.tokenizer_digest)
                if (
                    art_tok is None
                    or tokenizer_digest is None
                    or not hmac.compare_digest(art_tok, tokenizer_digest)
                ):
                    reasons.append("tokenizer_digest_mismatch")
                art_f1 = _normalize_sha256_hex(adapter_artifact.f1_dataset_digest)
                if (
                    art_f1 is None
                    or f1_dataset_digest is None
                    or not hmac.compare_digest(art_f1, f1_dataset_digest)
                ):
                    reasons.append("f1_dataset_digest_mismatch")
                art_sha = _normalize_sha256_hex(adapter_artifact.adapter_sha256)
                if (
                    art_sha is None
                    or adapter_hex is None
                    or not hmac.compare_digest(art_sha, adapter_hex)
                ):
                    reasons.append("adapter_weights_sha256_mismatch")
                if adapter_artifact.method != bundle.method:
                    reasons.append("finetuning_method_mismatch")

    if f2_verdict is not None:
        if not isinstance(f2_verdict, BatteryVerdict):
            reasons.append("invalid_f2_verdict")
        else:
            if f2_verdict.status is not ProtocolVerdictStatus.PASSED:
                reasons.append("f2_verdict_not_passed")
            if (
                not f2_verdict.contamination_audit.clean
                or not f2_verdict.contamination_audit.disjoint_splits
                or f2_verdict.contamination_audit.violations
            ):
                reasons.append("f2_verdict_contaminated")
            if not verify_exact_digest(
                f2_verdict.measurement.digest(),
                f2_digest,
                field_name="f2_independent_eval_digest",
            ).passed:
                reasons.append("f2_independent_eval_digest_mismatch")

    if f6_decision is not None:
        if not isinstance(f6_decision, ValidationGateDecision):
            reasons.append("invalid_f6_decision")
        else:
            if (
                f6_decision.status is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
                or not f6_decision.protocol_assurance_passed
            ):
                reasons.append("f6_decision_not_approved")
            if f6_decision.global_agi_validated:
                reasons.append("f6_decision_invalid_global_agi_claim")
            if len(f6_decision.verified_blind_replications) < min_external_replications:
                reasons.append("f6_decision_insufficient_blind_replications")
            if (
                bundle.f6_decision_digest is not None
                and not verify_exact_digest(
                    f6_decision.decision_digest,
                    bundle.f6_decision_digest,
                    field_name="f6_decision_digest",
                ).passed
            ):
                reasons.append("f6_decision_digest_mismatch")

    if reasons:
        only_replication_missing = set(reasons) == {"insufficient_external_replications"}
        return _make_decision(
            eligible=False,
            status=(
                AssuranceGateStatus.NOT_DEMONSTRATED
                if only_replication_missing
                else AssuranceGateStatus.FAILED
            ),
            bundle_digest=bundle_digest,
            adapter_hex=adapter_hex or ("0" * 64),
            replication_count=replication_count,
            reasons=reasons,
        )

    return _make_decision(
        eligible=True,
        status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
        bundle_digest=bundle_digest,
        adapter_hex=adapter_hex or ("0" * 64),
        replication_count=replication_count,
        reasons=("finetuning_promotion_eligible_in_protocol_scope_global_agi_false",),
    )

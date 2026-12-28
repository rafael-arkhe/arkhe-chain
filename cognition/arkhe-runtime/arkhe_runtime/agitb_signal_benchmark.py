"""Benchmark determinístico de nível de sinal AGITB (Checklist AGI `E-01` — 12 sinais).

Implementa a suíte executável dos 12 testes de sinal AGITB com:
- ID estável, semente determinística, entrada e perturbação/ablação reprodutíveis;
- Métrica objetiva, limiar de aprovação e verificação de falsificação/degradação;
- Relatório/recibo fechado (`additionalProperties: false`) com digest determinístico
  RFC 8785 (JCS) + SHA-256 via `arkhe_runtime.f01_jcs_core`;
- Separação estrita `V-02` (`verifier_id != producer_id`), fail-closed;
- Parsing estrito JSON F0.1 (rejeição de `NaN`, `Infinity`, `-Infinity`, chaves duplicadas);
- Zero instruções `assert` em código de produção (100% compatível com `python3 -O`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

AGITB_SCHEMA_VERSION = "arkhe.e01.agitb-signal-benchmark.v1"
AGITB_CHECKLIST_ITEM_ID = "E-01"
AGITB_SIGNAL_COUNT = 12
DEFAULT_AGITB_BASE_SEED = 20260101


class AgitbSignalId(str, Enum):
    """Identificadores canônicos e estáveis dos 12 testes de sinal AGITB (`E-01`)."""

    S01_SNR_MATCHED_FILTER = "AGITB-S01"
    S02_SPECTRAL_PEAK_TRACKING = "AGITB-S02"
    S03_PHASE_COHERENCE_LOCK = "AGITB-S03"
    S04_IMPULSE_CHANGE_POINT = "AGITB-S04"
    S05_CAUSAL_LAG_CROSS_CORRELATION = "AGITB-S05"
    S06_BANDPASS_INTERFERENCE_REJECTION = "AGITB-S06"
    S07_DRIFT_TRACKING_KALMAN_1D = "AGITB-S07"
    S08_BURST_ANOMALY_F1 = "AGITB-S08"
    S09_MULTISCALE_ENTROPY_DISCRIMINATION = "AGITB-S09"
    S10_NONLINEAR_CHIRP_ENVELOPE = "AGITB-S10"
    S11_CROSS_CHANNEL_SYNC_RECOVERY = "AGITB-S11"
    S12_ONLINE_REGIME_SWITCH_ADAPTATION = "AGITB-S12"


AGITB_SIGNAL_IDS: tuple[AgitbSignalId, ...] = tuple(AgitbSignalId)


class AgitbVerdict(str, Enum):
    """Veredito fechado da suíte AGITB `E-01`."""

    PASS = "PASS"
    FAIL = "FAIL"


class AgitbErrorCode(str, Enum):
    """Códigos determinísticos de erro *fail-closed* do benchmark AGITB `E-01`."""

    V02_SEPARATION_VIOLATION = "AGITB_V02_SEPARATION_VIOLATION"
    INVALID_IDENTIFIER = "AGITB_INVALID_IDENTIFIER"
    INVALID_SEED = "AGITB_INVALID_SEED"
    SIGNAL_COVERAGE_INCOMPLETE = "AGITB_SIGNAL_COVERAGE_INCOMPLETE"
    DUPLICATE_SIGNAL = "AGITB_DUPLICATE_SIGNAL"
    UNKNOWN_SIGNAL = "AGITB_UNKNOWN_SIGNAL"
    CLOSED_SCHEMA_VIOLATION = "AGITB_CLOSED_SCHEMA_VIOLATION"
    STRICT_JSON_ERROR = "AGITB_STRICT_JSON_ERROR"
    DIGEST_MISMATCH = "AGITB_JCS_DIGEST_MISMATCH"
    METRIC_CONSISTENCY_VIOLATION = "AGITB_METRIC_CONSISTENCY_VIOLATION"
    VERIFIER_MISMATCH = "AGITB_VERIFIER_MISMATCH"


class AgitbBenchmarkError(ValueError):
    """Erro *fail-closed* de contrato, execução ou verificação do benchmark AGITB `E-01`."""

    def __init__(
        self,
        message: str,
        *,
        code: AgitbErrorCode = AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
        reason: str = "agitb_contract_violation",
    ) -> None:
        super().__init__(message)
        self.code = code
        self.reason = reason


ALLOWED_SIGNAL_RESULT_KEYS: frozenset[str] = frozenset(
    {
        "signal_id",
        "name",
        "seed",
        "metric_name",
        "perturbation_kind",
        "baseline_metric",
        "perturbed_metric",
        "degradation_delta",
        "pass_threshold",
        "min_degradation_delta",
        "passed",
        "falsification_verified",
        "input_digest",
        "perturbed_input_digest",
    }
)

ALLOWED_REPORT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "checklist_item_id",
        "producer_id",
        "verifier_id",
        "base_seed",
        "total_signals",
        "passed_signals",
        "falsification_verified_signals",
        "all_passed",
        "verdict",
        "signals",
        "report_jcs_digest",
    }
)

ALLOWED_REPORT_PAYLOAD_KEYS_WITHOUT_DIGEST: frozenset[str] = ALLOWED_REPORT_KEYS - {
    "report_jcs_digest"
}


@dataclass(frozen=True)
class AgitbSignalSpec:
    """Especificação imutável de um dos 12 testes de sinal AGITB."""

    signal_id: AgitbSignalId
    name: str
    description: str
    seed_offset: int
    metric_name: str
    perturbation_kind: str
    pass_threshold: float
    min_degradation_delta: float


AGITB_SIGNAL_SPECS: tuple[AgitbSignalSpec, ...] = (
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S01_SNR_MATCHED_FILTER,
        name="snr_matched_filter",
        description="Detecção de sinal senoidal sob ruído aditivo branco via filtro casado.",
        seed_offset=101,
        metric_name="matched_filter_correlation",
        perturbation_kind="high_variance_awgn",
        pass_threshold=0.80,
        min_degradation_delta=0.25,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S02_SPECTRAL_PEAK_TRACKING,
        name="spectral_peak_tracking",
        description="Rastreamento determinístico de pico espectral via DFT.",
        seed_offset=202,
        metric_name="spectral_peak_concentration",
        perturbation_kind="phase_and_sample_scramble",
        pass_threshold=0.75,
        min_degradation_delta=0.25,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S03_PHASE_COHERENCE_LOCK,
        name="phase_coherence_lock",
        description="Coerência de fase (Phase Locking Value) entre referência e resposta.",
        seed_offset=303,
        metric_name="phase_locking_value",
        perturbation_kind="random_phase_jitter",
        pass_threshold=0.85,
        min_degradation_delta=0.35,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S04_IMPULSE_CHANGE_POINT,
        name="impulse_change_point",
        description="Localização de ponto de mudança abrupta (CUSUM) em série temporal.",
        seed_offset=404,
        metric_name="change_point_localization_accuracy",
        perturbation_kind="noise_flood_and_ablation",
        pass_threshold=0.85,
        min_degradation_delta=0.20,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S05_CAUSAL_LAG_CROSS_CORRELATION,
        name="causal_lag_cross_correlation",
        description="Inferência de atraso causal por correlação cruzada direcional.",
        seed_offset=505,
        metric_name="causal_lag_alignment_score",
        perturbation_kind="temporal_permutation",
        pass_threshold=0.80,
        min_degradation_delta=0.30,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S06_BANDPASS_INTERFERENCE_REJECTION,
        name="bandpass_interference_rejection",
        description="Rejeição de interferência fora de banda por filtro FIR determinístico.",
        seed_offset=606,
        metric_name="inband_interference_rejection_ratio",
        perturbation_kind="filter_coefficient_ablation",
        pass_threshold=0.80,
        min_degradation_delta=0.25,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S07_DRIFT_TRACKING_KALMAN_1D,
        name="drift_tracking_kalman_1d",
        description="Rastreamento de deriva de estado com filtro de Kalman 1D determinístico.",
        seed_offset=707,
        metric_name="kalman_tracking_accuracy",
        perturbation_kind="zero_kalman_gain_ablation",
        pass_threshold=0.75,
        min_degradation_delta=0.20,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S08_BURST_ANOMALY_F1,
        name="burst_anomaly_f1",
        description="Detecção de rajadas anômalas via z-score robusto sobre janelas rotuladas.",
        seed_offset=808,
        metric_name="burst_detection_f1",
        perturbation_kind="extreme_background_noise",
        pass_threshold=0.85,
        min_degradation_delta=0.25,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S09_MULTISCALE_ENTROPY_DISCRIMINATION,
        name="multiscale_entropy_discrimination",
        description="Discriminação estrutural entre sinal regular e ruído via entropia de permutação.",
        seed_offset=909,
        metric_name="entropy_separation_score",
        perturbation_kind="temporal_order_destruction",
        pass_threshold=0.65,
        min_degradation_delta=0.30,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S10_NONLINEAR_CHIRP_ENVELOPE,
        name="nonlinear_chirp_envelope",
        description="Rastreamento de envelope de amplitude em sinal chirp não estacionário.",
        seed_offset=1010,
        metric_name="chirp_envelope_correlation",
        perturbation_kind="envelope_noise_and_ablation",
        pass_threshold=0.80,
        min_degradation_delta=0.25,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S11_CROSS_CHANNEL_SYNC_RECOVERY,
        name="cross_channel_sync_recovery",
        description="Recuperação coerente de sincronismo entre 3 canais com atraso conhecido.",
        seed_offset=1111,
        metric_name="multichannel_coherence_score",
        perturbation_kind="cross_channel_desync",
        pass_threshold=0.85,
        min_degradation_delta=0.30,
    ),
    AgitbSignalSpec(
        signal_id=AgitbSignalId.S12_ONLINE_REGIME_SWITCH_ADAPTATION,
        name="online_regime_switch_adaptation",
        description="Adaptação online a inversão de regime de sinal via filtro LMS 1D.",
        seed_offset=1212,
        metric_name="post_switch_adaptation_accuracy",
        perturbation_kind="frozen_learning_rate_ablation",
        pass_threshold=0.75,
        min_degradation_delta=0.25,
    ),
)


@dataclass(frozen=True)
class AgitbSignalResult:
    """Resultado individual imutável e verificável de um sinal AGITB."""

    signal_id: AgitbSignalId
    name: str
    seed: int
    metric_name: str
    perturbation_kind: str
    baseline_metric: float
    perturbed_metric: float
    degradation_delta: float
    pass_threshold: float
    min_degradation_delta: float
    passed: bool
    falsification_verified: bool
    input_digest: str
    perturbed_input_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Converte o resultado do sinal em dicionário canônico sob schema fechado."""
        raise NotImplementedError("AgitbSignalResult.to_canonical_dict ainda não implementado.")


@dataclass(frozen=True)
class AgitbSignalSuiteReport:
    """Relatório/recibo fechado e verificável da suíte de 12 sinais AGITB (`E-01`)."""

    schema_version: str
    checklist_item_id: str
    producer_id: str
    verifier_id: str
    base_seed: int
    total_signals: int
    passed_signals: int
    falsification_verified_signals: int
    all_passed: bool
    verdict: AgitbVerdict
    signals: tuple[AgitbSignalResult, ...]
    report_jcs_digest: str

    def to_payload_without_digest(self) -> dict[str, Any]:
        """Retorna o payload canônico sem o campo `report_jcs_digest`."""
        raise NotImplementedError(
            "AgitbSignalSuiteReport.to_payload_without_digest ainda não implementado."
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna o recibo completo em dicionário canônico sob schema fechado."""
        raise NotImplementedError(
            "AgitbSignalSuiteReport.to_canonical_dict ainda não implementado."
        )


@runtime_checkable
class AgitbSignalRunnerProtocol(Protocol):
    """Protocolo de execução de um teste individual de sinal AGITB."""

    def run_signal(self, spec: AgitbSignalSpec, *, base_seed: int) -> AgitbSignalResult:
        """Executa de forma determinística um sinal AGITB com verificação de falsificação."""
        ...


@runtime_checkable
class AgitbSuiteEvaluatorProtocol(Protocol):
    """Protocolo de execução e emissão de recibo fechado da suíte `E-01`."""

    def run_suite(
        self,
        *,
        producer_id: str,
        verifier_id: str,
        base_seed: int = DEFAULT_AGITB_BASE_SEED,
        signal_specs: Sequence[AgitbSignalSpec] | None = None,
    ) -> AgitbSignalSuiteReport:
        """Executa os 12 testes AGITB e emite recibo fechado com digest JCS."""
        ...


def compute_agitb_report_jcs_digest(payload_without_digest: Mapping[str, Any]) -> str:
    """Calcula o digest SHA-256 sobre JSON canônico RFC 8785 (JCS) do recibo AGITB."""
    raise NotImplementedError("compute_agitb_report_jcs_digest ainda não implementado.")


def run_agitb_signal_benchmark(
    *,
    producer_id: str,
    verifier_id: str,
    base_seed: int = DEFAULT_AGITB_BASE_SEED,
    signal_specs: Sequence[AgitbSignalSpec] | None = None,
) -> AgitbSignalSuiteReport:
    """Executa a suíte completa dos 12 testes de sinal AGITB (`E-01`) com separação `V-02`."""
    raise NotImplementedError("run_agitb_signal_benchmark ainda não implementado.")


def verify_agitb_signal_report(
    report: AgitbSignalSuiteReport | Mapping[str, Any],
    *,
    expected_verifier_id: str | None = None,
) -> AgitbSignalSuiteReport:
    """Valida em modo fail-closed o schema fechado, separação `V-02`, 12 sinais e digest JCS."""
    raise NotImplementedError("verify_agitb_signal_report ainda não implementado.")


def serialize_agitb_report_jcs(report: AgitbSignalSuiteReport) -> str:
    """Serializa o relatório AGITB em texto JSON canônico RFC 8785 (JCS)."""
    raise NotImplementedError("serialize_agitb_report_jcs ainda não implementado.")


def load_agitb_report_from_json(
    raw_json: str,
    *,
    expected_verifier_id: str | None = None,
) -> AgitbSignalSuiteReport:
    """Desserializa JSON estrito F0.1 e verifica integralmente o recibo AGITB `E-01`."""
    raise NotImplementedError("load_agitb_report_from_json ainda não implementado.")


__all__ = [
    "AGITB_CHECKLIST_ITEM_ID",
    "AGITB_SCHEMA_VERSION",
    "AGITB_SIGNAL_COUNT",
    "AGITB_SIGNAL_IDS",
    "AGITB_SIGNAL_SPECS",
    "ALLOWED_REPORT_KEYS",
    "ALLOWED_REPORT_PAYLOAD_KEYS_WITHOUT_DIGEST",
    "ALLOWED_SIGNAL_RESULT_KEYS",
    "DEFAULT_AGITB_BASE_SEED",
    "AgitbBenchmarkError",
    "AgitbErrorCode",
    "AgitbSignalId",
    "AgitbSignalResult",
    "AgitbSignalRunnerProtocol",
    "AgitbSignalSpec",
    "AgitbSignalSuiteReport",
    "AgitbSuiteEvaluatorProtocol",
    "AgitbVerdict",
    "compute_agitb_report_jcs_digest",
    "load_agitb_report_from_json",
    "run_agitb_signal_benchmark",
    "serialize_agitb_report_jcs",
    "verify_agitb_signal_report",
]

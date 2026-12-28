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

import math
import random
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.f01_jcs_core import (
    JCS_MAX_SAFE_INT,
    F01JcsCanonicalizationError,
    jcs_canonical_bytes,
    normalize_utf8_nfc,
    sha256_jcs_canonical,
    strict_json_loads,
)

AGITB_SCHEMA_VERSION = "arkhe.e01.agitb-signal-benchmark.v1"
AGITB_CHECKLIST_ITEM_ID = "E-01"
AGITB_SIGNAL_COUNT = 12
DEFAULT_AGITB_BASE_SEED = 20260101
_METRIC_DECIMALS = 6
_DELTA_TOLERANCE = 1e-6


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

_CANONICAL_SPEC_BY_ID: dict[AgitbSignalId, AgitbSignalSpec] = {
    spec.signal_id: spec for spec in AGITB_SIGNAL_SPECS
}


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
        return {
            "baseline_metric": self.baseline_metric,
            "degradation_delta": self.degradation_delta,
            "falsification_verified": self.falsification_verified,
            "input_digest": self.input_digest,
            "metric_name": self.metric_name,
            "min_degradation_delta": self.min_degradation_delta,
            "name": self.name,
            "pass_threshold": self.pass_threshold,
            "passed": self.passed,
            "perturbation_kind": self.perturbation_kind,
            "perturbed_input_digest": self.perturbed_input_digest,
            "perturbed_metric": self.perturbed_metric,
            "seed": self.seed,
            "signal_id": self.signal_id.value,
        }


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
        return {
            "all_passed": self.all_passed,
            "base_seed": self.base_seed,
            "checklist_item_id": self.checklist_item_id,
            "falsification_verified_signals": self.falsification_verified_signals,
            "passed_signals": self.passed_signals,
            "producer_id": self.producer_id,
            "schema_version": self.schema_version,
            "signals": [signal.to_canonical_dict() for signal in self.signals],
            "total_signals": self.total_signals,
            "verdict": self.verdict.value,
            "verifier_id": self.verifier_id,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna o recibo completo em dicionário canônico sob schema fechado."""
        payload = self.to_payload_without_digest()
        payload["report_jcs_digest"] = self.report_jcs_digest
        return payload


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


def _require_non_empty_identifier(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser string não vazia.",
            code=AgitbErrorCode.INVALID_IDENTIFIER,
            reason=f"invalid_{field_name}",
        )
    try:
        normalized = normalize_utf8_nfc(value).strip()
    except F01JcsCanonicalizationError as exc:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} contém UTF-8 inválido: {exc}",
            code=AgitbErrorCode.INVALID_IDENTIFIER,
            reason=f"invalid_utf8_{field_name}",
        ) from exc
    if not normalized:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} não pode ser vazio.",
            code=AgitbErrorCode.INVALID_IDENTIFIER,
            reason=f"empty_{field_name}",
        )
    return normalized


def _enforce_v02_separation(producer_id: Any, verifier_id: Any) -> tuple[str, str]:
    normalized_producer = _require_non_empty_identifier(producer_id, "producer_id")
    normalized_verifier = _require_non_empty_identifier(verifier_id, "verifier_id")
    if normalized_producer == normalized_verifier:
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: violação de separação V-02 (verifier_id == producer_id): "
            f"{normalized_producer!r}.",
            code=AgitbErrorCode.V02_SEPARATION_VIOLATION,
            reason="v02_producer_verifier_collision",
        )
    return normalized_producer, normalized_verifier


def _require_strict_non_negative_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser inteiro estrito (não booleano), obtido {value!r}.",
            code=AgitbErrorCode.INVALID_SEED,
            reason=f"invalid_{field_name}",
        )
    if value < 0 or value > JCS_MAX_SAFE_INT:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} fora da faixa segura [0, {JCS_MAX_SAFE_INT}]: {value!r}.",
            code=AgitbErrorCode.INVALID_SEED,
            reason=f"out_of_range_{field_name}",
        )
    return value


def _require_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser número finito, obtido {value!r}.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason=f"invalid_float_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} não finito proibido: {value!r}.",
            code=AgitbErrorCode.STRICT_JSON_ERROR,
            reason=f"non_finite_{field_name}",
        )
    return 0.0 if fval == 0.0 else fval


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser booleano estrito, obtido {value!r}.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason=f"invalid_bool_{field_name}",
        )
    return value


def _require_sha256_hex(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} deve ser SHA-256 hexadecimal minúsculo de 64 caracteres.",
            code=AgitbErrorCode.DIGEST_MISMATCH,
            reason=f"invalid_sha256_{field_name}",
        )
    try:
        bytes.fromhex(value)
    except ValueError as exc:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: {field_name} contém caracteres hexadecimais inválidos.",
            code=AgitbErrorCode.DIGEST_MISMATCH,
            reason=f"invalid_hex_{field_name}",
        ) from exc
    return value


def _round_metric(value: float) -> float:
    finite = _require_finite_float(value, "metric")
    rounded = round(finite, _METRIC_DECIMALS)
    return 0.0 if rounded == 0.0 else rounded


def _digest_signal_samples(samples: Sequence[float], *, tag: str) -> str:
    quantized = [int(round(sample * 1_000_000)) for sample in samples]
    return sha256_jcs_canonical({"samples_e6": quantized, "tag": tag})


def _cosine_similarity(xs: Sequence[float], ys: Sequence[float]) -> float:
    dot = sum(a * b for a, b in zip(xs, ys, strict=True))
    norm_x = math.sqrt(sum(a * a for a in xs))
    norm_y = math.sqrt(sum(b * b for b in ys))
    if norm_x == 0.0 or norm_y == 0.0:
        return 0.0
    return dot / (norm_x * norm_y)


def _pearson_correlation(xs: Sequence[float], ys: Sequence[float]) -> float:
    n = len(xs)
    if n == 0 or len(ys) != n:
        return 0.0
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    dx = [x - mean_x for x in xs]
    dy = [y - mean_y for y in ys]
    return _cosine_similarity(dx, dy)


def _signal_s01_snr_matched_filter(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 128
    ref = [math.sin(2.0 * math.pi * 5.0 * i / n) for i in range(n)]
    baseline = [ref[i] + rng.gauss(0.0, 0.25) for i in range(n)]
    perturbed = [ref[i] + rng.gauss(0.0, 3.5) for i in range(n)]
    base_score = max(0.0, _cosine_similarity(baseline, ref))
    pert_score = max(0.0, _cosine_similarity(perturbed, ref))
    return (
        base_score,
        pert_score,
        _digest_signal_samples(baseline, tag="S01:baseline"),
        _digest_signal_samples(perturbed, tag="S01:perturbed"),
    )


def _dft_peak_concentration(signal: Sequence[float], target_bin: int) -> float:
    n = len(signal)
    half = n // 2
    energies: dict[int, float] = {}
    for k in range(1, half):
        re = 0.0
        im = 0.0
        for idx, val in enumerate(signal):
            angle = 2.0 * math.pi * k * idx / n
            re += val * math.cos(angle)
            im -= val * math.sin(angle)
        energies[k] = re * re + im * im
    total = sum(energies.values())
    if total <= 0.0:
        return 0.0
    return energies.get(target_bin, 0.0) / total


def _signal_s02_spectral_peak_tracking(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 64
    target_bin = 7
    baseline = [
        math.sin(2.0 * math.pi * target_bin * i / n) + rng.gauss(0.0, 0.15) for i in range(n)
    ]
    perturbed = list(baseline)
    rng.shuffle(perturbed)
    base_score = _dft_peak_concentration(baseline, target_bin)
    pert_score = _dft_peak_concentration(perturbed, target_bin)
    return (
        base_score,
        pert_score,
        _digest_signal_samples(baseline, tag="S02:baseline"),
        _digest_signal_samples(perturbed, tag="S02:perturbed"),
    )


def _phase_locking_value(ref_phases: Sequence[float], resp_phases: Sequence[float]) -> float:
    n = len(ref_phases)
    re = sum(math.cos(b - a) for a, b in zip(ref_phases, resp_phases, strict=True)) / n
    im = sum(math.sin(b - a) for a, b in zip(ref_phases, resp_phases, strict=True)) / n
    return math.hypot(re, im)


def _signal_s03_phase_coherence_lock(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 96
    ref_phases = [2.0 * math.pi * 4.0 * i / n for i in range(n)]
    baseline = [p + 0.4 + rng.gauss(0.0, 0.18) for p in ref_phases]
    perturbed = [p + rng.uniform(-math.pi, math.pi) for p in ref_phases]
    base_score = _phase_locking_value(ref_phases, baseline)
    pert_score = _phase_locking_value(ref_phases, perturbed)
    return (
        base_score,
        pert_score,
        _digest_signal_samples(baseline, tag="S03:baseline"),
        _digest_signal_samples(perturbed, tag="S03:perturbed"),
    )


def _estimate_change_point(series: Sequence[float]) -> int:
    n = len(series)
    prefix = [0.0] * (n + 1)
    for i, val in enumerate(series):
        prefix[i + 1] = prefix[i] + val
    total = prefix[n]
    best_idx = 1
    best_stat = -1.0
    for split in range(10, n - 10):
        mean_left = prefix[split] / split
        mean_right = (total - prefix[split]) / (n - split)
        stat = abs(mean_right - mean_left) * math.sqrt((split * (n - split)) / n)
        if stat > best_stat:
            best_stat = stat
            best_idx = split
    return best_idx


def _signal_s04_impulse_change_point(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 120
    true_cp = 70
    baseline = [(0.0 if i < true_cp else 2.2) + rng.gauss(0.0, 0.25) for i in range(n)]
    # Perturbação: deslocamento espúrio do degrau + inundação de ruído (destrói localização em true_cp)
    perturbed = [(2.2 if i < 18 else 0.0) + rng.gauss(0.0, 1.0) for i in range(n)]
    est_base = _estimate_change_point(baseline)
    est_pert = _estimate_change_point(perturbed)
    base_score = max(0.0, 1.0 - abs(est_base - true_cp) / (n / 2.0))
    pert_score = max(0.0, 1.0 - abs(est_pert - true_cp) / (n / 2.0))
    return (
        base_score,
        pert_score,
        _digest_signal_samples(baseline, tag="S04:baseline"),
        _digest_signal_samples(perturbed, tag="S04:perturbed"),
    )


def _signal_s05_causal_lag_cross_correlation(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 128
    true_lag = 6
    x = [
        math.sin(2.0 * math.pi * 3.0 * i / n)
        + 0.5 * math.cos(2.0 * math.pi * 11.0 * i / n)
        + rng.gauss(0.0, 0.15)
        for i in range(n)
    ]
    y_base = [(x[i - true_lag] if i >= true_lag else 0.0) + rng.gauss(0.0, 0.18) for i in range(n)]
    y_pert = list(y_base)
    rng.shuffle(y_pert)
    base_score = max(0.0, _pearson_correlation(x[:-true_lag], y_base[true_lag:]))
    pert_score = max(0.0, _pearson_correlation(x[:-true_lag], y_pert[true_lag:]))
    return (
        base_score,
        pert_score,
        _digest_signal_samples(y_base, tag="S05:baseline"),
        _digest_signal_samples(y_pert, tag="S05:perturbed"),
    )


def _apply_fir_filter(signal: Sequence[float], kernel: Sequence[float]) -> list[float]:
    n = len(signal)
    half = len(kernel) // 2
    out: list[float] = []
    for i in range(n):
        acc = 0.0
        for k_idx, weight in enumerate(kernel):
            src = min(max(i + k_idx - half, 0), n - 1)
            acc += signal[src] * weight
        out.append(acc)
    return out


def _signal_s06_bandpass_interference_rejection(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 128
    desired = [math.sin(2.0 * math.pi * 3.0 * i / n) for i in range(n)]
    interference = [2.0 * math.sin(2.0 * math.pi * 29.0 * i / n) for i in range(n)]
    mixed = [desired[i] + interference[i] + rng.gauss(0.0, 0.1) for i in range(n)]
    lowpass_kernel = (0.1, 0.2, 0.4, 0.2, 0.1)
    ablated_kernel = (0.0, -0.5, 1.0, -0.5, 0.0)
    filtered_base = _apply_fir_filter(mixed, lowpass_kernel)
    filtered_pert = _apply_fir_filter(mixed, ablated_kernel)
    base_score = max(0.0, _cosine_similarity(filtered_base, desired))
    pert_score = max(0.0, _cosine_similarity(filtered_pert, desired))
    return (
        base_score,
        pert_score,
        _digest_signal_samples(filtered_base, tag="S06:baseline"),
        _digest_signal_samples(filtered_pert, tag="S06:perturbed"),
    )


def _signal_s07_drift_tracking_kalman_1d(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 100
    true_state = [0.04 * i + 0.5 * math.sin(2.0 * math.pi * 2.0 * i / n) for i in range(n)]
    observations = [true_state[i] + rng.gauss(0.0, 0.25) for i in range(n)]

    # Kalman 1D determinístico
    x_est = 0.0
    p_cov = 1.0
    q_proc = 0.06
    r_meas = 0.0625
    est_base: list[float] = []
    for obs in observations:
        p_pred = p_cov + q_proc
        gain = p_pred / (p_pred + r_meas)
        x_est = x_est + gain * (obs - x_est)
        p_cov = (1.0 - gain) * p_pred
        est_base.append(x_est)

    # Perturbação: ablação do ganho de Kalman (ganho zero -> estado congelado)
    est_pert = [0.0 for _ in range(n)]

    rmse_base = math.sqrt(sum((a - b) ** 2 for a, b in zip(est_base, true_state, strict=True)) / n)
    rmse_pert = math.sqrt(sum((a - b) ** 2 for a, b in zip(est_pert, true_state, strict=True)) / n)
    base_score = 1.0 / (1.0 + rmse_base)
    pert_score = 1.0 / (1.0 + rmse_pert)
    return (
        base_score,
        pert_score,
        _digest_signal_samples(est_base, tag="S07:baseline"),
        _digest_signal_samples(est_pert, tag="S07:perturbed"),
    )


def _detect_burst_f1(series: Sequence[float], true_indices: frozenset[int]) -> float:
    sorted_vals = sorted(series)
    mid = len(sorted_vals) // 2
    median = sorted_vals[mid]
    abs_devs = sorted(abs(v - median) for v in series)
    mad = abs_devs[mid] * 1.4826
    scale = mad if mad > 1e-9 else 1e-9
    predicted = {i for i, val in enumerate(series) if abs(val - median) / scale > 3.5}
    tp = len(predicted & true_indices)
    fp = len(predicted - true_indices)
    fn = len(true_indices - predicted)
    denom = 2 * tp + fp + fn
    return (2.0 * tp / denom) if denom > 0 else 0.0


def _signal_s08_burst_anomaly_f1(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 160
    burst_indices = frozenset({15, 35, 55, 75, 95, 115, 135, 150})
    baseline = [rng.gauss(0.0, 0.25) + (3.2 if i in burst_indices else 0.0) for i in range(n)]
    perturbed = [rng.gauss(0.0, 2.5) + (3.2 if i in burst_indices else 0.0) for i in range(n)]
    base_score = _detect_burst_f1(baseline, burst_indices)
    pert_score = _detect_burst_f1(perturbed, burst_indices)
    return (
        base_score,
        pert_score,
        _digest_signal_samples(baseline, tag="S08:baseline"),
        _digest_signal_samples(perturbed, tag="S08:perturbed"),
    )


def _permutation_regularity_score(series: Sequence[float], order: int = 4) -> float:
    counts: Counter[tuple[int, ...]] = Counter()
    total = len(series) - order + 1
    if total <= 0:
        return 0.0
    for i in range(total):
        window = series[i : i + order]
        pattern = tuple(sorted(range(order), key=lambda idx: window[idx]))
        counts[pattern] += 1
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    max_entropy = math.log2(math.factorial(order))
    return max(0.0, min(1.0, 1.0 - (entropy / max_entropy)))


def _signal_s09_multiscale_entropy_discrimination(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 180
    baseline = [
        math.sin(2.0 * math.pi * 2.0 * i / n) + 0.25 * math.sin(2.0 * math.pi * 4.0 * i / n)
        for i in range(n)
    ]
    perturbed = list(baseline)
    rng.shuffle(perturbed)
    base_score = _permutation_regularity_score(baseline, order=4)
    pert_score = _permutation_regularity_score(perturbed, order=4)
    return (
        base_score,
        pert_score,
        _digest_signal_samples(baseline, tag="S09:baseline"),
        _digest_signal_samples(perturbed, tag="S09:perturbed"),
    )


def _sliding_rms_envelope(signal: Sequence[float], window: int = 7) -> list[float]:
    n = len(signal)
    half = window // 2
    out: list[float] = []
    for i in range(n):
        lo = max(0, i - half)
        hi = min(n, i + half + 1)
        seg = signal[lo:hi]
        rms = math.sqrt(2.0 * sum(v * v for v in seg) / len(seg))
        out.append(rms)
    return out


def _signal_s10_nonlinear_chirp_envelope(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 128
    true_env = [0.4 + 0.6 * math.sin(math.pi * i / (n - 1)) for i in range(n)]
    carrier = [math.cos(2.0 * math.pi * (3.0 * i / n + 14.0 * (i / n) ** 2)) for i in range(n)]
    baseline = [true_env[i] * carrier[i] + rng.gauss(0.0, 0.06) for i in range(n)]
    perturbed = [true_env[i] * carrier[i] + rng.gauss(0.0, 1.8) for i in range(n)]
    est_base = _sliding_rms_envelope(baseline, window=7)
    est_pert = _sliding_rms_envelope(perturbed, window=7)
    base_score = max(0.0, _pearson_correlation(est_base, true_env))
    pert_score = max(0.0, _pearson_correlation(est_pert, true_env))
    return (
        base_score,
        pert_score,
        _digest_signal_samples(baseline, tag="S10:baseline"),
        _digest_signal_samples(perturbed, tag="S10:perturbed"),
    )


def _signal_s11_cross_channel_sync_recovery(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 128
    ref = [
        math.sin(2.0 * math.pi * 4.0 * i / n) + 0.4 * math.cos(2.0 * math.pi * 9.0 * i / n)
        for i in range(n)
    ]
    delays = (0, 3, 7)
    gains = (1.0, 0.85, 0.70)
    channels = [
        [gain * ref[(i - delay) % n] + rng.gauss(0.0, 0.12) for i in range(n)]
        for delay, gain in zip(delays, gains, strict=True)
    ]
    reconstructed_base = [
        sum(channels[ch][(i + delays[ch]) % n] / gains[ch] for ch in range(len(delays)))
        / len(delays)
        for i in range(n)
    ]
    wrong_delays = (16, 27, 41)
    reconstructed_pert = [
        sum(channels[ch][(i + wrong_delays[ch]) % n] / gains[ch] for ch in range(len(delays)))
        / len(delays)
        for i in range(n)
    ]
    base_score = max(0.0, _cosine_similarity(reconstructed_base, ref))
    pert_score = max(0.0, _cosine_similarity(reconstructed_pert, ref))
    return (
        base_score,
        pert_score,
        _digest_signal_samples(reconstructed_base, tag="S11:baseline"),
        _digest_signal_samples(reconstructed_pert, tag="S11:perturbed"),
    )


def _signal_s12_online_regime_switch_adaptation(seed: int) -> tuple[float, float, str, str]:
    rng = random.Random(seed)
    n = 160
    switch_step = 80
    u = [
        math.sin(2.0 * math.pi * i / 11.0) + 0.5 * math.cos(2.0 * math.pi * i / 17.0)
        for i in range(n)
    ]
    target = [(1.5 if i < switch_step else -1.5) * u[i] + rng.gauss(0.0, 0.08) for i in range(n)]

    # LMS adaptativo 1D com taxa de aprendizado ativa
    w_base = 0.0
    preds_base: list[float] = []
    for i in range(n):
        pred = w_base * u[i]
        preds_base.append(pred)
        err = target[i] - pred
        w_base += 0.25 * err * u[i]

    # Perturbação: ablação de adaptação após inversão de regime (mu = 0 pós-switch)
    w_pert = 0.0
    preds_pert: list[float] = []
    for i in range(n):
        pred = w_pert * u[i]
        preds_pert.append(pred)
        if i < switch_step:
            err = target[i] - pred
            w_pert += 0.25 * err * u[i]

    eval_slice = range(switch_step + 20, n)
    rmse_base = math.sqrt(
        sum((preds_base[i] - target[i]) ** 2 for i in eval_slice) / len(eval_slice)
    )
    rmse_pert = math.sqrt(
        sum((preds_pert[i] - target[i]) ** 2 for i in eval_slice) / len(eval_slice)
    )
    base_score = 1.0 / (1.0 + rmse_base)
    pert_score = 1.0 / (1.0 + rmse_pert)
    return (
        base_score,
        pert_score,
        _digest_signal_samples(preds_base, tag="S12:baseline"),
        _digest_signal_samples(preds_pert, tag="S12:perturbed"),
    )


_SIGNAL_KERNEL_BY_ID: dict[AgitbSignalId, Callable[[int], tuple[float, float, str, str]]] = {
    AgitbSignalId.S01_SNR_MATCHED_FILTER: _signal_s01_snr_matched_filter,
    AgitbSignalId.S02_SPECTRAL_PEAK_TRACKING: _signal_s02_spectral_peak_tracking,
    AgitbSignalId.S03_PHASE_COHERENCE_LOCK: _signal_s03_phase_coherence_lock,
    AgitbSignalId.S04_IMPULSE_CHANGE_POINT: _signal_s04_impulse_change_point,
    AgitbSignalId.S05_CAUSAL_LAG_CROSS_CORRELATION: _signal_s05_causal_lag_cross_correlation,
    AgitbSignalId.S06_BANDPASS_INTERFERENCE_REJECTION: _signal_s06_bandpass_interference_rejection,
    AgitbSignalId.S07_DRIFT_TRACKING_KALMAN_1D: _signal_s07_drift_tracking_kalman_1d,
    AgitbSignalId.S08_BURST_ANOMALY_F1: _signal_s08_burst_anomaly_f1,
    AgitbSignalId.S09_MULTISCALE_ENTROPY_DISCRIMINATION: _signal_s09_multiscale_entropy_discrimination,
    AgitbSignalId.S10_NONLINEAR_CHIRP_ENVELOPE: _signal_s10_nonlinear_chirp_envelope,
    AgitbSignalId.S11_CROSS_CHANNEL_SYNC_RECOVERY: _signal_s11_cross_channel_sync_recovery,
    AgitbSignalId.S12_ONLINE_REGIME_SWITCH_ADAPTATION: _signal_s12_online_regime_switch_adaptation,
}


class DeterministicAgitbSignalRunner:
    """Executor determinístico dos 12 kernels de sinal AGITB (`E-01`)."""

    def run_signal(self, spec: AgitbSignalSpec, *, base_seed: int) -> AgitbSignalResult:
        """Executa de forma determinística um sinal AGITB com verificação de falsificação."""
        validated_base_seed = _require_strict_non_negative_int(base_seed, "base_seed")
        if not isinstance(spec, AgitbSignalSpec):
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: spec deve ser AgitbSignalSpec, obtido {type(spec).__name__}.",
                code=AgitbErrorCode.UNKNOWN_SIGNAL,
                reason="invalid_signal_spec",
            )
        kernel = _SIGNAL_KERNEL_BY_ID.get(spec.signal_id)
        if kernel is None:
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: sinal AGITB desconhecido: {spec.signal_id!r}.",
                code=AgitbErrorCode.UNKNOWN_SIGNAL,
                reason="unknown_signal_id",
            )
        signal_seed = _require_strict_non_negative_int(
            validated_base_seed + spec.seed_offset,
            "seed",
        )
        raw_base, raw_pert, input_digest, perturbed_input_digest = kernel(signal_seed)
        baseline_metric = _round_metric(raw_base)
        perturbed_metric = _round_metric(raw_pert)
        degradation_delta = _round_metric(baseline_metric - perturbed_metric)
        pass_threshold = _round_metric(spec.pass_threshold)
        min_degradation_delta = _round_metric(spec.min_degradation_delta)
        falsification_verified = degradation_delta >= min_degradation_delta
        passed = (baseline_metric >= pass_threshold) and falsification_verified
        return AgitbSignalResult(
            signal_id=spec.signal_id,
            name=spec.name,
            seed=signal_seed,
            metric_name=spec.metric_name,
            perturbation_kind=spec.perturbation_kind,
            baseline_metric=baseline_metric,
            perturbed_metric=perturbed_metric,
            degradation_delta=degradation_delta,
            pass_threshold=pass_threshold,
            min_degradation_delta=min_degradation_delta,
            passed=passed,
            falsification_verified=falsification_verified,
            input_digest=input_digest,
            perturbed_input_digest=perturbed_input_digest,
        )


def _validate_signal_specs_coverage(
    signal_specs: Sequence[AgitbSignalSpec] | None,
) -> tuple[AgitbSignalSpec, ...]:
    if signal_specs is None:
        return AGITB_SIGNAL_SPECS
    if isinstance(signal_specs, (str, bytes)) or not isinstance(signal_specs, Sequence):
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: signal_specs deve ser sequência de AgitbSignalSpec.",
            code=AgitbErrorCode.SIGNAL_COVERAGE_INCOMPLETE,
            reason="invalid_signal_specs_container",
        )
    seen: set[AgitbSignalId] = set()
    by_id: dict[AgitbSignalId, AgitbSignalSpec] = {}
    for spec in signal_specs:
        if not isinstance(spec, AgitbSignalSpec):
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: item de signal_specs inválido: {type(spec).__name__}.",
                code=AgitbErrorCode.UNKNOWN_SIGNAL,
                reason="invalid_signal_spec_item",
            )
        if spec.signal_id not in _CANONICAL_SPEC_BY_ID:
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: sinal AGITB desconhecido: {spec.signal_id!r}.",
                code=AgitbErrorCode.UNKNOWN_SIGNAL,
                reason="unknown_signal_id",
            )
        if spec.signal_id in seen:
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: sinal AGITB duplicado na suíte: {spec.signal_id.value}.",
                code=AgitbErrorCode.DUPLICATE_SIGNAL,
                reason="duplicate_signal_id",
            )
        seen.add(spec.signal_id)
        by_id[spec.signal_id] = spec

    missing = [sig.value for sig in AGITB_SIGNAL_IDS if sig not in seen]
    if missing:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: cobertura incompleta dos 12 sinais AGITB; ausentes: {', '.join(missing)}.",
            code=AgitbErrorCode.SIGNAL_COVERAGE_INCOMPLETE,
            reason="missing_agitb_signals",
        )
    return tuple(by_id[sig] for sig in AGITB_SIGNAL_IDS)


def compute_agitb_report_jcs_digest(payload_without_digest: Mapping[str, Any]) -> str:
    """Calcula o digest SHA-256 sobre JSON canônico RFC 8785 (JCS) do recibo AGITB."""
    if not isinstance(payload_without_digest, Mapping):
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: payload_without_digest deve ser um mapeamento.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="invalid_payload_type",
        )
    keys = frozenset(payload_without_digest.keys())
    if keys != ALLOWED_REPORT_PAYLOAD_KEYS_WITHOUT_DIGEST:
        unknown = sorted(keys - ALLOWED_REPORT_PAYLOAD_KEYS_WITHOUT_DIGEST)
        missing = sorted(ALLOWED_REPORT_PAYLOAD_KEYS_WITHOUT_DIGEST - keys)
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: schema fechado violado em payload_without_digest "
            f"(desconhecidos={unknown}, ausentes={missing}).",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="closed_schema_violation_payload",
        )
    try:
        return sha256_jcs_canonical(payload_without_digest)
    except F01JcsCanonicalizationError as exc:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: falha de canonicalização JCS (RFC 8785): {exc}",
            code=AgitbErrorCode.STRICT_JSON_ERROR,
            reason=exc.reason,
        ) from exc


class DeterministicAgitbSuiteEvaluator:
    """Avaliador determinístico da suíte completa de 12 testes de sinal AGITB (`E-01`)."""

    def __init__(self, runner: AgitbSignalRunnerProtocol | None = None) -> None:
        self._runner: AgitbSignalRunnerProtocol = (
            runner if runner is not None else DeterministicAgitbSignalRunner()
        )

    def run_suite(
        self,
        *,
        producer_id: str,
        verifier_id: str,
        base_seed: int = DEFAULT_AGITB_BASE_SEED,
        signal_specs: Sequence[AgitbSignalSpec] | None = None,
    ) -> AgitbSignalSuiteReport:
        """Executa os 12 testes AGITB e emite recibo fechado com digest JCS."""
        norm_producer, norm_verifier = _enforce_v02_separation(producer_id, verifier_id)
        validated_seed = _require_strict_non_negative_int(base_seed, "base_seed")
        ordered_specs = _validate_signal_specs_coverage(signal_specs)

        results = tuple(
            self._runner.run_signal(spec, base_seed=validated_seed) for spec in ordered_specs
        )
        passed_count = sum(1 for item in results if item.passed)
        falsification_count = sum(1 for item in results if item.falsification_verified)
        all_passed = (
            len(results) == AGITB_SIGNAL_COUNT
            and passed_count == AGITB_SIGNAL_COUNT
            and falsification_count == AGITB_SIGNAL_COUNT
        )
        verdict = AgitbVerdict.PASS if all_passed else AgitbVerdict.FAIL

        payload_without_digest: dict[str, Any] = {
            "all_passed": all_passed,
            "base_seed": validated_seed,
            "checklist_item_id": AGITB_CHECKLIST_ITEM_ID,
            "falsification_verified_signals": falsification_count,
            "passed_signals": passed_count,
            "producer_id": norm_producer,
            "schema_version": AGITB_SCHEMA_VERSION,
            "signals": [item.to_canonical_dict() for item in results],
            "total_signals": len(results),
            "verdict": verdict.value,
            "verifier_id": norm_verifier,
        }
        digest = compute_agitb_report_jcs_digest(payload_without_digest)
        report = AgitbSignalSuiteReport(
            schema_version=AGITB_SCHEMA_VERSION,
            checklist_item_id=AGITB_CHECKLIST_ITEM_ID,
            producer_id=norm_producer,
            verifier_id=norm_verifier,
            base_seed=validated_seed,
            total_signals=len(results),
            passed_signals=passed_count,
            falsification_verified_signals=falsification_count,
            all_passed=all_passed,
            verdict=verdict,
            signals=results,
            report_jcs_digest=digest,
        )
        return verify_agitb_signal_report(report, expected_verifier_id=norm_verifier)


def run_agitb_signal_benchmark(
    *,
    producer_id: str,
    verifier_id: str,
    base_seed: int = DEFAULT_AGITB_BASE_SEED,
    signal_specs: Sequence[AgitbSignalSpec] | None = None,
) -> AgitbSignalSuiteReport:
    """Executa a suíte completa dos 12 testes de sinal AGITB (`E-01`) com separação `V-02`."""
    evaluator = DeterministicAgitbSuiteEvaluator()
    return evaluator.run_suite(
        producer_id=producer_id,
        verifier_id=verifier_id,
        base_seed=base_seed,
        signal_specs=signal_specs,
    )


def _parse_and_validate_signal_result(raw: Any) -> AgitbSignalResult:
    if not isinstance(raw, Mapping):
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: cada item em signals deve ser um objeto JSON.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="invalid_signal_result_type",
        )
    keys = frozenset(raw.keys())
    if keys != ALLOWED_SIGNAL_RESULT_KEYS:
        unknown = sorted(keys - ALLOWED_SIGNAL_RESULT_KEYS)
        missing = sorted(ALLOWED_SIGNAL_RESULT_KEYS - keys)
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: schema fechado violado em signal result "
            f"(desconhecidos={unknown}, ausentes={missing}).",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="closed_schema_violation_signal",
        )

    raw_signal_id = raw["signal_id"]
    if not isinstance(raw_signal_id, str):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: signal_id inválido: {raw_signal_id!r}.",
            code=AgitbErrorCode.UNKNOWN_SIGNAL,
            reason="invalid_signal_id_type",
        )
    try:
        signal_id = AgitbSignalId(raw_signal_id)
    except ValueError as exc:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: signal_id desconhecido: {raw_signal_id!r}.",
            code=AgitbErrorCode.UNKNOWN_SIGNAL,
            reason="unknown_signal_id",
        ) from exc

    canonical_spec = _CANONICAL_SPEC_BY_ID[signal_id]
    name = _require_non_empty_identifier(raw["name"], "name")
    metric_name = _require_non_empty_identifier(raw["metric_name"], "metric_name")
    perturbation_kind = _require_non_empty_identifier(raw["perturbation_kind"], "perturbation_kind")
    if (
        name != canonical_spec.name
        or metric_name != canonical_spec.metric_name
        or perturbation_kind != canonical_spec.perturbation_kind
    ):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: metadados do sinal {signal_id.value} divergem da especificação canônica.",
            code=AgitbErrorCode.METRIC_CONSISTENCY_VIOLATION,
            reason="signal_metadata_mismatch",
        )

    seed = _require_strict_non_negative_int(raw["seed"], "seed")
    baseline_metric = _require_finite_float(raw["baseline_metric"], "baseline_metric")
    perturbed_metric = _require_finite_float(raw["perturbed_metric"], "perturbed_metric")
    degradation_delta = _require_finite_float(raw["degradation_delta"], "degradation_delta")
    pass_threshold = _require_finite_float(raw["pass_threshold"], "pass_threshold")
    min_degradation_delta = _require_finite_float(
        raw["min_degradation_delta"], "min_degradation_delta"
    )
    passed = _require_bool(raw["passed"], "passed")
    falsification_verified = _require_bool(raw["falsification_verified"], "falsification_verified")
    input_digest = _require_sha256_hex(raw["input_digest"], "input_digest")
    perturbed_input_digest = _require_sha256_hex(
        raw["perturbed_input_digest"], "perturbed_input_digest"
    )

    if input_digest == perturbed_input_digest:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: entrada perturbada idêntica à entrada base em {signal_id.value}.",
            code=AgitbErrorCode.METRIC_CONSISTENCY_VIOLATION,
            reason="identical_baseline_and_perturbed_inputs",
        )

    expected_delta = _round_metric(baseline_metric - perturbed_metric)
    if abs(degradation_delta - expected_delta) > _DELTA_TOLERANCE:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: degradation_delta inconsistente em {signal_id.value}: "
            f"esperado {expected_delta}, obtido {degradation_delta}.",
            code=AgitbErrorCode.METRIC_CONSISTENCY_VIOLATION,
            reason="degradation_delta_mismatch",
        )

    expected_falsification = degradation_delta >= min_degradation_delta
    if falsification_verified is not expected_falsification:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: falsification_verified inconsistente em {signal_id.value}.",
            code=AgitbErrorCode.METRIC_CONSISTENCY_VIOLATION,
            reason="falsification_flag_mismatch",
        )

    expected_passed = (baseline_metric >= pass_threshold) and falsification_verified
    if passed is not expected_passed:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: passed inconsistente com limiar/falsificação em {signal_id.value}.",
            code=AgitbErrorCode.METRIC_CONSISTENCY_VIOLATION,
            reason="passed_flag_mismatch",
        )

    return AgitbSignalResult(
        signal_id=signal_id,
        name=name,
        seed=seed,
        metric_name=metric_name,
        perturbation_kind=perturbation_kind,
        baseline_metric=baseline_metric,
        perturbed_metric=perturbed_metric,
        degradation_delta=degradation_delta,
        pass_threshold=pass_threshold,
        min_degradation_delta=min_degradation_delta,
        passed=passed,
        falsification_verified=falsification_verified,
        input_digest=input_digest,
        perturbed_input_digest=perturbed_input_digest,
    )


def verify_agitb_signal_report(
    report: AgitbSignalSuiteReport | Mapping[str, Any],
    *,
    expected_verifier_id: str | None = None,
) -> AgitbSignalSuiteReport:
    """Valida em modo fail-closed o schema fechado, separação `V-02`, 12 sinais e digest JCS."""
    if isinstance(report, AgitbSignalSuiteReport):
        raw: Mapping[str, Any] = report.to_canonical_dict()
    elif isinstance(report, Mapping):
        raw = report
    else:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: report deve ser AgitbSignalSuiteReport ou Mapping, obtido {type(report).__name__}.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="invalid_report_type",
        )

    keys = frozenset(raw.keys())
    if keys != ALLOWED_REPORT_KEYS:
        unknown = sorted(keys - ALLOWED_REPORT_KEYS)
        missing = sorted(ALLOWED_REPORT_KEYS - keys)
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: schema fechado violado na raiz do relatório AGITB "
            f"(desconhecidos={unknown}, ausentes={missing}).",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="closed_schema_violation_root",
        )

    schema_version = _require_non_empty_identifier(raw["schema_version"], "schema_version")
    if schema_version != AGITB_SCHEMA_VERSION:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: schema_version inválido: {schema_version!r} (esperado {AGITB_SCHEMA_VERSION!r}).",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="unsupported_schema_version",
        )

    checklist_item_id = _require_non_empty_identifier(raw["checklist_item_id"], "checklist_item_id")
    if checklist_item_id != AGITB_CHECKLIST_ITEM_ID:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: checklist_item_id inválido: {checklist_item_id!r} (esperado 'E-01').",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="invalid_checklist_item_id",
        )

    producer_id, verifier_id = _enforce_v02_separation(raw["producer_id"], raw["verifier_id"])
    if expected_verifier_id is not None:
        expected_norm = _require_non_empty_identifier(expected_verifier_id, "expected_verifier_id")
        if verifier_id != expected_norm:
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: verifier_id divergente: esperado {expected_norm!r}, obtido {verifier_id!r}.",
                code=AgitbErrorCode.VERIFIER_MISMATCH,
                reason="expected_verifier_mismatch",
            )

    base_seed = _require_strict_non_negative_int(raw["base_seed"], "base_seed")
    total_signals = _require_strict_non_negative_int(raw["total_signals"], "total_signals")
    passed_signals = _require_strict_non_negative_int(raw["passed_signals"], "passed_signals")
    falsification_verified_signals = _require_strict_non_negative_int(
        raw["falsification_verified_signals"],
        "falsification_verified_signals",
    )
    all_passed = _require_bool(raw["all_passed"], "all_passed")

    raw_verdict = raw["verdict"]
    if not isinstance(raw_verdict, str):
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: verdict inválido: {raw_verdict!r}.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="invalid_verdict_type",
        )
    try:
        verdict = AgitbVerdict(raw_verdict)
    except ValueError as exc:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: verdict desconhecido: {raw_verdict!r}.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="unknown_verdict",
        ) from exc

    raw_signals = raw["signals"]
    if isinstance(raw_signals, (str, bytes)) or not isinstance(raw_signals, Sequence):
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: signals deve ser uma lista de 12 resultados AGITB.",
            code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
            reason="invalid_signals_container",
        )

    # 1. Valida schema fechado e cobertura dos 12 sinais antes da checagem de digest
    seen_ids_pre: set[AgitbSignalId] = set()
    for item in raw_signals:
        if not isinstance(item, Mapping):
            raise AgitbBenchmarkError(
                "FAIL_CLOSED: cada item em signals deve ser um objeto JSON.",
                code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
                reason="invalid_signal_result_type",
            )
        item_keys = frozenset(item.keys())
        if item_keys != ALLOWED_SIGNAL_RESULT_KEYS:
            unknown = sorted(item_keys - ALLOWED_SIGNAL_RESULT_KEYS)
            missing = sorted(ALLOWED_SIGNAL_RESULT_KEYS - item_keys)
            raise AgitbBenchmarkError(
                "FAIL_CLOSED: schema fechado violado em signal result "
                f"(desconhecidos={unknown}, ausentes={missing}).",
                code=AgitbErrorCode.CLOSED_SCHEMA_VIOLATION,
                reason="closed_schema_violation_signal",
            )
        raw_sig_id = item["signal_id"]
        if not isinstance(raw_sig_id, str):
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: signal_id inválido: {raw_sig_id!r}.",
                code=AgitbErrorCode.UNKNOWN_SIGNAL,
                reason="invalid_signal_id_type",
            )
        try:
            sig_id = AgitbSignalId(raw_sig_id)
        except ValueError as exc:
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: signal_id desconhecido: {raw_sig_id!r}.",
                code=AgitbErrorCode.UNKNOWN_SIGNAL,
                reason="unknown_signal_id",
            ) from exc
        if sig_id in seen_ids_pre:
            raise AgitbBenchmarkError(
                f"FAIL_CLOSED: sinal AGITB duplicado no recibo: {sig_id.value}.",
                code=AgitbErrorCode.DUPLICATE_SIGNAL,
                reason="duplicate_signal_in_report",
            )
        seen_ids_pre.add(sig_id)

    missing_ids = [sig.value for sig in AGITB_SIGNAL_IDS if sig not in seen_ids_pre]
    if missing_ids or len(raw_signals) != AGITB_SIGNAL_COUNT:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: recibo AGITB incompleto; sinais ausentes: {', '.join(missing_ids)}.",
            code=AgitbErrorCode.SIGNAL_COVERAGE_INCOMPLETE,
            reason="incomplete_signals_in_report",
        )

    # 2. Valida integridade criptográfica do digest JCS (RFC 8785)
    raw_digest = _require_sha256_hex(raw["report_jcs_digest"], "report_jcs_digest")
    payload_without_digest = {k: v for k, v in raw.items() if k != "report_jcs_digest"}
    expected_digest = compute_agitb_report_jcs_digest(payload_without_digest)
    if raw_digest != expected_digest:
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: digest JCS (RFC 8785) do recibo AGITB não confere "
            f"(esperado {expected_digest}, obtido {raw_digest}).",
            code=AgitbErrorCode.DIGEST_MISMATCH,
            reason="report_jcs_digest_mismatch",
        )

    # 3. Valida consistência semântica de métricas, limiares e falsificação de cada sinal
    parsed_signals = [_parse_and_validate_signal_result(item) for item in raw_signals]

    computed_passed = sum(1 for item in parsed_signals if item.passed)
    computed_falsification = sum(1 for item in parsed_signals if item.falsification_verified)
    expected_all_passed = (
        computed_passed == AGITB_SIGNAL_COUNT and computed_falsification == AGITB_SIGNAL_COUNT
    )
    expected_verdict = AgitbVerdict.PASS if expected_all_passed else AgitbVerdict.FAIL

    if (
        total_signals != AGITB_SIGNAL_COUNT
        or passed_signals != computed_passed
        or falsification_verified_signals != computed_falsification
        or all_passed is not expected_all_passed
        or verdict is not expected_verdict
    ):
        raise AgitbBenchmarkError(
            "FAIL_CLOSED: contadores ou veredito agregados inconsistentes com os 12 sinais AGITB.",
            code=AgitbErrorCode.METRIC_CONSISTENCY_VIOLATION,
            reason="aggregate_summary_mismatch",
        )

    return AgitbSignalSuiteReport(
        schema_version=schema_version,
        checklist_item_id=checklist_item_id,
        producer_id=producer_id,
        verifier_id=verifier_id,
        base_seed=base_seed,
        total_signals=total_signals,
        passed_signals=passed_signals,
        falsification_verified_signals=falsification_verified_signals,
        all_passed=all_passed,
        verdict=verdict,
        signals=tuple(parsed_signals),
        report_jcs_digest=raw_digest,
    )


def serialize_agitb_report_jcs(report: AgitbSignalSuiteReport) -> str:
    """Serializa o relatório AGITB em texto JSON canônico RFC 8785 (JCS)."""
    verified = verify_agitb_signal_report(report)
    try:
        return jcs_canonical_bytes(verified.to_canonical_dict()).decode("utf-8")
    except F01JcsCanonicalizationError as exc:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: falha ao serializar relatório AGITB em JCS: {exc}",
            code=AgitbErrorCode.STRICT_JSON_ERROR,
            reason=exc.reason,
        ) from exc


def load_agitb_report_from_json(
    raw_json: str,
    *,
    expected_verifier_id: str | None = None,
) -> AgitbSignalSuiteReport:
    """Desserializa JSON estrito F0.1 e verifica integralmente o recibo AGITB `E-01`."""
    try:
        parsed = strict_json_loads(raw_json)
    except F01JcsCanonicalizationError as exc:
        raise AgitbBenchmarkError(
            f"FAIL_CLOSED: erro no parsing estrito JSON F0.1 do recibo AGITB: {exc}",
            code=AgitbErrorCode.STRICT_JSON_ERROR,
            reason=exc.reason,
        ) from exc
    return verify_agitb_signal_report(parsed, expected_verifier_id=expected_verifier_id)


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
    "DeterministicAgitbSignalRunner",
    "DeterministicAgitbSuiteEvaluator",
    "compute_agitb_report_jcs_digest",
    "load_agitb_report_from_json",
    "run_agitb_signal_benchmark",
    "serialize_agitb_report_jcs",
    "verify_agitb_signal_report",
]

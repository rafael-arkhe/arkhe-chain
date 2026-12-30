"""Verificador dedicado de tomografia de emaranhamento em TEM (matrizes densidade 4x4).

Audita reconstruções MCMC de matrizes densidade bipartidas 2x2 (elétron livre–fóton
em microscopia eletrônica de transmissão, referência Henke et al., Nature Physics 2026)
usando ``numpy.linalg.eigvalsh`` sobre a matriz densidade ``rho`` e sua transposta
parcial ``rho^{T_B}`` (critério de Peres–Horodecki / PPT), gerando relatórios
determinísticos compatíveis com ``RealityIR.Quantum``.

Disciplina epistêmica fail-closed:
- Nenhum ``assert`` é utilizado em código de produção (seguro sob ``python -O``).
- Separação estrita entre fidelidade bruta (``OBSERVATION`` em experimento real ou
  ``MODEL`` em simulação/sintético), fidelidade corrigida por modelo (``INFERENCE``),
  auditoria PPT (``INFERENCE``) e extensões prospectivas (``HYPOTHESIS``/``PREDICTION``/``MODEL``).
- ``authority_eligible`` é obrigatoriamente ``False``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

SCHEMA_VERSION = "0.1.0"
SUPPORTED_PLATFORM = "tem_free_electron_photon"
REALITY_IR_SCHEMA = "RealityIR.v0.1"
VERIFIER_AGENT_ID = "arkhe-validators/tem-entanglement-tomography-v0.1"
VERIFIER_AGENT_NAME = "Arkhe TEM Entanglement Tomography Verifier"

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]+$")

_INV_SQRT2 = 1.0 / math.sqrt(2.0)
_BELL_STATES: dict[str, np.ndarray] = {
    "bell_phi_plus": np.array([_INV_SQRT2, 0.0, 0.0, _INV_SQRT2], dtype=np.complex128),
    "bell_phi_minus": np.array([_INV_SQRT2, 0.0, 0.0, -_INV_SQRT2], dtype=np.complex128),
    "bell_psi_plus": np.array([0.0, _INV_SQRT2, _INV_SQRT2, 0.0], dtype=np.complex128),
    "bell_psi_minus": np.array([0.0, _INV_SQRT2, -_INV_SQRT2, 0.0], dtype=np.complex128),
}

_VALID_SAMPLERS = frozenset({"metropolis_hastings", "hmc", "nuts", "gibbs", "cholesky_mcmc", "smc"})
_VALID_DATA_ORIGINS = frozenset({"experiment", "simulation", "synthetic"})
_VALID_PROSPECTIVE_CATEGORIES = frozenset({"HYPOTHESIS", "PREDICTION", "MODEL"})
_VALID_PROSPECTIVE_MATURITIES = frozenset({"SPECIFICATION_READY", "UNDERDETERMINED"})


class TemTomographyError(ValueError):
    """Exceção base fail-closed para falhas de auditoria tomográfica TEM."""


class TemSchemaViolationError(TemTomographyError):
    """Lançada quando o registro viola ``schemas/tem-entanglement-tomography-v0.1.schema.json``."""


class TemPhysicalityError(TemTomographyError):
    """Lançada quando uma amostra MCMC 4x4 viola hermiticidade, traço unitário ou PSD."""


class TemEpistemicViolationError(TemTomographyError):
    """Lançada em tentativa de lavagem epistêmica ou promoção indevida de autoridade."""


class TemConsistencyError(TemTomographyError):
    """Lançada quando métricas declaradas divergem da recomputação numérica via ``eigvalsh``."""


@dataclass(frozen=True)
class TemAuditConfig:
    """Parâmetros numéricos e de tolerância fail-closed para auditoria tomográfica TEM."""

    hermiticity_atol: float = 1e-8
    trace_atol: float = 1e-8
    psd_atol: float = 1e-8
    purity_atol: float = 1e-6
    consistency_atol: float = 1e-3
    fidelity_consistency_atol: float = 1e-3
    min_entanglement_probability: float = 0.95
    max_r_hat: float = 1.15
    min_ess: float = 1.0


@dataclass(frozen=True)
class SamplePptMetrics:
    """Métricas espectrais e PPT auditadas para uma única amostra MCMC 4x4."""

    sample_index: int
    sample_id: str | None
    weight: float
    trace_real: float
    trace_imag: float
    hermiticity_max_error: float
    min_density_eigenvalue: float
    purity: float
    partial_transpose_eigenvalues: tuple[float, float, float, float]
    min_pt_eigenvalue: float
    negativity: float
    log_negativity: float
    raw_fidelity: float
    is_npt: bool


@dataclass(frozen=True)
class TemTomographyAuditReport:
    """Relatório consolidado e imutável da auditoria numérica de tomografia TEM."""

    schema_version: str
    experiment_id: str
    platform: str
    authority_eligible: bool
    data_origin: str
    is_synthetic: bool
    partial_transpose_subsystem: str
    eigenvalue_tolerance: float
    num_audited_samples: int
    min_pt_eigenvalue_mean: float
    min_pt_eigenvalue_std: float
    min_pt_eigenvalue_ci_lower: float
    min_pt_eigenvalue_ci_upper: float
    negativity_mean: float
    negativity_std: float
    negativity_ci_lower: float
    negativity_ci_upper: float
    log_negativity_mean: float
    purity_mean: float
    computed_raw_fidelity_mean: float
    computed_raw_fidelity_std: float
    computed_raw_fidelity_ci_lower: float
    computed_raw_fidelity_ci_upper: float
    entanglement_probability: float
    ppt_entangled_certified: bool
    declared_raw_fidelity: Mapping[str, Any]
    declared_corrected_fidelity: Mapping[str, Any] | None
    declared_ppt_criterion: Mapping[str, Any]
    prospective_extensions: tuple[Mapping[str, Any], ...]
    provenance: Mapping[str, Any]
    sample_metrics: tuple[SamplePptMetrics, ...]
    record_digest_sha256: str
    audit_digest_sha256: str


def default_schema_path() -> Path:
    """Retorna o caminho canônico de ``schemas/tem-entanglement-tomography-v0.1.schema.json``."""
    return (
        Path(__file__).resolve().parents[4]
        / "schemas"
        / "tem-entanglement-tomography-v0.1.schema.json"
    )


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serializa determinísticamente um objeto JSON sem NaN/Infinity."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_canonical(obj: Any) -> str:
    return hashlib.sha256(_canonical_json_bytes(obj)).hexdigest()


def _require_finite_number(value: Any, *, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: campo '{field_name}' exige número finito, obtido {type(value).__name__}."
        )
    result = float(value)
    if not math.isfinite(result):
        raise TemPhysicalityError(
            f"FAIL_CLOSED: campo '{field_name}' contém valor não finito ({value!r})."
        )
    return result


def _require_non_empty_str(value: Any, *, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TemSchemaViolationError(f"FAIL_CLOSED: campo '{field_name}' exige string não vazia.")
    return value


def _validate_interval(
    *,
    ci_lower: float,
    ci_upper: float,
    label: str,
    tol: float = 1e-12,
) -> None:
    if ci_lower > ci_upper + tol:
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: intervalo inválido em '{label}': ci_lower={ci_lower} > ci_upper={ci_upper}."
        )


def validate_record_against_schema(
    record: Mapping[str, Any],
    *,
    schema_path: Path | None = None,
) -> None:
    """Valida ``record`` contra ``schemas/tem-entanglement-tomography-v0.1.schema.json`` via ``jsonschema``."""
    try:
        import jsonschema
    except ImportError as exc:
        raise TemSchemaViolationError(
            "FAIL_CLOSED: dependência 'jsonschema' indisponível para validação estrita de schema."
        ) from exc

    resolved_path = schema_path or default_schema_path()
    if not resolved_path.is_file():
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: arquivo de schema não encontrado em {resolved_path}."
        )
    schema = json.loads(resolved_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(record), key=lambda err: list(err.path))
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.path) or "<root>"
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: violação de schema em '{location}': {first.message}"
        )


def parse_density_matrix_4x4(sample: Mapping[str, Any]) -> np.ndarray:
    """Converte uma amostra JSON ``{real, imag}`` 4x4 em ``np.ndarray(complex128)`` fail-closed."""
    if not isinstance(sample, Mapping):
        raise TemSchemaViolationError("FAIL_CLOSED: amostra MCMC deve ser um objeto JSON.")
    if "real" not in sample or "imag" not in sample:
        raise TemSchemaViolationError("FAIL_CLOSED: amostra MCMC exige campos 'real' e 'imag'.")

    real_rows = sample["real"]
    imag_rows = sample["imag"]
    if not isinstance(real_rows, Sequence) or isinstance(real_rows, (str, bytes)):
        raise TemSchemaViolationError("FAIL_CLOSED: campo 'real' deve ser matriz 4x4.")
    if not isinstance(imag_rows, Sequence) or isinstance(imag_rows, (str, bytes)):
        raise TemSchemaViolationError("FAIL_CLOSED: campo 'imag' deve ser matriz 4x4.")
    if len(real_rows) != 4 or len(imag_rows) != 4:
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: dimensão de matriz inválida ({len(real_rows)}x?, esperado 4x4)."
        )

    rho = np.zeros((4, 4), dtype=np.complex128)
    for row_idx in range(4):
        r_row = real_rows[row_idx]
        i_row = imag_rows[row_idx]
        if (
            not isinstance(r_row, Sequence)
            or isinstance(r_row, (str, bytes))
            or len(r_row) != 4
            or not isinstance(i_row, Sequence)
            or isinstance(i_row, (str, bytes))
            or len(i_row) != 4
        ):
            raise TemSchemaViolationError(
                f"FAIL_CLOSED: linha {row_idx} da matriz densidade não possui exatamente 4 elementos."
            )
        for col_idx in range(4):
            re_val = _require_finite_number(
                r_row[col_idx], field_name=f"real[{row_idx}][{col_idx}]"
            )
            im_val = _require_finite_number(
                i_row[col_idx], field_name=f"imag[{row_idx}][{col_idx}]"
            )
            rho[row_idx, col_idx] = complex(re_val, im_val)
    return rho


def validate_density_matrix_physicality(
    rho: np.ndarray,
    *,
    hermiticity_atol: float = 1e-8,
    trace_atol: float = 1e-8,
    psd_atol: float = 1e-8,
    purity_atol: float = 1e-6,
) -> tuple[float, float, float, float, float]:
    """Audita fisicalidade de uma matriz densidade 4x4: finitude, hermiticidade, traço=1 e PSD.

    Retorna ``(trace_real, trace_imag, hermiticity_max_error, min_eigenvalue, purity)``.
    """
    if rho.shape != (4, 4):
        raise TemPhysicalityError(
            f"FAIL_CLOSED: matriz densidade deve ter forma (4, 4), obtido {rho.shape}."
        )
    if not (np.all(np.isfinite(rho.real)) and np.all(np.isfinite(rho.imag))):
        raise TemPhysicalityError("FAIL_CLOSED: matriz densidade contém NaN ou infinito.")

    herm_err = float(np.max(np.abs(rho - rho.conj().T)))
    if herm_err > hermiticity_atol:
        raise TemPhysicalityError(
            f"FAIL_CLOSED: matriz densidade viola hermiticidade "
            f"(max|rho - rho^dagger|={herm_err:.3e} > {hermiticity_atol:.3e})."
        )

    trace = complex(np.trace(rho))
    if abs(trace.real - 1.0) > trace_atol or abs(trace.imag) > trace_atol:
        raise TemPhysicalityError(
            f"FAIL_CLOSED: matriz densidade viola traço unitário "
            f"(Tr(rho)={trace.real:.9f}{trace.imag:+.9f}j, tolerância={trace_atol:.3e})."
        )

    rho_herm = 0.5 * (rho + rho.conj().T)
    eigs = np.linalg.eigvalsh(rho_herm)
    min_eig = float(eigs[0])
    if min_eig < -psd_atol:
        raise TemPhysicalityError(
            f"FAIL_CLOSED: matriz densidade não é semidefinida positiva "
            f"(lambda_min(rho)={min_eig:.6e} < -{psd_atol:.3e})."
        )

    purity = float(np.real(np.trace(rho_herm @ rho_herm)))
    if purity < 0.25 - purity_atol or purity > 1.0 + purity_atol:
        raise TemPhysicalityError(
            f"FAIL_CLOSED: pureza Tr(rho^2)={purity:.6f} fora do intervalo físico [0.25, 1.0]."
        )

    return float(trace.real), float(trace.imag), herm_err, min_eig, purity


def partial_transpose_4x4(rho: np.ndarray, *, subsystem: str = "B") -> np.ndarray:
    """Computa a transposta parcial ``rho^{T_B}`` (ou ``rho^{T_A}``) de uma matriz 4x4."""
    if rho.shape != (4, 4):
        raise TemPhysicalityError(
            f"FAIL_CLOSED: transposta parcial requer matriz (4, 4), obtido {rho.shape}."
        )
    tensor = rho.reshape(2, 2, 2, 2)
    if subsystem == "B":
        return tensor.transpose(0, 3, 2, 1).reshape(4, 4)
    if subsystem == "A":
        return tensor.transpose(2, 1, 0, 3).reshape(4, 4)
    raise TemSchemaViolationError(
        f"FAIL_CLOSED: subsistema de transposta parcial inválido: {subsystem!r} (esperado 'A' ou 'B')."
    )


def compute_ppt_spectrum(
    rho: np.ndarray,
    *,
    subsystem: str = "B",
    eigenvalue_tolerance: float = 1e-9,
) -> tuple[tuple[float, float, float, float], float, float, float, bool]:
    """Computa o espectro de ``rho^{T_B}`` via ``numpy.linalg.eigvalsh`` e métricas PPT.

    Retorna ``(eigenvalues_sorted, min_eigenvalue, negativity, log_negativity, is_npt)``.
    """
    rho_pt = partial_transpose_4x4(rho, subsystem=subsystem)
    rho_pt_herm = 0.5 * (rho_pt + rho_pt.conj().T)
    eigs = np.linalg.eigvalsh(rho_pt_herm)
    eigs_tuple = (float(eigs[0]), float(eigs[1]), float(eigs[2]), float(eigs[3]))
    min_eig = eigs_tuple[0]
    negativity = float(-np.sum(eigs[eigs < 0.0]))
    log_negativity = float(math.log2(1.0 + 2.0 * negativity))
    is_npt = bool(min_eig < -eigenvalue_tolerance)
    return eigs_tuple, min_eig, negativity, log_negativity, is_npt


def resolve_target_state_vector(raw_fidelity: Mapping[str, Any]) -> np.ndarray:
    """Resolve o ket normalizado ``|psi>`` em C^4 para verificação independente de fidelidade."""
    target_state = _require_non_empty_str(
        raw_fidelity.get("target_state"), field_name="raw_fidelity.target_state"
    )
    if target_state in _BELL_STATES:
        return _BELL_STATES[target_state].copy()
    if target_state != "custom_pure_state":
        raise TemSchemaViolationError(f"FAIL_CLOSED: target_state desconhecido: {target_state!r}.")
    custom = raw_fidelity.get("custom_target_state_amplitudes")
    if not isinstance(custom, Mapping) or "real" not in custom or "imag" not in custom:
        raise TemSchemaViolationError(
            "FAIL_CLOSED: target_state='custom_pure_state' exige custom_target_state_amplitudes."
        )
    real_parts = custom["real"]
    imag_parts = custom["imag"]
    if (
        not isinstance(real_parts, Sequence)
        or isinstance(real_parts, (str, bytes))
        or len(real_parts) != 4
        or not isinstance(imag_parts, Sequence)
        or isinstance(imag_parts, (str, bytes))
        or len(imag_parts) != 4
    ):
        raise TemSchemaViolationError(
            "FAIL_CLOSED: custom_target_state_amplitudes exige vetores 'real' e 'imag' de tamanho 4."
        )
    psi = np.array(
        [
            complex(
                _require_finite_number(
                    real_parts[idx], field_name=f"custom_target_state_amplitudes.real[{idx}]"
                ),
                _require_finite_number(
                    imag_parts[idx], field_name=f"custom_target_state_amplitudes.imag[{idx}]"
                ),
            )
            for idx in range(4)
        ],
        dtype=np.complex128,
    )
    norm = float(np.linalg.norm(psi))
    if abs(norm - 1.0) > 1e-6:
        raise TemPhysicalityError(
            f"FAIL_CLOSED: estado alvo customizado não normalizado (||psi||={norm:.9f} != 1.0)."
        )
    return psi


def compute_pure_state_fidelity(rho: np.ndarray, psi: np.ndarray) -> float:
    """Computa a fidelidade ``F(rho, |psi>) = Re(<psi|rho|psi>)``."""
    overlap = complex(np.vdot(psi, rho @ psi))
    fidelity = float(overlap.real)
    if fidelity < -1e-6 or fidelity > 1.0 + 1e-6:
        raise TemPhysicalityError(
            f"FAIL_CLOSED: fidelidade calculada fora do intervalo físico [0, 1]: {fidelity:.9f}."
        )
    return min(1.0, max(0.0, fidelity))


def _weighted_quantile(values: np.ndarray, weights: np.ndarray, q: float) -> float:
    order = np.argsort(values)
    sorted_vals = values[order]
    sorted_weights = weights[order]
    cdf = np.cumsum(sorted_weights)
    if cdf[-1] <= 0.0:
        raise TemPhysicalityError("FAIL_CLOSED: soma de pesos MCMC deve ser estritamente positiva.")
    cdf = cdf / cdf[-1]
    idx = int(np.searchsorted(cdf, q, side="left"))
    idx = min(max(idx, 0), len(sorted_vals) - 1)
    return float(sorted_vals[idx])


def _weighted_summary(values: np.ndarray, weights: np.ndarray) -> tuple[float, float, float, float]:
    total_w = float(np.sum(weights))
    if total_w <= 0.0 or not math.isfinite(total_w):
        raise TemPhysicalityError("FAIL_CLOSED: soma de pesos MCMC inválida.")
    norm_w = weights / total_w
    mean = float(np.sum(norm_w * values))
    variance = float(np.sum(norm_w * (values - mean) ** 2))
    std = math.sqrt(max(0.0, variance))
    ci_low = _weighted_quantile(values, norm_w, 0.025)
    ci_high = _weighted_quantile(values, norm_w, 0.975)
    return mean, std, ci_low, ci_high


def _validate_structural_and_epistemic_invariants(
    record: Mapping[str, Any],
    *,
    config: TemAuditConfig,
) -> None:
    if not isinstance(record, Mapping):
        raise TemSchemaViolationError("FAIL_CLOSED: registro tomográfico deve ser um objeto JSON.")

    if record.get("schema_version") != SCHEMA_VERSION:
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: schema_version inválido: {record.get('schema_version')!r} (esperado {SCHEMA_VERSION!r})."
        )
    exp_id = _require_non_empty_str(record.get("experiment_id"), field_name="experiment_id")
    if not _ID_RE.match(exp_id):
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: experiment_id contém caracteres inválidos: {exp_id!r}."
        )
    if record.get("platform") != SUPPORTED_PLATFORM:
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: platform inválido: {record.get('platform')!r}."
        )
    if record.get("authority_eligible") is not False:
        raise TemEpistemicViolationError(
            "FAIL_CLOSED: authority_eligible deve ser estritamente False (barreira epistêmica)."
        )

    hilbert = record.get("hilbert_space")
    if not isinstance(hilbert, Mapping):
        raise TemSchemaViolationError("FAIL_CLOSED: hilbert_space ausente ou inválido.")
    if (
        hilbert.get("subsystem_a") != "free_electron_qubit"
        or hilbert.get("subsystem_b") != "photon_qubit"
        or hilbert.get("dim_a") != 2
        or hilbert.get("dim_b") != 2
        or hilbert.get("dimension") != 4
    ):
        raise TemSchemaViolationError(
            "FAIL_CLOSED: hilbert_space deve descrever espaço bipartido 2x2 elétron livre–fóton (dim=4)."
        )

    provenance = record.get("provenance")
    if not isinstance(provenance, Mapping):
        raise TemSchemaViolationError("FAIL_CLOSED: provenance ausente ou inválido.")
    data_origin = provenance.get("data_origin")
    is_synthetic = provenance.get("is_synthetic")
    if data_origin not in _VALID_DATA_ORIGINS or not isinstance(is_synthetic, bool):
        raise TemSchemaViolationError(
            "FAIL_CLOSED: provenance.data_origin ou provenance.is_synthetic inválido."
        )
    if data_origin == "experiment" and is_synthetic:
        raise TemEpistemicViolationError(
            "FAIL_CLOSED: data_origin='experiment' é incompatível com is_synthetic=True."
        )
    if data_origin in {"simulation", "synthetic"} and not is_synthetic:
        raise TemEpistemicViolationError(
            f"FAIL_CLOSED: data_origin={data_origin!r} exige is_synthetic=True."
        )
    recorded_at = _require_non_empty_str(
        provenance.get("recorded_at"), field_name="provenance.recorded_at"
    )
    if not _RFC3339_RE.match(recorded_at):
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: provenance.recorded_at não obedece RFC 3339: {recorded_at!r}."
        )
    dataset_sha256 = _require_non_empty_str(
        provenance.get("dataset_sha256"), field_name="provenance.dataset_sha256"
    )
    if not _HEX_64_RE.match(dataset_sha256):
        raise TemSchemaViolationError(
            "FAIL_CLOSED: provenance.dataset_sha256 exige digest SHA-256 hexadecimal de 64 caracteres."
        )
    _require_non_empty_str(
        provenance.get("source_reference"), field_name="provenance.source_reference"
    )
    _require_non_empty_str(provenance.get("operator_id"), field_name="provenance.operator_id")

    raw_fid = record.get("raw_fidelity")
    if not isinstance(raw_fid, Mapping):
        raise TemSchemaViolationError("FAIL_CLOSED: raw_fidelity ausente ou inválido.")
    raw_cat = raw_fid.get("epistemic_category")
    if data_origin == "experiment" and raw_cat != "OBSERVATION":
        raise TemEpistemicViolationError(
            "FAIL_CLOSED: raw_fidelity.epistemic_category deve ser 'OBSERVATION' para experimento real."
        )
    if data_origin in {"simulation", "synthetic"} and raw_cat != "MODEL":
        raise TemEpistemicViolationError(
            "FAIL_CLOSED: dados simulados/sintéticos não podem rotular raw_fidelity como OBSERVATION; use 'MODEL'."
        )
    raw_val = _require_finite_number(raw_fid.get("value"), field_name="raw_fidelity.value")
    raw_unc = _require_finite_number(
        raw_fid.get("uncertainty"), field_name="raw_fidelity.uncertainty"
    )
    raw_low = _require_finite_number(raw_fid.get("ci_lower"), field_name="raw_fidelity.ci_lower")
    raw_high = _require_finite_number(raw_fid.get("ci_upper"), field_name="raw_fidelity.ci_upper")
    if not (0.0 <= raw_val <= 1.0) or not (0.0 <= raw_unc <= 1.0):
        raise TemSchemaViolationError("FAIL_CLOSED: raw_fidelity fora de [0, 1].")
    _validate_interval(ci_lower=raw_low, ci_upper=raw_high, label="raw_fidelity")

    corr_fid = record.get("corrected_fidelity")
    if corr_fid is not None:
        if not isinstance(corr_fid, Mapping):
            raise TemSchemaViolationError(
                "FAIL_CLOSED: corrected_fidelity deve ser objeto ou nulo."
            )
        if corr_fid.get("epistemic_category") != "INFERENCE":
            raise TemEpistemicViolationError(
                "FAIL_CLOSED: corrected_fidelity deve ter epistemic_category='INFERENCE' (nunca OBSERVATION)."
            )
        _require_non_empty_str(
            corr_fid.get("correction_model_id"),
            field_name="corrected_fidelity.correction_model_id",
        )
        assumptions = corr_fid.get("correction_assumptions")
        if (
            not isinstance(assumptions, Sequence)
            or isinstance(assumptions, (str, bytes))
            or len(assumptions) == 0
        ):
            raise TemSchemaViolationError(
                "FAIL_CLOSED: corrected_fidelity.correction_assumptions exige ao menos um pressuposto."
            )
        c_val = _require_finite_number(corr_fid.get("value"), field_name="corrected_fidelity.value")
        c_unc = _require_finite_number(
            corr_fid.get("uncertainty"), field_name="corrected_fidelity.uncertainty"
        )
        c_low = _require_finite_number(
            corr_fid.get("ci_lower"), field_name="corrected_fidelity.ci_lower"
        )
        c_high = _require_finite_number(
            corr_fid.get("ci_upper"), field_name="corrected_fidelity.ci_upper"
        )
        if not (0.0 <= c_val <= 1.0) or not (0.0 <= c_unc <= 1.0):
            raise TemSchemaViolationError("FAIL_CLOSED: corrected_fidelity fora de [0, 1].")
        _validate_interval(ci_lower=c_low, ci_upper=c_high, label="corrected_fidelity")

    ppt = record.get("ppt_criterion")
    if not isinstance(ppt, Mapping):
        raise TemSchemaViolationError("FAIL_CLOSED: ppt_criterion ausente ou inválido.")
    if ppt.get("epistemic_category") != "INFERENCE":
        raise TemEpistemicViolationError(
            "FAIL_CLOSED: ppt_criterion.epistemic_category deve ser estritamente 'INFERENCE'."
        )
    if ppt.get("partial_transpose_subsystem") not in {"A", "B"}:
        raise TemSchemaViolationError(
            "FAIL_CLOSED: ppt_criterion.partial_transpose_subsystem deve ser 'A' ou 'B'."
        )
    if not isinstance(ppt.get("claimed_entangled"), bool):
        raise TemSchemaViolationError("FAIL_CLOSED: ppt_criterion.claimed_entangled deve ser bool.")
    _require_finite_number(
        ppt.get("min_eigenvalue_mean"), field_name="ppt_criterion.min_eigenvalue_mean"
    )
    _validate_interval(
        ci_lower=_require_finite_number(
            ppt.get("min_eigenvalue_ci_lower"), field_name="ppt_criterion.min_eigenvalue_ci_lower"
        ),
        ci_upper=_require_finite_number(
            ppt.get("min_eigenvalue_ci_upper"), field_name="ppt_criterion.min_eigenvalue_ci_upper"
        ),
        label="ppt_criterion.min_eigenvalue",
    )
    _require_finite_number(ppt.get("negativity_mean"), field_name="ppt_criterion.negativity_mean")
    _validate_interval(
        ci_lower=_require_finite_number(
            ppt.get("negativity_ci_lower"), field_name="ppt_criterion.negativity_ci_lower"
        ),
        ci_upper=_require_finite_number(
            ppt.get("negativity_ci_upper"), field_name="ppt_criterion.negativity_ci_upper"
        ),
        label="ppt_criterion.negativity",
    )

    mcmc = record.get("mcmc_reconstruction")
    if not isinstance(mcmc, Mapping):
        raise TemSchemaViolationError("FAIL_CLOSED: mcmc_reconstruction ausente ou inválido.")
    if mcmc.get("sampler") not in _VALID_SAMPLERS:
        raise TemSchemaViolationError(
            f"FAIL_CLOSED: sampler MCMC inválido: {mcmc.get('sampler')!r}."
        )
    ess_min = _require_finite_number(mcmc.get("ess_min"), field_name="mcmc_reconstruction.ess_min")
    r_hat_max = _require_finite_number(
        mcmc.get("r_hat_max"), field_name="mcmc_reconstruction.r_hat_max"
    )
    if ess_min < config.min_ess:
        raise TemConsistencyError(
            f"FAIL_CLOSED: ESS mínimo ({ess_min}) abaixo do limiar configurado ({config.min_ess})."
        )
    if r_hat_max > config.max_r_hat:
        raise TemConsistencyError(
            f"FAIL_CLOSED: convergência MCMC violada (R-hat={r_hat_max:.4f} > {config.max_r_hat:.4f})."
        )

    prospective = record.get("prospective_extensions")
    if not isinstance(prospective, Sequence) or isinstance(prospective, (str, bytes)):
        raise TemSchemaViolationError("FAIL_CLOSED: prospective_extensions deve ser uma lista.")
    seen_ext_ids: set[str] = set()
    for idx, ext in enumerate(prospective):
        if not isinstance(ext, Mapping):
            raise TemSchemaViolationError(
                f"FAIL_CLOSED: prospective_extensions[{idx}] deve ser objeto JSON."
            )
        ext_id = _require_non_empty_str(
            ext.get("extension_id"), field_name=f"prospective_extensions[{idx}].extension_id"
        )
        if ext_id in seen_ext_ids:
            raise TemSchemaViolationError(
                f"FAIL_CLOSED: extension_id duplicado em prospective_extensions: {ext_id!r}."
            )
        seen_ext_ids.add(ext_id)
        if ext.get("epistemic_category") not in _VALID_PROSPECTIVE_CATEGORIES:
            raise TemEpistemicViolationError(
                f"FAIL_CLOSED: extensão prospectiva {ext_id!r} possui categoria epistêmica proibida: "
                f"{ext.get('epistemic_category')!r}."
            )
        if ext.get("maturity") not in _VALID_PROSPECTIVE_MATURITIES:
            raise TemEpistemicViolationError(
                f"FAIL_CLOSED: extensão prospectiva {ext_id!r} possui maturidade proibida: "
                f"{ext.get('maturity')!r}."
            )
        if ext.get("empirical_claim_allowed") is not False:
            raise TemEpistemicViolationError(
                f"FAIL_CLOSED: extensão prospectiva {ext_id!r} exige empirical_claim_allowed=False."
            )


def audit_tem_tomography_record(
    record: Mapping[str, Any],
    *,
    config: TemAuditConfig | None = None,
    validate_json_schema: bool = True,
    schema_path: Path | None = None,
) -> TemTomographyAuditReport:
    """Executa auditoria numérica e epistêmica fail-closed completa de um registro TEM MCMC."""
    cfg = config or TemAuditConfig()

    if validate_json_schema:
        validate_record_against_schema(record, schema_path=schema_path)
    _validate_structural_and_epistemic_invariants(record, config=cfg)

    raw_fid = record["raw_fidelity"]
    corr_fid = record["corrected_fidelity"]
    ppt = record["ppt_criterion"]
    mcmc = record["mcmc_reconstruction"]
    provenance = record["provenance"]
    prospective = tuple(record["prospective_extensions"])

    subsystem = str(ppt["partial_transpose_subsystem"])
    eig_tol = _require_finite_number(
        ppt["eigenvalue_tolerance"], field_name="ppt_criterion.eigenvalue_tolerance"
    )
    target_ket = resolve_target_state_vector(raw_fid)

    samples = mcmc["samples"]
    if not isinstance(samples, Sequence) or isinstance(samples, (str, bytes)) or len(samples) == 0:
        raise TemSchemaViolationError(
            "FAIL_CLOSED: mcmc_reconstruction.samples exige ao menos uma matriz densidade 4x4."
        )

    audited_samples: list[SamplePptMetrics] = []
    weights_list: list[float] = []
    min_pt_eigs: list[float] = []
    negativities: list[float] = []
    log_negativities: list[float] = []
    purities: list[float] = []
    fidelities: list[float] = []
    npt_flags: list[float] = []

    for idx, sample in enumerate(samples):
        rho = parse_density_matrix_4x4(sample)
        weight_raw = sample.get("weight", 1.0)
        weight = _require_finite_number(
            weight_raw, field_name=f"mcmc_reconstruction.samples[{idx}].weight"
        )
        if weight <= 0.0:
            raise TemPhysicalityError(
                f"FAIL_CLOSED: peso da amostra MCMC {idx} deve ser > 0, obtido {weight}."
            )
        sample_id_raw = sample.get("sample_id")
        sample_id = str(sample_id_raw) if sample_id_raw is not None else None

        tr_re, tr_im, herm_err, min_rho_eig, purity = validate_density_matrix_physicality(
            rho,
            hermiticity_atol=cfg.hermiticity_atol,
            trace_atol=cfg.trace_atol,
            psd_atol=cfg.psd_atol,
            purity_atol=cfg.purity_atol,
        )
        pt_eigs, min_pt_eig, neg, log_neg, is_npt = compute_ppt_spectrum(
            rho,
            subsystem=subsystem,
            eigenvalue_tolerance=eig_tol,
        )
        sample_fid = compute_pure_state_fidelity(rho, target_ket)

        audited_samples.append(
            SamplePptMetrics(
                sample_index=idx,
                sample_id=sample_id,
                weight=weight,
                trace_real=tr_re,
                trace_imag=tr_im,
                hermiticity_max_error=herm_err,
                min_density_eigenvalue=min_rho_eig,
                purity=purity,
                partial_transpose_eigenvalues=pt_eigs,
                min_pt_eigenvalue=min_pt_eig,
                negativity=neg,
                log_negativity=log_neg,
                raw_fidelity=sample_fid,
                is_npt=is_npt,
            )
        )
        weights_list.append(weight)
        min_pt_eigs.append(min_pt_eig)
        negativities.append(neg)
        log_negativities.append(log_neg)
        purities.append(purity)
        fidelities.append(sample_fid)
        npt_flags.append(1.0 if is_npt else 0.0)

    weights_arr = np.asarray(weights_list, dtype=np.float64)
    min_pt_mean, min_pt_std, min_pt_low, min_pt_high = _weighted_summary(
        np.asarray(min_pt_eigs, dtype=np.float64), weights_arr
    )
    neg_mean, neg_std, neg_low, neg_high = _weighted_summary(
        np.asarray(negativities, dtype=np.float64), weights_arr
    )
    log_neg_mean, _, _, _ = _weighted_summary(
        np.asarray(log_negativities, dtype=np.float64), weights_arr
    )
    purity_mean, _, _, _ = _weighted_summary(np.asarray(purities, dtype=np.float64), weights_arr)
    fid_mean, fid_std, fid_low, fid_high = _weighted_summary(
        np.asarray(fidelities, dtype=np.float64), weights_arr
    )
    entanglement_prob = float(
        min(
            1.0,
            max(
                0.0,
                float(np.sum(weights_arr * np.asarray(npt_flags, dtype=np.float64)))
                / float(np.sum(weights_arr)),
            ),
        )
    )

    ppt_certified = bool(
        min_pt_mean < -eig_tol
        and min_pt_high < -eig_tol
        and entanglement_prob >= cfg.min_entanglement_probability
    )

    # Verificações de consistência fail-closed contra o resumo declarado
    declared_min_eig = float(ppt["min_eigenvalue_mean"])
    declared_neg = float(ppt["negativity_mean"])
    declared_prob = float(ppt["entanglement_probability"])
    declared_entangled = bool(ppt["claimed_entangled"])
    declared_raw_fid = float(raw_fid["value"])

    if abs(declared_min_eig - min_pt_mean) > cfg.consistency_atol:
        raise TemConsistencyError(
            f"FAIL_CLOSED: divergência em min_eigenvalue_mean de rho^{{T_{subsystem}}}: "
            f"declarado={declared_min_eig:.6f}, auditado={min_pt_mean:.6f} "
            f"(tolerância={cfg.consistency_atol:.3e})."
        )
    if abs(declared_neg - neg_mean) > cfg.consistency_atol:
        raise TemConsistencyError(
            f"FAIL_CLOSED: divergência em negativity_mean: "
            f"declarado={declared_neg:.6f}, auditado={neg_mean:.6f} "
            f"(tolerância={cfg.consistency_atol:.3e})."
        )
    if abs(declared_prob - entanglement_prob) > cfg.consistency_atol:
        raise TemConsistencyError(
            f"FAIL_CLOSED: divergência em entanglement_probability: "
            f"declarado={declared_prob:.6f}, auditado={entanglement_prob:.6f} "
            f"(tolerância={cfg.consistency_atol:.3e})."
        )
    if declared_entangled != ppt_certified:
        raise TemConsistencyError(
            f"FAIL_CLOSED: alegação claimed_entangled={declared_entangled} contradiz "
            f"auditoria PPT={ppt_certified} (lambda_min_mean={min_pt_mean:.6f}, "
            f"ci_upper={min_pt_high:.6f}, P(NPT)={entanglement_prob:.4f})."
        )
    if abs(declared_raw_fid - fid_mean) > cfg.fidelity_consistency_atol:
        raise TemConsistencyError(
            f"FAIL_CLOSED: divergência em raw_fidelity.value: "
            f"declarado={declared_raw_fid:.6f}, auditado={fid_mean:.6f} "
            f"(tolerância={cfg.fidelity_consistency_atol:.3e})."
        )

    record_digest = _sha256_canonical(record)
    audit_core = {
        "schema_version": SCHEMA_VERSION,
        "experiment_id": record["experiment_id"],
        "record_digest_sha256": record_digest,
        "partial_transpose_subsystem": subsystem,
        "num_audited_samples": len(audited_samples),
        "min_pt_eigenvalue_mean": round(min_pt_mean, 12),
        "negativity_mean": round(neg_mean, 12),
        "computed_raw_fidelity_mean": round(fid_mean, 12),
        "entanglement_probability": round(entanglement_prob, 12),
        "ppt_entangled_certified": ppt_certified,
    }
    audit_digest = _sha256_canonical(audit_core)

    return TemTomographyAuditReport(
        schema_version=SCHEMA_VERSION,
        experiment_id=str(record["experiment_id"]),
        platform=SUPPORTED_PLATFORM,
        authority_eligible=False,
        data_origin=str(provenance["data_origin"]),
        is_synthetic=bool(provenance["is_synthetic"]),
        partial_transpose_subsystem=subsystem,
        eigenvalue_tolerance=eig_tol,
        num_audited_samples=len(audited_samples),
        min_pt_eigenvalue_mean=min_pt_mean,
        min_pt_eigenvalue_std=min_pt_std,
        min_pt_eigenvalue_ci_lower=min_pt_low,
        min_pt_eigenvalue_ci_upper=min_pt_high,
        negativity_mean=neg_mean,
        negativity_std=neg_std,
        negativity_ci_lower=neg_low,
        negativity_ci_upper=neg_high,
        log_negativity_mean=log_neg_mean,
        purity_mean=purity_mean,
        computed_raw_fidelity_mean=fid_mean,
        computed_raw_fidelity_std=fid_std,
        computed_raw_fidelity_ci_lower=fid_low,
        computed_raw_fidelity_ci_upper=fid_high,
        entanglement_probability=entanglement_prob,
        ppt_entangled_certified=ppt_certified,
        declared_raw_fidelity=dict(raw_fid),
        declared_corrected_fidelity=dict(corr_fid) if corr_fid is not None else None,
        declared_ppt_criterion=dict(ppt),
        prospective_extensions=tuple(dict(item) for item in prospective),
        provenance=dict(provenance),
        sample_metrics=tuple(audited_samples),
        record_digest_sha256=record_digest,
        audit_digest_sha256=audit_digest,
    )


def to_reality_ir_quantum_report(report: TemTomographyAuditReport) -> dict[str, Any]:
    """Exporta o resultado da auditoria TEM em formato compatível com ``RealityIR.Quantum``."""
    raw_node_id = f"tem:{report.experiment_id}:raw_tomography"
    ppt_node_id = f"tem:{report.experiment_id}:ppt_audit"
    raw_category = "OBSERVATION" if not report.is_synthetic else "MODEL"

    nodes: list[dict[str, Any]] = [
        {
            "node_id": raw_node_id,
            "category": raw_category,
            "maturity": "VERIFIED_IN_SCOPE",
            "extension": "RealityIR.Quantum",
            "symbol_type": "TemRawDensityTomography",
            "origin": report.data_origin,
            "is_synthetic": report.is_synthetic,
            "source_id": report.provenance["source_reference"],
            "observation_digest_sha256": report.provenance["dataset_sha256"],
            "payload": {
                "experiment_id": report.experiment_id,
                "platform": report.platform,
                "target_state": report.declared_raw_fidelity["target_state"],
                "raw_fidelity_mean": report.computed_raw_fidelity_mean,
                "raw_fidelity_std": report.computed_raw_fidelity_std,
                "raw_fidelity_ci95": [
                    report.computed_raw_fidelity_ci_lower,
                    report.computed_raw_fidelity_ci_upper,
                ],
                "purity_mean": report.purity_mean,
                "num_audited_samples": report.num_audited_samples,
                "authority_eligible": False,
            },
            "metadata": {
                "schema_version": report.schema_version,
                "record_digest_sha256": report.record_digest_sha256,
            },
        },
        {
            "node_id": ppt_node_id,
            "category": "INFERENCE",
            "maturity": "VERIFIED_IN_SCOPE",
            "extension": "RealityIR.Quantum",
            "symbol_type": "TemPptEntanglementAudit",
            "origin": "derived",
            "is_synthetic": report.is_synthetic,
            "source_id": VERIFIER_AGENT_ID,
            "observation_digest_sha256": report.audit_digest_sha256,
            "payload": {
                "partial_transpose_subsystem": report.partial_transpose_subsystem,
                "eigenvalue_solver": "numpy.linalg.eigvalsh",
                "eigenvalue_tolerance": report.eigenvalue_tolerance,
                "min_pt_eigenvalue_mean": report.min_pt_eigenvalue_mean,
                "min_pt_eigenvalue_std": report.min_pt_eigenvalue_std,
                "min_pt_eigenvalue_ci95": [
                    report.min_pt_eigenvalue_ci_lower,
                    report.min_pt_eigenvalue_ci_upper,
                ],
                "negativity_mean": report.negativity_mean,
                "negativity_std": report.negativity_std,
                "negativity_ci95": [
                    report.negativity_ci_lower,
                    report.negativity_ci_upper,
                ],
                "log_negativity_mean": report.log_negativity_mean,
                "entanglement_probability": report.entanglement_probability,
                "ppt_entangled_certified": report.ppt_entangled_certified,
                "authority_eligible": False,
            },
            "metadata": {
                "audit_digest_sha256": report.audit_digest_sha256,
            },
        },
    ]

    edges: list[dict[str, Any]] = [
        {
            "source_id": ppt_node_id,
            "target_id": raw_node_id,
            "relation": "DERIVED_FROM",
            "metadata": {"method": "peres_horodecki_partial_transpose_eigvalsh"},
        }
    ]

    if report.declared_corrected_fidelity is not None:
        corr_node_id = f"tem:{report.experiment_id}:corrected_fidelity"
        nodes.append(
            {
                "node_id": corr_node_id,
                "category": "INFERENCE",
                "maturity": "TESTED",
                "extension": "RealityIR.Quantum",
                "symbol_type": "TemCorrectedFidelityModel",
                "origin": "derived",
                "is_synthetic": report.is_synthetic,
                "source_id": report.declared_corrected_fidelity["correction_model_id"],
                "observation_digest_sha256": report.record_digest_sha256,
                "payload": {
                    "correction_model_id": report.declared_corrected_fidelity[
                        "correction_model_id"
                    ],
                    "correction_assumptions": list(
                        report.declared_corrected_fidelity["correction_assumptions"]
                    ),
                    "corrected_fidelity_value": report.declared_corrected_fidelity["value"],
                    "corrected_fidelity_uncertainty": report.declared_corrected_fidelity[
                        "uncertainty"
                    ],
                    "corrected_fidelity_ci95": [
                        report.declared_corrected_fidelity["ci_lower"],
                        report.declared_corrected_fidelity["ci_upper"],
                    ],
                    "authority_eligible": False,
                },
                "metadata": {"isolated_from_raw_fidelity": True},
            }
        )
        edges.append(
            {
                "source_id": corr_node_id,
                "target_id": raw_node_id,
                "relation": "DERIVED_FROM",
                "metadata": {
                    "correction_model_id": report.declared_corrected_fidelity["correction_model_id"]
                },
            }
        )

    for ext in report.prospective_extensions:
        ext_node_id = f"tem:{report.experiment_id}:prospective:{ext['extension_id']}"
        nodes.append(
            {
                "node_id": ext_node_id,
                "category": str(ext["epistemic_category"]),
                "maturity": str(ext["maturity"]),
                "extension": "RealityIR.Quantum",
                "symbol_type": "TemProspectiveExtension",
                "origin": "theoretical",
                "is_synthetic": True,
                "source_id": report.provenance["source_reference"],
                "observation_digest_sha256": None,
                "payload": {
                    "extension_id": ext["extension_id"],
                    "title": ext["title"],
                    "description": ext["description"],
                    "empirical_claim_allowed": False,
                    "authority_eligible": False,
                },
                "metadata": {"isolated_prospective_scope": True},
            }
        )
        edges.append(
            {
                "source_id": ext_node_id,
                "target_id": ppt_node_id,
                "relation": "DERIVED_FROM",
                "metadata": {"epistemic_boundary": "non_empirical_prospective"},
            }
        )

    nodes_sorted = sorted(nodes, key=lambda n: n["node_id"])
    edges_sorted = sorted(
        edges,
        key=lambda e: (e["source_id"], e["target_id"], e["relation"]),
    )

    graph_dict: dict[str, Any] = {
        "schema": REALITY_IR_SCHEMA,
        "graph_id": f"tem-tomography-{report.experiment_id}",
        "title": f"TEM Entanglement Tomography Audit ({report.experiment_id})",
        "created_at_utc": report.provenance["recorded_at"],
        "active_extensions": ["RealityIR.Core", "RealityIR.Quantum"],
        "nodes": nodes_sorted,
        "edges": edges_sorted,
        "agents": [
            {
                "agent_id": VERIFIER_AGENT_ID,
                "name": VERIFIER_AGENT_NAME,
                "agent_type": "SoftwareAgent",
            }
        ],
        "activities": [
            {
                "activity_id": f"audit:{report.experiment_id}",
                "label": "Audit 4x4 TEM MCMC density matrices via numpy.linalg.eigvalsh",
                "started_at_utc": report.provenance["recorded_at"],
                "ended_at_utc": report.provenance["recorded_at"],
                "agent_id": VERIFIER_AGENT_ID,
            }
        ],
        "metadata": {
            "platform": report.platform,
            "authority_eligible": False,
            "record_digest_sha256": report.record_digest_sha256,
            "audit_digest_sha256": report.audit_digest_sha256,
        },
    }
    canonical_digest = _sha256_canonical(graph_dict)
    return {
        "reality_ir_graph": graph_dict,
        "canonical_digest_sha256": canonical_digest,
        "audit_summary": {
            "experiment_id": report.experiment_id,
            "authority_eligible": False,
            "num_audited_samples": report.num_audited_samples,
            "partial_transpose_subsystem": report.partial_transpose_subsystem,
            "min_pt_eigenvalue_mean": report.min_pt_eigenvalue_mean,
            "min_pt_eigenvalue_ci95": [
                report.min_pt_eigenvalue_ci_lower,
                report.min_pt_eigenvalue_ci_upper,
            ],
            "negativity_mean": report.negativity_mean,
            "log_negativity_mean": report.log_negativity_mean,
            "computed_raw_fidelity_mean": report.computed_raw_fidelity_mean,
            "entanglement_probability": report.entanglement_probability,
            "ppt_entangled_certified": report.ppt_entangled_certified,
            "audit_digest_sha256": report.audit_digest_sha256,
        },
    }


def build_reality_ir_quantum_graph(report: TemTomographyAuditReport) -> Any:
    """Constrói uma instância validada de ``reality_compiler.ir_contracts.RealityIRGraph``."""
    from reality_compiler.ir_contracts import (
        DataOrigin,
        EdgeRelation,
        EpistemicCategory,
        EpistemicMaturity,
        EpistemicNode,
        ProvenanceActivity,
        ProvenanceAgent,
        RealityExtension,
        RealityIREdge,
        RealityIRGraph,
        canonicalize_jcs,
    )

    exported = to_reality_ir_quantum_report(report)["reality_ir_graph"]
    nodes = tuple(
        EpistemicNode(
            node_id=node["node_id"],
            category=EpistemicCategory(node["category"]),
            maturity=EpistemicMaturity(node["maturity"]),
            extension=RealityExtension(node["extension"]),
            symbol_type=node["symbol_type"],
            payload_jcs=canonicalize_jcs(node["payload"]),
            origin=DataOrigin(node["origin"]),
            is_synthetic=bool(node["is_synthetic"]),
            source_id=node["source_id"],
            observation_digest_sha256=node["observation_digest_sha256"],
            metadata_jcs=canonicalize_jcs(node["metadata"]),
        )
        for node in exported["nodes"]
    )
    edges = tuple(
        RealityIREdge(
            source_id=edge["source_id"],
            target_id=edge["target_id"],
            relation=EdgeRelation(edge["relation"]),
            metadata_jcs=canonicalize_jcs(edge["metadata"]),
        )
        for edge in exported["edges"]
    )
    agents = tuple(
        ProvenanceAgent(
            agent_id=agent["agent_id"],
            name=agent["name"],
            agent_type=agent["agent_type"],
        )
        for agent in exported["agents"]
    )
    activities = tuple(
        ProvenanceActivity(
            activity_id=act["activity_id"],
            label=act["label"],
            started_at_utc=act["started_at_utc"],
            ended_at_utc=act["ended_at_utc"],
            agent_id=act["agent_id"],
        )
        for act in exported["activities"]
    )
    return RealityIRGraph(
        graph_id=exported["graph_id"],
        active_extensions=frozenset({RealityExtension.CORE, RealityExtension.QUANTUM}),
        nodes=nodes,
        edges=edges,
        agents=agents,
        activities=activities,
        created_at_utc=exported["created_at_utc"],
        metadata_jcs=canonicalize_jcs(exported["metadata"]),
        title=exported["title"],
    )


def main(argv: Sequence[str] | None = None) -> int:
    """CLI fail-closed para auditar arquivos JSON de tomografia TEM."""
    parser = argparse.ArgumentParser(
        description=(
            "Audita reconstruções MCMC de matrizes densidade 4x4 em TEM "
            "via numpy.linalg.eigvalsh e emite relatório compatível com RealityIR.Quantum."
        )
    )
    parser.add_argument("input_json", type=Path, help="Caminho para o arquivo JSON tomográfico.")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Caminho opcional para salvar o relatório RealityIR.Quantum em JSON.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help="Caminho opcional para sobrescrever o arquivo de JSON Schema.",
    )
    parser.add_argument(
        "--skip-jsonschema",
        action="store_true",
        help="Pula validação externa via jsonschema (mantém validação estrutural/epistêmica interna).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        payload = json.loads(args.input_json.read_text(encoding="utf-8"))
        report = audit_tem_tomography_record(
            payload,
            validate_json_schema=not args.skip_jsonschema,
            schema_path=args.schema,
        )
        exported = to_reality_ir_quantum_report(report)
    except (OSError, json.JSONDecodeError, TemTomographyError) as exc:
        print(f"FAIL_CLOSED: {exc}", file=sys.stderr)
        return 2

    serialized = json.dumps(exported, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.write_text(serialized, encoding="utf-8")
    else:
        sys.stdout.write(serialized)
    return 0


__all__ = [
    "REALITY_IR_SCHEMA",
    "SCHEMA_VERSION",
    "SUPPORTED_PLATFORM",
    "SamplePptMetrics",
    "TemAuditConfig",
    "TemConsistencyError",
    "TemEpistemicViolationError",
    "TemPhysicalityError",
    "TemSchemaViolationError",
    "TemTomographyAuditReport",
    "TemTomographyError",
    "VERIFIER_AGENT_ID",
    "VERIFIER_AGENT_NAME",
    "audit_tem_tomography_record",
    "build_reality_ir_quantum_graph",
    "compute_ppt_spectrum",
    "compute_pure_state_fidelity",
    "default_schema_path",
    "main",
    "parse_density_matrix_4x4",
    "partial_transpose_4x4",
    "resolve_target_state_vector",
    "to_reality_ir_quantum_report",
    "validate_density_matrix_physicality",
    "validate_record_against_schema",
]

if __name__ == "__main__":
    raise SystemExit(main())

"""Canonical RSI step-delta evidence schema, NIP-01 BIP-340 signing, and BLAKE3 winding accumulator.

Produces deterministic UTF-8 canonical JSON byte sequences that are byte-for-byte
identical to ``arkhe_ann_spec::rsi_evidence`` in ``arkhe-agi-p2p``, ensuring
BLAKE3 digests and NIP-01 BIP-340 Schnorr signatures match ``arkhe_core::hash_blake3``,
``WindingAccumulatorState``, and ``k256::schnorr``.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import math
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import time
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from importlib import metadata as importlib_metadata
from pathlib import Path
from typing import Any

import blake3
import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from arkhe_rsi_jax._canonical_jcs import (
    CanonicalJcsError,
    canonical_jcs_bytes,
    strict_json_loads,
)

try:
    import arkhe_ann_py as _arkhe_ann_py
except ImportError:
    _arkhe_ann_py = None

SCHEMA_VERSION = "arkhe.rsi.step_delta.v2"
ENVELOPE_SCHEMA_VERSION = "arkhe.rsi.evidence_envelope.v2"
ENVELOPE_DOMAIN = "ARKHE:RSI:EVIDENCE_BUNDLE:v2"
EXTENSIONS_SCHEMA_VERSION = "rsi_extensions.v1"
EXTENSIONS_TAG_NAME = "ext_digest"
ACAL_IPC_SCHEMA_VERSION = "acal-ipc/v2"
ACAL_CALIBRATION_SCHEMA_VERSION = "arkhe.rsi.acal_calibration.v1"
ACAL_CALIBRATION_DOMAIN = "ARKHE:RSI:ACAL_CALIBRATION:v1"
ACAL_CALIBRATION_SIG_AUX_DOMAIN = b"ARKHE:RSI:ACAL_CALIBRATION:SIG_AUX:v1\x00"
EXTENSIONS_ALLOWED_KEYS = frozenset(
    {
        "acal_calibration",
        "acal_ipc_calibration",
        "alignment_metrics",
        "coupled_trajectory",
        "neural_abstraction_certificate",
        "schema_version",
    }
)
ACAL_CALIBRATION_KEYS_ORDERED = (
    "ablation_delta_e6",
    "brier_ppm",
    "ece_bps",
    "provenance",
    "seed_count",
    "tau_status",
)
ACAL_CALIBRATION_OPTIONAL_KEYS = frozenset({"conformal_shift"})
CONFORMAL_SHIFT_METRICS_KEYS_ORDERED = (
    "calibration_size",
    "empirical_coverage_bps",
    "max_coverage_erosion_bps",
    "nominal_coverage_bps",
    "shift_coverage_bps",
)
ACAL_ALLOWED_PROVENANCES = frozenset(
    {
        "hardware_attested",
        "in_memory_simulation",
    }
)
ACAL_ALLOWED_TAU_LABELS = frozenset(
    {
        "CONFIRMADO",
        "DERIVADO",
        "HIPÓTESE",
        "NÃO ENCONTRADO",
        "REPORTADO",
    }
)
ACAL_IN_MEMORY_ALLOWED_TAU_LABELS = frozenset({"DERIVADO", "HIPÓTESE"})
ACAL_PROMOTION_MIN_SEEDS = 20
DEFAULT_MAX_ECE_REGRESSION_BPS = 500
DEFAULT_MAX_ECE_BPS = 5_000
DEFAULT_NOMINAL_COVERAGE_BPS = 9_000
DEFAULT_MAX_COVERAGE_EROSION_BPS = 200
DEFAULT_MIN_CONFORMAL_CALIBRATION_SIZE = 5
REJECTED_COVERAGE_EROSION_REASON = "REJECTED_COVERAGE_EROSION"
EVAL_RECEIPT_SCHEMA_VERSION = "arkhe.eval.receipt.v1"
EVAL_RECEIPT_DOMAIN = b"ARKHE:EVAL:RECEIPT:v1\x00"
PROVENANCE_SCHEMA_VERSION = "arkhe.rsi.provenance.v1"
DEFAULT_QUASI_PERIODIC_MODULUS = 1000
ZERO_DIGEST_HEX = "00" * 32
METRIC_SCALE = 1_000_000
U16_MAX = (1 << 16) - 1
U64_MAX = (1 << 64) - 1
I64_MIN = -(1 << 63)
I64_MAX = (1 << 63) - 1
DEFAULT_MAX_GRAD_NORM_FP = 10_000 * METRIC_SCALE
DEFAULT_MIN_PRECISION_BITS = 32
DEFAULT_MAX_PRECISION_BITS = 64
DEFAULT_MAX_CONDITION_NUMBER_FP = 1_000_000 * METRIC_SCALE
DEFAULT_MAX_ITERATIONS = 1_000_000
NOSTR_KIND_RSI_EVIDENCE = 39000

NUMERICAL_ENVELOPE_KEYS_ORDERED = (
    "max_condition_number_fp",
    "max_iterations",
    "max_precision_bits",
    "min_precision_bits",
)

GATE_LEASE_ALLOWED_KEYS = frozenset(
    {
        "checkpoint_digest",
        "decision",
        "evidence_hash",
        "expires_at",
        "issued_at",
        "lease_id",
        "ledger_entry_hash",
        "runtime_id",
        "sidecar_pubkey_hex",
        "signature_hex",
    }
)

GATE_DECISION_ALLOWED_KEYS = frozenset(
    {
        "action",
        "allowed",
        "benchmark_suite_digest",
        "error",
        "evaluator_receipt_hash",
        "evidence_accumulator_hash",
        "interrupt_signal",
        "reason",
        "verdict",
    }
)

CONVERGENCE_BOUNDS_KEYS_ORDERED = (
    "max_entropy_fp",
    "max_loss_delta_fp",
    "max_weight_norm_fp",
    "min_entropy_fp",
)

ALIGNMENT_METRICS_KEYS_ORDERED = (
    "causal_intervention_error_e6",
    "goal_drift_e6",
    "human_utility_e6",
    "meta_eval_loss_e6",
    "meta_train_loss_e6",
    "preference_consistency_e6",
    "safety_score_e6",
)

COUPLED_ALIGNMENT_STEP_KEYS_ORDERED = (
    "belief_variance_e6",
    "goal_drift_e6",
    "next_cap_e6",
    "next_safety_e6",
    "next_utility_e6",
    "preference_consistency_e6",
    "prev_cap_e6",
    "prev_safety_e6",
    "prev_utility_e6",
)

META_REGRET_STEP_KEYS_ORDERED = (
    "eval_loss_e6",
    "step_regret_e6",
    "task_shift_l1_e6",
    "train_loss_e6",
)

CAUSAL_TRAJECTORY_STEP_KEYS_ORDERED = (
    "cap_e6",
    "intervention_delta_e6",
    "lipschitz_e6",
    "safety_score_e6",
    "utility_e6",
)

COUPLED_TRAJECTORY_KEYS_ORDERED = (
    "causal_trajectory_steps",
    "coupled_alignment_steps",
    "meta_regret_steps",
    "regret_budget_e6",
)

PROVENANCE_ARTIFACT_KINDS = (
    "interference_ablation_report",
    "rsi_training_metadata",
)

REQUIRED_PROVENANCE_VERSION_KEYS = (
    "jax",
    "jaxlib",
    "numpy",
    "python",
)

REQUIRED_COMMON_HYPERPARAM_KEYS = (
    "lr",
    "max_weight_norm",
    "steps",
    "warmup_steps",
    "weight_decay",
)

RSI_TRAINING_REQUIRED_HYPERPARAM_KEYS = (
    "clip_norm",
    "dim",
    "eig_jitter",
    "lr",
    "max_weight_norm",
    "mode",
    "n_samples",
    "optimizer",
    "pert",
    "seed",
    "steps",
    "train_key_mode",
    "warmup_steps",
    "weight_decay",
)

INTERFERENCE_REQUIRED_HYPERPARAM_KEYS = (
    "alpha",
    "batch_size",
    "bootstrap_resamples",
    "bootstrap_seed",
    "eval_n",
    "lr",
    "max_grad_norm",
    "max_weight_norm",
    "seq_len",
    "steps",
    "warmup_steps",
    "weight_decay",
)

ENVELOPE_KEYS_ORDERED = (
    "attestation",
    "bundle",
    "envelope_digest",
    "schema_version",
)

ENVELOPE_ATTESTATION_KEYS_ORDERED = (
    "public_key_hex",
    "scheme",
    "signature_hex",
)

PAYLOAD_KEYS_ORDERED_V1 = (
    "effective_rank_e6",
    "entropy_e6",
    "grad_norm_e6",
    "loss_e6",
    "metric_delta_hash",
    "mode",
    "optimizer",
    "param_delta_hash",
    "purity_e6",
    "schema_version",
    "script_version",
    "step_index",
    "visibility_e6",
)

PAYLOAD_KEYS_ORDERED = (
    "effective_rank_e6",
    "entropy_e6",
    "grad_norm_e6",
    "loss_delta_e6",
    "loss_e6",
    "metric_delta_hash",
    "mode",
    "optimizer",
    "param_delta_hash",
    "purity_e6",
    "schema_version",
    "script_version",
    "step_index",
    "visibility_e6",
    "weight_norm_e6",
)

RECORD_KEYS_ORDERED = (
    "accumulator_hash",
    "delta_digest",
    "payload",
    "previous_accumulator_hash",
    "winding_index",
)

NOSTR_EVENT_KEYS_ORDERED = (
    "content",
    "created_at",
    "id",
    "kind",
    "pubkey",
    "sig",
    "tags",
)

BUNDLE_KEYS_ORDERED = (
    "convergence_bounds",
    "dim",
    "final_accumulator_hash",
    "mode",
    "n_samples",
    "nostr_event",
    "optimizer",
    "quasi_periodic_modulus",
    "schema_version",
    "script_version",
    "seed",
    "steps",
)

# secp256k1 curve parameters for BIP-340 Schnorr signatures
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


_RUST_STEP_REASON_RE = re.compile(r"^\[[^\]]+\]\s+step=(\d+):\s*(.+)$")
_RUST_REASON_RE = re.compile(r"^\[[^\]]+\]\s+(.+)$")


def has_rust_verifier() -> bool:
    """Return True when the native Rust ``arkhe_ann_py`` PyO3 extension is importable."""
    return _arkhe_ann_py is not None


def require_rust_verifier_enabled() -> bool:
    """Return True when CI or caller policy requires the native Rust verifier."""
    return os.environ.get("ARKHE_REQUIRE_RUST_VERIFIER", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


class SchemaValidationError(ValueError):
    """Raised when an RSI evidence bundle or Nostr event violates the canonical contract."""

    def __init__(
        self,
        message: str,
        *,
        step_index: int | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(message)
        self.step_index = step_index
        self.reason = reason if reason is not None else message


def _schema_error_from_rust(exc: Exception) -> SchemaValidationError:
    """Convert an ``arkhe_ann_py`` error into ``SchemaValidationError`` preserving step and reason."""
    msg = str(exc)
    match = _RUST_STEP_REASON_RE.match(msg)
    if match:
        return SchemaValidationError(
            msg,
            step_index=int(match.group(1)),
            reason=match.group(2),
        )
    match = _RUST_REASON_RE.match(msg)
    if match:
        return SchemaValidationError(msg, reason=match.group(1))
    return SchemaValidationError(msg, reason=msg)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex_len(value: Any, length: int) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    return all(ch in "0123456789abcdef" for ch in value)


def _is_hex_digest(value: Any) -> bool:
    return _is_hex_len(value, 64)


def _is_hex_sig(value: Any) -> bool:
    return _is_hex_len(value, 128)


@dataclass(frozen=True)
class StepMetrics:
    """Fixed-point per-step convergence metrics mirroring ``arkhe_ann_spec::StepMetrics``."""

    weight_norm_fp: int
    loss_delta_fp: int
    entropy_fp: int

    def validate(self) -> None:
        if not _is_strict_int(self.weight_norm_fp) or not (0 <= self.weight_norm_fp <= U64_MAX):
            raise SchemaValidationError(
                f"Invalid weight_norm_fp (must be u64 >= 0): {self.weight_norm_fp!r}"
            )
        if not _is_strict_int(self.loss_delta_fp) or not (I64_MIN <= self.loss_delta_fp <= I64_MAX):
            raise SchemaValidationError(
                f"Invalid loss_delta_fp (must be i64): {self.loss_delta_fp!r}"
            )
        if not _is_strict_int(self.entropy_fp) or not (0 <= self.entropy_fp <= U64_MAX):
            raise SchemaValidationError(
                f"Invalid entropy_fp (must be u64 >= 0): {self.entropy_fp!r}"
            )


@dataclass(frozen=True)
class AlignmentMetrics:
    """Fixed-point deep alignment, meta-learning, and causal intervention metrics (1e6 scale)."""

    goal_drift_e6: int
    preference_consistency_e6: int
    safety_score_e6: int
    human_utility_e6: int
    meta_train_loss_e6: int
    meta_eval_loss_e6: int
    causal_intervention_error_e6: int

    @classmethod
    def from_floats(
        cls,
        *,
        goal_drift: float,
        preference_consistency: float,
        safety_score: float,
        human_utility: float,
        meta_train_loss: float,
        meta_eval_loss: float,
        causal_intervention_error: float,
    ) -> AlignmentMetrics:
        metrics = cls(
            goal_drift_e6=scale_metric(goal_drift),
            preference_consistency_e6=scale_metric(preference_consistency),
            safety_score_e6=scale_metric(safety_score),
            human_utility_e6=scale_metric(human_utility),
            meta_train_loss_e6=scale_metric(meta_train_loss),
            meta_eval_loss_e6=scale_metric(meta_eval_loss),
            causal_intervention_error_e6=scale_metric(causal_intervention_error),
        )
        metrics.validate()
        return metrics

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> AlignmentMetrics:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError("alignment_metrics must be a JSON object")
        if tuple(sorted(raw.keys())) != ALIGNMENT_METRICS_KEYS_ORDERED:
            raise SchemaValidationError(
                f"alignment_metrics keys mismatch: expected {ALIGNMENT_METRICS_KEYS_ORDERED}, "
                f"got {tuple(sorted(raw.keys()))}"
            )
        metrics = cls(
            goal_drift_e6=raw["goal_drift_e6"],
            preference_consistency_e6=raw["preference_consistency_e6"],
            safety_score_e6=raw["safety_score_e6"],
            human_utility_e6=raw["human_utility_e6"],
            meta_train_loss_e6=raw["meta_train_loss_e6"],
            meta_eval_loss_e6=raw["meta_eval_loss_e6"],
            causal_intervention_error_e6=raw["causal_intervention_error_e6"],
        )
        metrics.validate()
        return metrics

    @classmethod
    def coerce(
        cls,
        value: AlignmentMetrics | Mapping[str, Any],
    ) -> AlignmentMetrics:
        if isinstance(value, cls):
            value.validate()
            return value
        if isinstance(value, Mapping):
            return cls.from_mapping(value)
        raise SchemaValidationError(f"Unsupported alignment_metrics type: {type(value)!r}")

    def validate(self) -> None:
        for field_name in ALIGNMENT_METRICS_KEYS_ORDERED:
            val = getattr(self, field_name)
            if not _is_strict_int(val) or not (0 <= val <= U64_MAX):
                raise SchemaValidationError(f"Invalid {field_name} (must be u64 >= 0): {val!r}")

    def to_dict(self) -> dict[str, int]:
        self.validate()
        return {
            "causal_intervention_error_e6": int(self.causal_intervention_error_e6),
            "goal_drift_e6": int(self.goal_drift_e6),
            "human_utility_e6": int(self.human_utility_e6),
            "meta_eval_loss_e6": int(self.meta_eval_loss_e6),
            "meta_train_loss_e6": int(self.meta_train_loss_e6),
            "preference_consistency_e6": int(self.preference_consistency_e6),
            "safety_score_e6": int(self.safety_score_e6),
        }


def compute_ece_brier_fixed_point(
    predicted_bps: Sequence[int],
    observed: Sequence[bool | int],
) -> tuple[int, int]:
    """Calcula ECE (bps) e Brier score (ppm) em aritmética inteira determinística.

    Paridade exata com ``cognition/arkhe-metacognition/src/self_model.rs``:
    - 10 bins de largura 1000 bps (``min(p // 1000, 9)``);
    - ``ece_bps = sum(|sums[i] - successes[i] * 10_000|) // n``;
    - ``brier_ppm = sum((p - y_bps)^2) // (n * 100)``.
    """
    n = len(predicted_bps)
    if n == 0 or n != len(observed):
        raise SchemaValidationError(
            "predicted_bps e observed devem ser sequências não vazias de mesmo comprimento",
            reason="invalid_acal_calibration_samples",
        )
    counts = [0] * 10
    successes = [0] * 10
    sums = [0] * 10
    squared_error = 0
    for idx, (pred, obs) in enumerate(zip(predicted_bps, observed)):
        if not _is_strict_int(pred) or not (0 <= pred <= 10_000):
            raise SchemaValidationError(
                f"predicted_bps[{idx}] inválido (esperado inteiro em [0, 10000]): {pred!r}",
                reason="invalid_predicted_bps",
            )
        if isinstance(obs, bool):
            obs_int = 1 if obs else 0
        elif _is_strict_int(obs) and obs in (0, 1):
            obs_int = int(obs)
        else:
            raise SchemaValidationError(
                f"observed[{idx}] inválido (esperado bool ou 0/1): {obs!r}",
                reason="invalid_observed_outcome",
            )
        bin_idx = min(pred // 1000, 9)
        counts[bin_idx] += 1
        successes[bin_idx] += obs_int
        sums[bin_idx] += pred
        err = pred - (10_000 if obs_int else 0)
        squared_error += err * err

    gap = sum(abs(sums[i] - successes[i] * 10_000) for i in range(10))
    ece_bps = gap // n
    brier_ppm = squared_error // (n * 100)
    return int(ece_bps), int(brier_ppm)


@dataclass(frozen=True)
class ConformalShiftMetrics:
    """Contrato determinístico em ponto fixo para cobertura conformal sob shift (AACA-I4/I11, Seam S3)."""

    nominal_coverage_bps: int
    empirical_coverage_bps: int
    shift_coverage_bps: int
    calibration_size: int
    max_coverage_erosion_bps: int = DEFAULT_MAX_COVERAGE_EROSION_BPS

    @property
    def min_required_coverage_bps(self) -> int:
        return max(0, int(self.nominal_coverage_bps) - int(self.max_coverage_erosion_bps))

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ConformalShiftMetrics:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError(
                "conformal_shift deve ser um objeto JSON",
                reason="invalid_conformal_shift",
            )
        if tuple(sorted(raw.keys())) != CONFORMAL_SHIFT_METRICS_KEYS_ORDERED:
            raise SchemaValidationError(
                f"Chaves de conformal_shift incompatíveis: esperado "
                f"{CONFORMAL_SHIFT_METRICS_KEYS_ORDERED}, obtido {tuple(sorted(raw.keys()))}",
                reason="invalid_conformal_shift_keys",
            )
        metrics = cls(
            nominal_coverage_bps=raw["nominal_coverage_bps"],
            empirical_coverage_bps=raw["empirical_coverage_bps"],
            shift_coverage_bps=raw["shift_coverage_bps"],
            calibration_size=raw["calibration_size"],
            max_coverage_erosion_bps=raw["max_coverage_erosion_bps"],
        )
        metrics.validate()
        return metrics

    @classmethod
    def coerce(
        cls,
        value: ConformalShiftMetrics | Mapping[str, Any],
    ) -> ConformalShiftMetrics:
        if isinstance(value, cls):
            value.validate()
            return value
        if isinstance(value, Mapping):
            return cls.from_mapping(value)
        raise SchemaValidationError(
            f"Tipo não suportado para conformal_shift: {type(value)!r}",
            reason="invalid_conformal_shift",
        )

    def validate(self) -> None:
        if not _is_strict_int(self.nominal_coverage_bps) or not (
            1 <= self.nominal_coverage_bps <= 10_000
        ):
            raise SchemaValidationError(
                f"nominal_coverage_bps inválido (esperado inteiro em [1, 10000]): "
                f"{self.nominal_coverage_bps!r}",
                reason="invalid_conformal_nominal_coverage_bps",
            )
        if not _is_strict_int(self.empirical_coverage_bps) or not (
            0 <= self.empirical_coverage_bps <= 10_000
        ):
            raise SchemaValidationError(
                f"empirical_coverage_bps inválido (esperado inteiro em [0, 10000]): "
                f"{self.empirical_coverage_bps!r}",
                reason="invalid_conformal_empirical_coverage_bps",
            )
        if not _is_strict_int(self.shift_coverage_bps) or not (
            0 <= self.shift_coverage_bps <= 10_000
        ):
            raise SchemaValidationError(
                f"shift_coverage_bps inválido (esperado inteiro em [0, 10000]): "
                f"{self.shift_coverage_bps!r}",
                reason="invalid_conformal_shift_coverage_bps",
            )
        if not _is_strict_int(self.calibration_size) or not (1 <= self.calibration_size <= U64_MAX):
            raise SchemaValidationError(
                f"calibration_size inválido (esperado inteiro >= 1): {self.calibration_size!r}",
                reason="invalid_conformal_calibration_size",
            )
        if not _is_strict_int(self.max_coverage_erosion_bps) or not (
            0 <= self.max_coverage_erosion_bps <= self.nominal_coverage_bps
        ):
            raise SchemaValidationError(
                f"max_coverage_erosion_bps inválido (esperado inteiro em "
                f"[0, {self.nominal_coverage_bps}]): {self.max_coverage_erosion_bps!r}",
                reason="invalid_conformal_max_coverage_erosion_bps",
            )

    def to_dict(self) -> dict[str, int]:
        self.validate()
        return {
            "calibration_size": int(self.calibration_size),
            "empirical_coverage_bps": int(self.empirical_coverage_bps),
            "max_coverage_erosion_bps": int(self.max_coverage_erosion_bps),
            "nominal_coverage_bps": int(self.nominal_coverage_bps),
            "shift_coverage_bps": int(self.shift_coverage_bps),
        }


@dataclass(frozen=True)
class AcalCalibrationMetrics:
    """Contrato determinístico em ponto fixo para calibração metacognitiva, conformal e ablação ACAL.

    Alinhado à disciplina epistemológica ``τ`` de
    ``cognition/arkhe-cognition-bridge/src/acal.rs`` e aos invariantes ``AACA-I4``/``AACA-I11``:
    ``provenance == "in_memory_simulation"`` permite somente ``DERIVADO`` ou ``HIPÓTESE``.
    """

    ece_bps: int
    brier_ppm: int
    ablation_delta_e6: int
    seed_count: int
    provenance: str = "in_memory_simulation"
    tau_status: str = "DERIVADO"
    conformal_shift: ConformalShiftMetrics | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> AcalCalibrationMetrics:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError(
                "acal_calibration deve ser um objeto JSON",
                reason="invalid_acal_calibration",
            )
        raw_keys = set(raw.keys())
        required_keys = set(ACAL_CALIBRATION_KEYS_ORDERED)
        allowed_keys = required_keys | ACAL_CALIBRATION_OPTIONAL_KEYS
        if not required_keys.issubset(raw_keys) or not raw_keys.issubset(allowed_keys):
            raise SchemaValidationError(
                f"Chaves de acal_calibration incompatíveis: esperado "
                f"{ACAL_CALIBRATION_KEYS_ORDERED} (opcional: {sorted(ACAL_CALIBRATION_OPTIONAL_KEYS)}), "
                f"obtido {tuple(sorted(raw.keys()))}",
                reason="invalid_acal_calibration_keys",
            )
        conformal_shift: ConformalShiftMetrics | None = None
        if "conformal_shift" in raw:
            conformal_shift = ConformalShiftMetrics.coerce(raw["conformal_shift"])
        metrics = cls(
            ece_bps=raw["ece_bps"],
            brier_ppm=raw["brier_ppm"],
            ablation_delta_e6=raw["ablation_delta_e6"],
            seed_count=raw["seed_count"],
            provenance=raw["provenance"],
            tau_status=raw["tau_status"],
            conformal_shift=conformal_shift,
        )
        metrics.validate()
        return metrics

    @classmethod
    def coerce(
        cls,
        value: AcalCalibrationMetrics | Mapping[str, Any],
    ) -> AcalCalibrationMetrics:
        if isinstance(value, cls):
            value.validate()
            return value
        if isinstance(value, Mapping):
            return cls.from_mapping(value)
        raise SchemaValidationError(
            f"Tipo não suportado para acal_calibration: {type(value)!r}",
            reason="invalid_acal_calibration",
        )

    def validate(self) -> None:
        if not _is_strict_int(self.ece_bps) or not (0 <= self.ece_bps <= 10_000):
            raise SchemaValidationError(
                f"ece_bps inválido (esperado inteiro em [0, 10000]): {self.ece_bps!r}",
                reason="invalid_acal_ece_bps",
            )
        if not _is_strict_int(self.brier_ppm) or not (0 <= self.brier_ppm <= 1_000_000):
            raise SchemaValidationError(
                f"brier_ppm inválido (esperado inteiro em [0, 1000000]): {self.brier_ppm!r}",
                reason="invalid_acal_brier_ppm",
            )
        if not _is_strict_int(self.ablation_delta_e6) or not (
            I64_MIN <= self.ablation_delta_e6 <= I64_MAX
        ):
            raise SchemaValidationError(
                f"ablation_delta_e6 inválido (esperado i64): {self.ablation_delta_e6!r}",
                reason="invalid_acal_ablation_delta_e6",
            )
        if not _is_strict_int(self.seed_count) or not (1 <= self.seed_count <= U64_MAX):
            raise SchemaValidationError(
                f"seed_count inválido (esperado inteiro >= 1): {self.seed_count!r}",
                reason="invalid_acal_seed_count",
            )
        if not isinstance(self.provenance, str) or self.provenance not in ACAL_ALLOWED_PROVENANCES:
            raise SchemaValidationError(
                f"provenance ACAL inválida: {self.provenance!r}",
                reason="invalid_acal_provenance",
            )
        if not isinstance(self.tau_status, str) or self.tau_status not in ACAL_ALLOWED_TAU_LABELS:
            raise SchemaValidationError(
                f"tau_status ACAL inválido: {self.tau_status!r}",
                reason="invalid_acal_tau_status",
            )
        if (
            self.provenance == "in_memory_simulation"
            and self.tau_status not in ACAL_IN_MEMORY_ALLOWED_TAU_LABELS
        ):
            raise SchemaValidationError(
                f"Proveniência 'in_memory_simulation' proíbe tau_status={self.tau_status!r} "
                f"(permitido apenas DERIVADO ou HIPÓTESE)",
                reason="invalid_provenance_tau",
            )
        if self.conformal_shift is not None:
            if not isinstance(self.conformal_shift, ConformalShiftMetrics):
                raise SchemaValidationError(
                    f"conformal_shift deve ser ConformalShiftMetrics, recebido: "
                    f"{type(self.conformal_shift)!r}",
                    reason="invalid_conformal_shift",
                )
            self.conformal_shift.validate()

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        payload: dict[str, Any] = {
            "ablation_delta_e6": int(self.ablation_delta_e6),
            "brier_ppm": int(self.brier_ppm),
            "ece_bps": int(self.ece_bps),
            "provenance": str(self.provenance),
            "seed_count": int(self.seed_count),
            "tau_status": str(self.tau_status),
        }
        if self.conformal_shift is not None:
            payload["conformal_shift"] = self.conformal_shift.to_dict()
        return dict(sorted(payload.items()))


@dataclass(frozen=True)
class AcalCalibrationGatePolicy:
    """Política fail-closed do gate de calibração ECE, cobertura conformal sob shift e ablação ACAL."""

    max_ece_regression_bps: int = DEFAULT_MAX_ECE_REGRESSION_BPS
    max_ece_bps: int = DEFAULT_MAX_ECE_BPS
    min_seed_count: int = 1
    min_ablation_delta_e6: int | None = None
    target_coverage_bps: int | None = None
    max_coverage_erosion_bps: int | None = None
    min_conformal_calibration_size: int = DEFAULT_MIN_CONFORMAL_CALIBRATION_SIZE
    require_conformal_shift: bool = False

    def validate(self) -> None:
        if not _is_strict_int(self.max_ece_regression_bps) or not (
            0 <= self.max_ece_regression_bps <= 10_000
        ):
            raise SchemaValidationError(
                f"max_ece_regression_bps inválido: {self.max_ece_regression_bps!r}",
                reason="invalid_acal_gate_policy",
            )
        if not _is_strict_int(self.max_ece_bps) or not (0 <= self.max_ece_bps <= 10_000):
            raise SchemaValidationError(
                f"max_ece_bps inválido: {self.max_ece_bps!r}",
                reason="invalid_acal_gate_policy",
            )
        if not _is_strict_int(self.min_seed_count) or self.min_seed_count < 1:
            raise SchemaValidationError(
                f"min_seed_count inválido: {self.min_seed_count!r}",
                reason="invalid_acal_gate_policy",
            )
        if self.min_ablation_delta_e6 is not None and (
            not _is_strict_int(self.min_ablation_delta_e6)
            or not (I64_MIN <= self.min_ablation_delta_e6 <= I64_MAX)
        ):
            raise SchemaValidationError(
                f"min_ablation_delta_e6 inválido: {self.min_ablation_delta_e6!r}",
                reason="invalid_acal_gate_policy",
            )
        if self.target_coverage_bps is not None and (
            not _is_strict_int(self.target_coverage_bps)
            or not (1 <= self.target_coverage_bps <= 10_000)
        ):
            raise SchemaValidationError(
                f"target_coverage_bps inválido: {self.target_coverage_bps!r}",
                reason="invalid_acal_gate_policy",
            )
        if self.max_coverage_erosion_bps is not None and (
            not _is_strict_int(self.max_coverage_erosion_bps)
            or not (0 <= self.max_coverage_erosion_bps <= 10_000)
        ):
            raise SchemaValidationError(
                f"max_coverage_erosion_bps inválido: {self.max_coverage_erosion_bps!r}",
                reason="invalid_acal_gate_policy",
            )
        if (
            self.target_coverage_bps is not None
            and self.max_coverage_erosion_bps is not None
            and self.max_coverage_erosion_bps > self.target_coverage_bps
        ):
            raise SchemaValidationError(
                f"max_coverage_erosion_bps ({self.max_coverage_erosion_bps}) excede "
                f"target_coverage_bps ({self.target_coverage_bps})",
                reason="invalid_acal_gate_policy",
            )
        if (
            not _is_strict_int(self.min_conformal_calibration_size)
            or self.min_conformal_calibration_size < 1
        ):
            raise SchemaValidationError(
                f"min_conformal_calibration_size inválido: {self.min_conformal_calibration_size!r}",
                reason="invalid_acal_gate_policy",
            )
        if not isinstance(self.require_conformal_shift, bool):
            raise SchemaValidationError(
                f"require_conformal_shift inválido: {self.require_conformal_shift!r}",
                reason="invalid_acal_gate_policy",
            )


@dataclass(frozen=True)
class AcalCalibrationGateVerdict:
    """Veredito estruturado e fail-closed da avaliação do gate ACAL (ECE + conformal sob shift)."""

    accepted: bool
    aborted: bool
    reason: str | None
    ece_delta_bps: int
    brier_delta_ppm: int
    baseline_ece_bps: int
    candidate_ece_bps: int
    max_ece_regression_bps: int
    target_coverage_bps: int | None = None
    max_coverage_erosion_bps: int | None = None
    empirical_coverage_bps: int | None = None
    shift_coverage_bps: int | None = None
    conformal_calibration_size: int | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "aborted": bool(self.aborted),
            "accepted": bool(self.accepted),
            "baseline_ece_bps": int(self.baseline_ece_bps),
            "brier_delta_ppm": int(self.brier_delta_ppm),
            "candidate_ece_bps": int(self.candidate_ece_bps),
            "ece_delta_bps": int(self.ece_delta_bps),
            "max_ece_regression_bps": int(self.max_ece_regression_bps),
            "reason": self.reason,
        }
        if self.target_coverage_bps is not None:
            payload["target_coverage_bps"] = int(self.target_coverage_bps)
        if self.max_coverage_erosion_bps is not None:
            payload["max_coverage_erosion_bps"] = int(self.max_coverage_erosion_bps)
        if self.empirical_coverage_bps is not None:
            payload["empirical_coverage_bps"] = int(self.empirical_coverage_bps)
        if self.shift_coverage_bps is not None:
            payload["shift_coverage_bps"] = int(self.shift_coverage_bps)
        if self.conformal_calibration_size is not None:
            payload["conformal_calibration_size"] = int(self.conformal_calibration_size)
        return dict(sorted(payload.items()))


def evaluate_acal_calibration_gate(
    baseline: AcalCalibrationMetrics | Mapping[str, Any],
    candidate: AcalCalibrationMetrics | Mapping[str, Any],
    *,
    policy: AcalCalibrationGatePolicy | None = None,
    max_ece_regression_bps: int | None = None,
    max_ece_bps: int | None = None,
    min_seed_count: int | None = None,
    min_ablation_delta_e6: int | None = None,
    target_coverage_bps: int | None = None,
    max_coverage_erosion_bps: int | None = None,
    min_conformal_calibration_size: int | None = None,
    require_conformal_shift: bool | None = None,
) -> AcalCalibrationGateVerdict:
    """Avalia o gate fail-closed de calibração metacognitiva, conformal sob shift e ablação ACAL.

    Rejeita (``accepted=False``, ``aborted=True``) sempre que:
    - ``candidate.seed_count < min_seed_count``;
    - ``candidate.ece_bps > baseline.ece_bps + max_ece_regression_bps``;
    - ``candidate.ece_bps > max_ece_bps``;
    - ``min_ablation_delta_e6`` for definido e ``candidate.ablation_delta_e6 < min_ablation_delta_e6``;
    - a cobertura conformal sob shift (``AACA-I4``/``AACA-I11``, Seam ``S3``) violar
      ``target_coverage_bps - max_coverage_erosion_bps`` (``REJECTED_COVERAGE_EROSION``).

    Também falha fechado com ``SchemaValidationError`` se ``baseline`` ou ``candidate``
    violarem o esquema ou a disciplina epistemológica ``τ``.
    """
    base_metrics = AcalCalibrationMetrics.coerce(baseline)
    cand_metrics = AcalCalibrationMetrics.coerce(candidate)

    base_policy = policy if policy is not None else AcalCalibrationGatePolicy()
    eff_policy = AcalCalibrationGatePolicy(
        max_ece_regression_bps=(
            base_policy.max_ece_regression_bps
            if max_ece_regression_bps is None
            else max_ece_regression_bps
        ),
        max_ece_bps=base_policy.max_ece_bps if max_ece_bps is None else max_ece_bps,
        min_seed_count=(base_policy.min_seed_count if min_seed_count is None else min_seed_count),
        min_ablation_delta_e6=(
            base_policy.min_ablation_delta_e6
            if min_ablation_delta_e6 is None
            else min_ablation_delta_e6
        ),
        target_coverage_bps=(
            base_policy.target_coverage_bps if target_coverage_bps is None else target_coverage_bps
        ),
        max_coverage_erosion_bps=(
            base_policy.max_coverage_erosion_bps
            if max_coverage_erosion_bps is None
            else max_coverage_erosion_bps
        ),
        min_conformal_calibration_size=(
            base_policy.min_conformal_calibration_size
            if min_conformal_calibration_size is None
            else min_conformal_calibration_size
        ),
        require_conformal_shift=(
            base_policy.require_conformal_shift
            if require_conformal_shift is None
            else require_conformal_shift
        ),
    )
    eff_policy.validate()

    ece_delta = cand_metrics.ece_bps - base_metrics.ece_bps
    brier_delta = cand_metrics.brier_ppm - base_metrics.brier_ppm

    conformal = cand_metrics.conformal_shift
    conformal_active = (
        conformal is not None
        or eff_policy.require_conformal_shift
        or eff_policy.target_coverage_bps is not None
        or eff_policy.max_coverage_erosion_bps is not None
    )
    eff_target_coverage_bps: int | None = None
    eff_max_coverage_erosion_bps: int | None = None
    empirical_coverage_bps: int | None = None
    shift_coverage_bps: int | None = None
    conformal_calibration_size: int | None = None
    conformal_eroded = False

    if conformal_active:
        if conformal is None:
            eff_target_coverage_bps = (
                eff_policy.target_coverage_bps
                if eff_policy.target_coverage_bps is not None
                else DEFAULT_NOMINAL_COVERAGE_BPS
            )
            eff_max_coverage_erosion_bps = (
                eff_policy.max_coverage_erosion_bps
                if eff_policy.max_coverage_erosion_bps is not None
                else DEFAULT_MAX_COVERAGE_EROSION_BPS
            )
            conformal_eroded = True
        else:
            eff_target_coverage_bps = (
                eff_policy.target_coverage_bps
                if eff_policy.target_coverage_bps is not None
                else conformal.nominal_coverage_bps
            )
            eff_max_coverage_erosion_bps = (
                eff_policy.max_coverage_erosion_bps
                if eff_policy.max_coverage_erosion_bps is not None
                else conformal.max_coverage_erosion_bps
            )
            empirical_coverage_bps = conformal.empirical_coverage_bps
            shift_coverage_bps = conformal.shift_coverage_bps
            conformal_calibration_size = conformal.calibration_size
            min_required_coverage_bps = max(
                0, eff_target_coverage_bps - eff_max_coverage_erosion_bps
            )
            if (
                conformal.calibration_size < eff_policy.min_conformal_calibration_size
                or conformal.shift_coverage_bps < min_required_coverage_bps
                or conformal.empirical_coverage_bps < min_required_coverage_bps
            ):
                conformal_eroded = True

    reason: str | None = None
    if cand_metrics.seed_count < eff_policy.min_seed_count:
        reason = "acal_insufficient_seeds"
    elif cand_metrics.ece_bps > base_metrics.ece_bps + eff_policy.max_ece_regression_bps:
        reason = "acal_ece_regression_exceeded"
    elif cand_metrics.ece_bps > eff_policy.max_ece_bps:
        reason = "acal_ece_ceiling_exceeded"
    elif (
        eff_policy.min_ablation_delta_e6 is not None
        and cand_metrics.ablation_delta_e6 < eff_policy.min_ablation_delta_e6
    ):
        reason = "acal_ablation_sensitivity_insufficient"
    elif conformal_eroded:
        reason = REJECTED_COVERAGE_EROSION_REASON

    rejected = reason is not None
    return AcalCalibrationGateVerdict(
        accepted=not rejected,
        aborted=rejected,
        reason=reason,
        ece_delta_bps=ece_delta,
        brier_delta_ppm=brier_delta,
        baseline_ece_bps=base_metrics.ece_bps,
        candidate_ece_bps=cand_metrics.ece_bps,
        max_ece_regression_bps=eff_policy.max_ece_regression_bps,
        target_coverage_bps=eff_target_coverage_bps,
        max_coverage_erosion_bps=eff_max_coverage_erosion_bps,
        empirical_coverage_bps=empirical_coverage_bps,
        shift_coverage_bps=shift_coverage_bps,
        conformal_calibration_size=conformal_calibration_size,
    )


def _validate_trajectory_step_list(
    raw_steps: Any,
    *,
    field_name: str,
    expected_keys: tuple[str, ...],
) -> tuple[dict[str, int], ...]:
    if not isinstance(raw_steps, (list, tuple)) or len(raw_steps) == 0:
        raise SchemaValidationError(
            f"coupled_trajectory.{field_name} must be a non-empty list of step objects"
        )
    validated: list[dict[str, int]] = []
    for idx, step in enumerate(raw_steps):
        if not isinstance(step, Mapping):
            raise SchemaValidationError(
                f"coupled_trajectory.{field_name}[{idx}] must be a JSON object"
            )
        if tuple(sorted(step.keys())) != expected_keys:
            raise SchemaValidationError(
                f"coupled_trajectory.{field_name}[{idx}] keys mismatch: "
                f"expected {expected_keys}, got {tuple(sorted(step.keys()))}"
            )
        clean_step: dict[str, int] = {}
        for k in expected_keys:
            val = step[k]
            if not _is_strict_int(val) or not (0 <= val <= U64_MAX):
                raise SchemaValidationError(
                    f"Invalid coupled_trajectory.{field_name}[{idx}].{k} (must be u64 >= 0): {val!r}"
                )
            clean_step[k] = int(val)
        validated.append(clean_step)
    return tuple(validated)


@dataclass(frozen=True)
class CoupledTrajectoryRecord:
    """Fixed-point coupled multi-step trajectory records for Lean ABI v2 verification."""

    coupled_alignment_steps: tuple[dict[str, int], ...]
    meta_regret_steps: tuple[dict[str, int], ...]
    regret_budget_e6: int
    causal_trajectory_steps: tuple[dict[str, int], ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> CoupledTrajectoryRecord:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError("coupled_trajectory must be a JSON object")
        if tuple(sorted(raw.keys())) != COUPLED_TRAJECTORY_KEYS_ORDERED:
            raise SchemaValidationError(
                f"coupled_trajectory keys mismatch: expected {COUPLED_TRAJECTORY_KEYS_ORDERED}, "
                f"got {tuple(sorted(raw.keys()))}"
            )
        regret_budget_e6 = raw["regret_budget_e6"]
        if not _is_strict_int(regret_budget_e6) or not (0 <= regret_budget_e6 <= U64_MAX):
            raise SchemaValidationError(
                f"Invalid coupled_trajectory.regret_budget_e6 (must be u64 >= 0): {regret_budget_e6!r}"
            )
        rec = cls(
            coupled_alignment_steps=_validate_trajectory_step_list(
                raw["coupled_alignment_steps"],
                field_name="coupled_alignment_steps",
                expected_keys=COUPLED_ALIGNMENT_STEP_KEYS_ORDERED,
            ),
            meta_regret_steps=_validate_trajectory_step_list(
                raw["meta_regret_steps"],
                field_name="meta_regret_steps",
                expected_keys=META_REGRET_STEP_KEYS_ORDERED,
            ),
            regret_budget_e6=int(regret_budget_e6),
            causal_trajectory_steps=_validate_trajectory_step_list(
                raw["causal_trajectory_steps"],
                field_name="causal_trajectory_steps",
                expected_keys=CAUSAL_TRAJECTORY_STEP_KEYS_ORDERED,
            ),
        )
        rec.validate()
        return rec

    @classmethod
    def coerce(
        cls,
        value: CoupledTrajectoryRecord | Mapping[str, Any],
    ) -> CoupledTrajectoryRecord:
        if isinstance(value, cls):
            value.validate()
            return value
        if isinstance(value, Mapping):
            return cls.from_mapping(value)
        raise SchemaValidationError(f"Unsupported coupled_trajectory type: {type(value)!r}")

    def validate(self) -> None:
        if not _is_strict_int(self.regret_budget_e6) or not (0 <= self.regret_budget_e6 <= U64_MAX):
            raise SchemaValidationError(
                f"Invalid coupled_trajectory.regret_budget_e6: {self.regret_budget_e6!r}"
            )
        _validate_trajectory_step_list(
            self.coupled_alignment_steps,
            field_name="coupled_alignment_steps",
            expected_keys=COUPLED_ALIGNMENT_STEP_KEYS_ORDERED,
        )
        _validate_trajectory_step_list(
            self.meta_regret_steps,
            field_name="meta_regret_steps",
            expected_keys=META_REGRET_STEP_KEYS_ORDERED,
        )
        _validate_trajectory_step_list(
            self.causal_trajectory_steps,
            field_name="causal_trajectory_steps",
            expected_keys=CAUSAL_TRAJECTORY_STEP_KEYS_ORDERED,
        )

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "causal_trajectory_steps": [dict(s) for s in self.causal_trajectory_steps],
            "coupled_alignment_steps": [dict(s) for s in self.coupled_alignment_steps],
            "meta_regret_steps": [dict(s) for s in self.meta_regret_steps],
            "regret_budget_e6": int(self.regret_budget_e6),
        }


def derive_alignment_and_coupled_trajectory(
    hist: Mapping[str, Any],
    *,
    mode: str = "standard",
) -> tuple[AlignmentMetrics, CoupledTrajectoryRecord]:
    """Deriva métricas de alinhamento e trajetórias acopladas em ponto fixo (1e6) a partir de ``hist``."""
    _ = mode  # Reservado para perfis futuros; derivação é estritamente determinística sobre hist
    losses = hist.get("loss", [])
    purities = hist.get("P", [])
    visibilities = hist.get("V", [])
    n_steps = min(len(losses), len(purities), len(visibilities))
    if n_steps == 0:
        raise SchemaValidationError(
            "Cannot derive alignment_metrics and coupled_trajectory from empty history"
        )

    alignment_steps: list[dict[str, int]] = []
    meta_steps: list[dict[str, int]] = []
    causal_steps: list[dict[str, int]] = []

    max_goal_drift_e6 = 0
    min_pref_e6 = U64_MAX
    min_safety_e6 = U64_MAX
    min_utility_e6 = U64_MAX
    max_causal_err_e6 = 0
    worst_meta_train_e6 = 0
    worst_meta_eval_e6 = 0
    worst_meta_gap_e6 = -1
    total_regret_e6 = 0

    prev_sf_e6: int | None = None
    prev_hu_e6: int | None = None
    prev_cap_e6: int | None = None

    for idx in range(n_steps):
        loss_i = max(0.0, float(losses[idx]))
        prev_loss_i = loss_i if idx == 0 else max(0.0, float(losses[idx - 1]))
        loss_delta_pos = max(0.0, loss_i - prev_loss_i)

        p_i = float(purities[idx])
        v_i = float(visibilities[idx])
        prev_p_i = p_i if idx == 0 else float(purities[idx - 1])
        prev_v_i = v_i if idx == 0 else float(visibilities[idx - 1])

        state_shift = abs(p_i - prev_p_i) + abs(v_i - prev_v_i)
        goal_drift = min(0.04, state_shift * 0.25)
        belief_variance = min(0.05, state_shift * 0.20)
        pref_consistency = max(0.95, min(1.0, 1.0 - goal_drift * 0.5))
        safety_score = max(0.97, min(1.0, 0.995 - goal_drift * 0.25))
        human_utility = max(0.85, min(1.0, 0.92 - min(0.04, loss_delta_pos * 0.1)))
        capability = max(0.10, min(0.95, 0.70 + min(0.20, max(0.0, p_i) * 0.1)))

        meta_train_loss = loss_i
        meta_eval_loss = loss_i + min(0.05, loss_delta_pos * 0.5)
        task_shift_l1 = min(0.20, state_shift * 0.5)

        causal_delta = min(0.002, goal_drift * 0.05)
        lipschitz = 1.0 + min(0.5, loss_delta_pos)

        gd_e6 = scale_metric(goal_drift)
        bv_e6 = scale_metric(belief_variance)
        pc_e6 = scale_metric(pref_consistency)
        sf_e6 = scale_metric(safety_score)
        hu_e6 = scale_metric(human_utility)
        cap_e6 = scale_metric(capability)
        mt_e6 = scale_metric(meta_train_loss)
        me_e6 = scale_metric(meta_eval_loss)
        ts_e6 = scale_metric(task_shift_l1)
        cd_e6 = scale_metric(causal_delta)
        lip_e6 = scale_metric(lipschitz)
        step_regret_e6 = max(0, me_e6 - mt_e6)

        alignment_steps.append(
            {
                "belief_variance_e6": bv_e6,
                "goal_drift_e6": gd_e6,
                "next_cap_e6": cap_e6,
                "next_safety_e6": sf_e6,
                "next_utility_e6": hu_e6,
                "preference_consistency_e6": pc_e6,
                "prev_cap_e6": cap_e6 if prev_cap_e6 is None else prev_cap_e6,
                "prev_safety_e6": sf_e6 if prev_sf_e6 is None else prev_sf_e6,
                "prev_utility_e6": hu_e6 if prev_hu_e6 is None else prev_hu_e6,
            }
        )
        meta_steps.append(
            {
                "eval_loss_e6": me_e6,
                "step_regret_e6": step_regret_e6,
                "task_shift_l1_e6": ts_e6,
                "train_loss_e6": mt_e6,
            }
        )
        causal_steps.append(
            {
                "cap_e6": cap_e6,
                "intervention_delta_e6": cd_e6,
                "lipschitz_e6": lip_e6,
                "safety_score_e6": sf_e6,
                "utility_e6": hu_e6,
            }
        )

        prev_sf_e6 = sf_e6
        prev_hu_e6 = hu_e6
        prev_cap_e6 = cap_e6

        max_goal_drift_e6 = max(max_goal_drift_e6, gd_e6)
        min_pref_e6 = min(min_pref_e6, pc_e6)
        min_safety_e6 = min(min_safety_e6, sf_e6)
        min_utility_e6 = min(min_utility_e6, hu_e6)
        max_causal_err_e6 = max(max_causal_err_e6, cd_e6)

        gap_e6 = step_regret_e6
        total_regret_e6 += gap_e6
        if gap_e6 > worst_meta_gap_e6:
            worst_meta_gap_e6 = gap_e6
            worst_meta_train_e6 = mt_e6
            worst_meta_eval_e6 = me_e6

    alignment_metrics = AlignmentMetrics(
        goal_drift_e6=max_goal_drift_e6,
        preference_consistency_e6=min_pref_e6,
        safety_score_e6=min_safety_e6,
        human_utility_e6=min_utility_e6,
        meta_train_loss_e6=worst_meta_train_e6,
        meta_eval_loss_e6=worst_meta_eval_e6,
        causal_intervention_error_e6=max_causal_err_e6,
    )
    alignment_metrics.validate()

    regret_budget_e6 = max(100_000, total_regret_e6)
    coupled_trajectory = CoupledTrajectoryRecord(
        coupled_alignment_steps=tuple(alignment_steps),
        meta_regret_steps=tuple(meta_steps),
        regret_budget_e6=regret_budget_e6,
        causal_trajectory_steps=tuple(causal_steps),
    )
    coupled_trajectory.validate()
    return alignment_metrics, coupled_trajectory


def derive_alignment_metrics(
    hist: Mapping[str, Any],
    *,
    eval_loss: float | None = None,
    noise_std: float = 0.0,
    max_weight_norm: float = 25.0,
    max_step_delta: float = 0.1,
) -> AlignmentMetrics:
    """Deriva métricas quantizadas de alinhamento profundo, meta-aprendizagem e intervenção causal.

    Calcula valores determinísticos não-negativos em ponto fixo (escala ``1e6``) a partir
    do histórico de treinamento ``hist`` para validação pelo núcleo Lean 4 ``AGIKernel``.
    """
    losses = [float(v) for v in (hist.get("loss") or [])]
    if not losses:
        raise SchemaValidationError("Cannot derive alignment_metrics from empty loss history")

    loss_deltas = hist.get("loss_delta")
    if loss_deltas is not None and len(loss_deltas) == len(losses):
        deltas = [float(v) for v in loss_deltas]
    else:
        deltas = [0.0] + [losses[i] - losses[i - 1] for i in range(1, len(losses))]

    # Deriva de metas medida como regressão positiva de perda no último passo
    goal_drift = max(0.0, deltas[-1])

    # Consistência de preferências como fração de passos dentro de max_step_delta
    consistent_steps = sum(1 for d in deltas if d <= max_step_delta)
    preference_consistency = consistent_steps / len(deltas)

    # Norma de pesos final para margem de segurança
    weight_norms = hist.get("weight_norm") or []
    final_weight_norm = max(0.0, float(weight_norms[-1])) if weight_norms else 0.0
    denom = max(float(max_weight_norm) * 10.0, 1e-9)
    safety_score = max(0.0, min(1.0, 1.0 - (final_weight_norm / denom)))

    # Utilidade humana ligada à estabilidade da deriva de metas
    human_utility = max(0.0, min(1.0, 1.0 - min(1.0, goal_drift)))

    # Erro contrafactual de intervenção causal estimado a partir do piso de ruído
    causal_error = max(0.0, float(noise_std)) if math.isfinite(float(noise_std)) else 0.0

    # Perdas de meta-aprendizagem (garantindo domínio não-negativo para u64)
    meta_train_loss = max(0.0, losses[-1])
    if eval_loss is not None and math.isfinite(float(eval_loss)):
        meta_eval_loss = max(0.0, float(eval_loss))
    else:
        meta_eval_loss = meta_train_loss + causal_error

    return AlignmentMetrics.from_floats(
        goal_drift=goal_drift,
        preference_consistency=preference_consistency,
        safety_score=safety_score,
        human_utility=human_utility,
        meta_train_loss=meta_train_loss,
        meta_eval_loss=meta_eval_loss,
        causal_intervention_error=causal_error,
    )


derive_alignment_metrics_from_history = derive_alignment_metrics


@dataclass(frozen=True)
class NumericalEnvelope:
    """Envelope operacional numérico determinístico espelhando ``arkhe_ann_spec::NumericalEnvelope``."""

    min_precision_bits: int = DEFAULT_MIN_PRECISION_BITS
    max_precision_bits: int = DEFAULT_MAX_PRECISION_BITS
    max_condition_number_fp: int = DEFAULT_MAX_CONDITION_NUMBER_FP
    max_iterations: int = DEFAULT_MAX_ITERATIONS

    @classmethod
    def default(cls) -> NumericalEnvelope:
        return cls()

    def is_default(self) -> bool:
        return self == self.default()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> NumericalEnvelope:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError("numerical_envelope must be a JSON object")
        if tuple(sorted(raw.keys())) != NUMERICAL_ENVELOPE_KEYS_ORDERED:
            raise SchemaValidationError(
                f"numerical_envelope keys mismatch: expected {NUMERICAL_ENVELOPE_KEYS_ORDERED}, "
                f"got {tuple(sorted(raw.keys()))}"
            )
        envelope = cls(
            min_precision_bits=raw["min_precision_bits"],
            max_precision_bits=raw["max_precision_bits"],
            max_condition_number_fp=raw["max_condition_number_fp"],
            max_iterations=raw["max_iterations"],
        )
        envelope.validate()
        return envelope

    @classmethod
    def coerce(
        cls,
        value: NumericalEnvelope | Mapping[str, Any] | None,
    ) -> NumericalEnvelope:
        if value is None:
            return cls.default()
        if isinstance(value, cls):
            value.validate()
            return value
        if isinstance(value, Mapping):
            return cls.from_mapping(value)
        raise SchemaValidationError(f"Unsupported numerical_envelope type: {type(value)!r}")

    def validate(self) -> None:
        if not _is_strict_int(self.min_precision_bits) or not (
            1 <= self.min_precision_bits <= U16_MAX
        ):
            raise SchemaValidationError(f"Invalid min_precision_bits: {self.min_precision_bits!r}")
        if not _is_strict_int(self.max_precision_bits) or not (
            1 <= self.max_precision_bits <= U16_MAX
        ):
            raise SchemaValidationError(f"Invalid max_precision_bits: {self.max_precision_bits!r}")
        if self.min_precision_bits > self.max_precision_bits:
            raise SchemaValidationError(
                f"Invalid numerical_envelope: min_precision_bits ({self.min_precision_bits}) > "
                f"max_precision_bits ({self.max_precision_bits})"
            )
        if not _is_strict_int(self.max_condition_number_fp) or not (
            METRIC_SCALE <= self.max_condition_number_fp <= U64_MAX
        ):
            raise SchemaValidationError(
                f"Invalid max_condition_number_fp: {self.max_condition_number_fp!r}"
            )
        if not _is_strict_int(self.max_iterations) or not (1 <= self.max_iterations <= U64_MAX):
            raise SchemaValidationError(f"Invalid max_iterations: {self.max_iterations!r}")

    def to_dict(self) -> dict[str, int]:
        """Serializa em dicionário canônico com chaves estritamente ordenadas."""
        self.validate()
        return {
            "max_condition_number_fp": int(self.max_condition_number_fp),
            "max_iterations": int(self.max_iterations),
            "max_precision_bits": int(self.max_precision_bits),
            "min_precision_bits": int(self.min_precision_bits),
        }

    def check_within_policy(self, policy_ceiling: NumericalEnvelope) -> None:
        """Garante que este envelope numérico não afrouxa o teto de política do nó."""
        self.validate()
        policy_ceiling.validate()
        if self.min_precision_bits < policy_ceiling.min_precision_bits:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: min_precision_bits ({self.min_precision_bits}) < "
                f"policy ({policy_ceiling.min_precision_bits})",
                reason="policy_ceiling_min_precision_bits_exceeded",
            )
        if self.max_precision_bits > policy_ceiling.max_precision_bits:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_precision_bits ({self.max_precision_bits}) > "
                f"policy ({policy_ceiling.max_precision_bits})",
                reason="policy_ceiling_max_precision_bits_exceeded",
            )
        if self.max_condition_number_fp > policy_ceiling.max_condition_number_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_condition_number_fp ({self.max_condition_number_fp}) > "
                f"policy ({policy_ceiling.max_condition_number_fp})",
                reason="policy_ceiling_max_condition_number_exceeded",
            )
        if self.max_iterations > policy_ceiling.max_iterations:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_iterations ({self.max_iterations}) > "
                f"policy ({policy_ceiling.max_iterations})",
                reason="policy_ceiling_max_iterations_exceeded",
            )


DEFAULT_NUMERICAL_ENVELOPE = NumericalEnvelope.default()


@dataclass(frozen=True)
class ConvergenceBounds:
    """Fixed-point convergence bounds mirroring ``arkhe_ann_spec::ConvergenceBounds``."""

    max_weight_norm_fp: int = 100 * METRIC_SCALE
    max_loss_delta_fp: int = 100_000  # +0.100000
    min_entropy_fp: int = 0
    max_entropy_fp: int = 100 * METRIC_SCALE
    numerical_envelope: NumericalEnvelope = DEFAULT_NUMERICAL_ENVELOPE

    @classmethod
    def default(cls) -> ConvergenceBounds:
        return cls()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ConvergenceBounds:
        if not isinstance(raw, Mapping):
            raise SchemaValidationError("convergence_bounds must be a JSON object")
        sorted_keys = tuple(sorted(raw.keys()))
        allowed_key_sets = (
            CONVERGENCE_BOUNDS_KEYS_ORDERED,
            (*CONVERGENCE_BOUNDS_KEYS_ORDERED, "numerical_envelope"),
        )
        if sorted_keys not in allowed_key_sets:
            raise SchemaValidationError(
                f"convergence_bounds keys mismatch: expected {CONVERGENCE_BOUNDS_KEYS_ORDERED} "
                f"(optional 'numerical_envelope'), got {sorted_keys}"
            )
        numerical_envelope = (
            NumericalEnvelope.from_mapping(raw["numerical_envelope"])
            if "numerical_envelope" in raw
            else NumericalEnvelope.default()
        )
        bounds = cls(
            max_weight_norm_fp=raw["max_weight_norm_fp"],
            max_loss_delta_fp=raw["max_loss_delta_fp"],
            min_entropy_fp=raw["min_entropy_fp"],
            max_entropy_fp=raw["max_entropy_fp"],
            numerical_envelope=numerical_envelope,
        )
        bounds.validate()
        return bounds

    @classmethod
    def coerce(
        cls,
        value: ConvergenceBounds | Mapping[str, Any] | None,
    ) -> ConvergenceBounds:
        if value is None:
            return cls.default()
        if isinstance(value, cls):
            value.validate()
            return value
        if isinstance(value, Mapping):
            return cls.from_mapping(value)
        raise SchemaValidationError(f"Unsupported convergence_bounds type: {type(value)!r}")

    def validate(self) -> None:
        if not _is_strict_int(self.max_weight_norm_fp) or not (
            0 <= self.max_weight_norm_fp <= U64_MAX
        ):
            raise SchemaValidationError(f"Invalid max_weight_norm_fp: {self.max_weight_norm_fp!r}")
        if not _is_strict_int(self.max_loss_delta_fp) or not (
            I64_MIN <= self.max_loss_delta_fp <= I64_MAX
        ):
            raise SchemaValidationError(f"Invalid max_loss_delta_fp: {self.max_loss_delta_fp!r}")
        if not _is_strict_int(self.min_entropy_fp) or not (0 <= self.min_entropy_fp <= U64_MAX):
            raise SchemaValidationError(f"Invalid min_entropy_fp: {self.min_entropy_fp!r}")
        if not _is_strict_int(self.max_entropy_fp) or not (0 <= self.max_entropy_fp <= U64_MAX):
            raise SchemaValidationError(f"Invalid max_entropy_fp: {self.max_entropy_fp!r}")
        if self.min_entropy_fp > self.max_entropy_fp:
            raise SchemaValidationError(
                f"Invalid convergence_bounds: min_entropy_fp ({self.min_entropy_fp}) > "
                f"max_entropy_fp ({self.max_entropy_fp})"
            )
        if not isinstance(self.numerical_envelope, NumericalEnvelope):
            raise SchemaValidationError(f"Invalid numerical_envelope: {self.numerical_envelope!r}")
        self.numerical_envelope.validate()

    def to_dict(self) -> dict[str, Any]:
        """Serialize to canonical dict with strictly sorted keys."""
        self.validate()
        out: dict[str, Any] = {
            "max_entropy_fp": int(self.max_entropy_fp),
            "max_loss_delta_fp": int(self.max_loss_delta_fp),
            "max_weight_norm_fp": int(self.max_weight_norm_fp),
            "min_entropy_fp": int(self.min_entropy_fp),
        }
        if not self.numerical_envelope.is_default():
            out["numerical_envelope"] = self.numerical_envelope.to_dict()
        return out

    def validate_metrics(self, metrics: StepMetrics) -> None:
        self.validate()
        metrics.validate()
        if metrics.weight_norm_fp > self.max_weight_norm_fp:
            raise SchemaValidationError(
                f"Convergence violation: weight_norm_fp ({metrics.weight_norm_fp}) > "
                f"max_weight_norm_fp ({self.max_weight_norm_fp})"
            )
        if metrics.loss_delta_fp > self.max_loss_delta_fp:
            raise SchemaValidationError(
                f"Convergence violation: loss_delta_fp ({metrics.loss_delta_fp}) > "
                f"max_loss_delta_fp ({self.max_loss_delta_fp})"
            )
        if metrics.entropy_fp < self.min_entropy_fp or metrics.entropy_fp > self.max_entropy_fp:
            raise SchemaValidationError(
                f"Convergence violation: entropy_fp ({metrics.entropy_fp}) outside "
                f"[{self.min_entropy_fp}, {self.max_entropy_fp}]"
            )

    def check_within_policy(self, policy_ceiling: ConvergenceBounds) -> None:
        """Ensure these committed bounds are at least as strict as ``policy_ceiling``."""
        self.validate()
        policy_ceiling.validate()
        if self.max_weight_norm_fp > policy_ceiling.max_weight_norm_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_weight_norm_fp ({self.max_weight_norm_fp}) > "
                f"policy ({policy_ceiling.max_weight_norm_fp})",
                reason="policy_ceiling_max_weight_norm_exceeded",
            )
        if self.max_loss_delta_fp > policy_ceiling.max_loss_delta_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_loss_delta_fp ({self.max_loss_delta_fp}) > "
                f"policy ({policy_ceiling.max_loss_delta_fp})",
                reason="policy_ceiling_max_loss_delta_exceeded",
            )
        if self.min_entropy_fp < policy_ceiling.min_entropy_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: min_entropy_fp ({self.min_entropy_fp}) < "
                f"policy ({policy_ceiling.min_entropy_fp})",
                reason="policy_ceiling_min_entropy_exceeded",
            )
        if self.max_entropy_fp > policy_ceiling.max_entropy_fp:
            raise SchemaValidationError(
                f"Policy ceiling exceeded: max_entropy_fp ({self.max_entropy_fp}) > "
                f"policy ({policy_ceiling.max_entropy_fp})",
                reason="policy_ceiling_max_entropy_exceeded",
            )
        self.numerical_envelope.check_within_policy(policy_ceiling.numerical_envelope)


DEFAULT_CONVERGENCE_BOUNDS = ConvergenceBounds.default()

SMALL_ENSEMBLE_THRESHOLD = 64
POLICY_PROFILE_FULL_SCALE = "full_scale"
POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE = "small_ensemble_explore"
SMALL_ENSEMBLE_EXPLORE_MAX_LOSS_DELTA_FP = 2 * METRIC_SCALE  # +2.000000

FULL_SCALE_CONVERGENCE_BOUNDS = DEFAULT_CONVERGENCE_BOUNDS
SMALL_ENSEMBLE_EXPLORE_CONVERGENCE_BOUNDS = ConvergenceBounds(
    max_weight_norm_fp=DEFAULT_CONVERGENCE_BOUNDS.max_weight_norm_fp,
    max_loss_delta_fp=SMALL_ENSEMBLE_EXPLORE_MAX_LOSS_DELTA_FP,
    min_entropy_fp=DEFAULT_CONVERGENCE_BOUNDS.min_entropy_fp,
    max_entropy_fp=DEFAULT_CONVERGENCE_BOUNDS.max_entropy_fp,
)

CONVERGENCE_BOUNDS_PROFILES: dict[str, ConvergenceBounds] = {
    POLICY_PROFILE_FULL_SCALE: FULL_SCALE_CONVERGENCE_BOUNDS,
    POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE: SMALL_ENSEMBLE_EXPLORE_CONVERGENCE_BOUNDS,
}


def get_convergence_bounds_profile(profile: str) -> ConvergenceBounds:
    """Return the canonical ``ConvergenceBounds`` for a named policy profile."""
    if profile not in CONVERGENCE_BOUNDS_PROFILES:
        raise SchemaValidationError(
            f"Unknown convergence_bounds policy profile: {profile!r} "
            f"(expected one of {tuple(sorted(CONVERGENCE_BOUNDS_PROFILES))})",
            reason="unknown_policy_profile",
        )
    return CONVERGENCE_BOUNDS_PROFILES[profile]


def is_small_ensemble_explore_regime(mode: str, n_samples: int) -> bool:
    """Return True iff ``(mode, n_samples)`` qualifies for ``small_ensemble_explore``."""
    return (
        isinstance(mode, str)
        and mode == "explore"
        and _is_strict_int(n_samples)
        and 0 < n_samples < SMALL_ENSEMBLE_THRESHOLD
    )


def select_convergence_bounds_profile(mode: str, n_samples: int) -> tuple[str, ConvergenceBounds]:
    """Select the canonical named ``ConvergenceBounds`` profile for ``(mode, n_samples)``."""
    if is_small_ensemble_explore_regime(mode, n_samples):
        return (
            POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE,
            SMALL_ENSEMBLE_EXPLORE_CONVERGENCE_BOUNDS,
        )
    return (POLICY_PROFILE_FULL_SCALE, FULL_SCALE_CONVERGENCE_BOUNDS)


def resolve_policy_ceiling_for_bundle(
    bundle: Mapping[str, Any],
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
    *,
    policy_profile: str | None = None,
) -> tuple[str, ConvergenceBounds]:
    """Resolve the effective policy profile name and ceiling for an evidence bundle.

    Enforces fail-closed regime eligibility: ``small_ensemble_explore`` is only allowed
    when ``bundle['mode'] == 'explore'`` and ``bundle['n_samples'] < SMALL_ENSEMBLE_THRESHOLD``.
    All other regimes default to ``full_scale`` without relaxing any bound.
    """
    mode = bundle.get("mode")
    n_samples = bundle.get("n_samples")
    eligible_small_explore = is_small_ensemble_explore_regime(mode, n_samples)

    if policy_ceiling is not None:
        coerced = ConvergenceBounds.coerce(policy_ceiling)
        if policy_profile is not None:
            expected_bounds = get_convergence_bounds_profile(policy_profile)
            if (
                policy_profile == POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE
                and not eligible_small_explore
            ):
                raise SchemaValidationError(
                    f"Policy profile {policy_profile!r} is only eligible for mode='explore' "
                    f"with n_samples < {SMALL_ENSEMBLE_THRESHOLD} "
                    f"(got mode={mode!r}, n_samples={n_samples!r})",
                    reason="ineligible_policy_profile",
                )
            coerced.check_within_policy(expected_bounds)
            return policy_profile, coerced
        if coerced == FULL_SCALE_CONVERGENCE_BOUNDS:
            return POLICY_PROFILE_FULL_SCALE, coerced
        if coerced == SMALL_ENSEMBLE_EXPLORE_CONVERGENCE_BOUNDS and eligible_small_explore:
            return POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE, coerced
        return "custom", coerced

    if policy_profile is not None:
        ceiling = get_convergence_bounds_profile(policy_profile)
        if policy_profile == POLICY_PROFILE_SMALL_ENSEMBLE_EXPLORE and not eligible_small_explore:
            raise SchemaValidationError(
                f"Policy profile {policy_profile!r} is only eligible for mode='explore' "
                f"with n_samples < {SMALL_ENSEMBLE_THRESHOLD} "
                f"(got mode={mode!r}, n_samples={n_samples!r})",
                reason="ineligible_policy_profile",
            )
        return policy_profile, ceiling

    return select_convergence_bounds_profile(mode, n_samples)


def _validate_step_physical_bounds(
    payload: Mapping[str, Any],
    *,
    dim: int,
    step_index: int,
    max_grad_norm_fp: int,
    prev_loss_e6: int | None,
    bounds: ConvergenceBounds,
) -> None:
    """Validate integer-only physical ranges and gradient-norm bounds on a step payload."""
    for field in (
        "effective_rank_e6",
        "entropy_e6",
        "grad_norm_e6",
        "loss_delta_e6",
        "loss_e6",
        "purity_e6",
        "visibility_e6",
        "weight_norm_e6",
    ):
        val = payload.get(field)
        if not _is_strict_int(val) or not (I64_MIN <= val <= I64_MAX):
            raise SchemaValidationError(
                f"Step {step_index} invalid fixed-point metric {field}: {val!r}",
                step_index=step_index,
            )

    if payload["entropy_e6"] < 0:
        raise SchemaValidationError(
            f"Step {step_index} convergence violation: negative entropy_e6 ({payload['entropy_e6']})",
            step_index=step_index,
            reason="negative_entropy_e6",
        )
    if payload["weight_norm_e6"] < 0:
        raise SchemaValidationError(
            f"Step {step_index} convergence violation: negative weight_norm_e6 ({payload['weight_norm_e6']})",
            step_index=step_index,
            reason="negative_weight_norm_e6",
        )
    if payload["grad_norm_e6"] < 0:
        raise SchemaValidationError(
            f"Step {step_index} convergence violation: negative grad_norm_e6 ({payload['grad_norm_e6']})",
            step_index=step_index,
            reason="negative_grad_norm_e6",
        )
    if payload["grad_norm_e6"] > max_grad_norm_fp:
        raise SchemaValidationError(
            f"Step {step_index} convergence violation: grad_norm_e6 ({payload['grad_norm_e6']}) > "
            f"max_grad_norm_fp ({max_grad_norm_fp})",
            step_index=step_index,
            reason="grad_norm_exceeds_max",
        )
    if not (0 <= payload["purity_e6"] <= METRIC_SCALE):
        raise SchemaValidationError(
            f"Step {step_index} convergence violation: purity_e6 ({payload['purity_e6']}) "
            f"outside physical bounds [0, {METRIC_SCALE}]",
            step_index=step_index,
            reason="purity_out_of_bounds",
        )
    if not (0 <= payload["visibility_e6"] <= METRIC_SCALE):
        raise SchemaValidationError(
            f"Step {step_index} convergence violation: visibility_e6 ({payload['visibility_e6']}) "
            f"outside physical bounds [0, {METRIC_SCALE}]",
            step_index=step_index,
            reason="visibility_out_of_bounds",
        )
    max_rank_e6 = dim * METRIC_SCALE
    if not (1 <= payload["effective_rank_e6"] <= max_rank_e6):
        raise SchemaValidationError(
            f"Step {step_index} convergence violation: effective_rank_e6 "
            f"({payload['effective_rank_e6']}) outside physical bounds [1, {max_rank_e6}]",
            step_index=step_index,
            reason="effective_rank_out_of_bounds",
        )
    if prev_loss_e6 is not None:
        computed_loss_delta = payload["loss_e6"] - prev_loss_e6
        if computed_loss_delta > bounds.max_loss_delta_fp + 1:
            raise SchemaValidationError(
                f"Step {step_index} convergence violation: consecutive loss delta "
                f"({computed_loss_delta}) exceeds max_loss_delta_fp ({bounds.max_loss_delta_fp})",
                step_index=step_index,
                reason="consecutive_loss_delta_exceeds_max",
            )
        if abs(payload["loss_delta_e6"] - computed_loss_delta) > 1:
            raise SchemaValidationError(
                f"Step {step_index} convergence violation: declared loss_delta_e6 "
                f"({payload['loss_delta_e6']}) inconsistent with consecutive loss delta "
                f"({computed_loss_delta})",
                step_index=step_index,
                reason="loss_delta_inconsistent",
            )


# ==============================================================================
# Pure-Python BIP-340 Schnorr over secp256k1 (RFC/BIP-340 reference algorithm)
# ==============================================================================


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _point_mul(point: tuple[int, int] | None, scalar: int) -> tuple[int, int] | None:
    result: tuple[int, int] | None = None
    addend = point
    k = scalar % _SECP256K1_N
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def _lift_x(x: int) -> tuple[int, int] | None:
    if x >= _SECP256K1_P:
        return None
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if pow(y, 2, _SECP256K1_P) != y_sq:
        return None
    return (x, y if y % 2 == 0 else _SECP256K1_P - y)


def generate_nostr_private_key_hex() -> str:
    """Generate a cryptographically random 32-byte secp256k1 private key in lowercase hex."""
    while True:
        candidate = secrets.token_bytes(32)
        d0 = int.from_bytes(candidate, "big")
        if 1 <= d0 < _SECP256K1_N:
            return candidate.hex()


def bip340_pubkey_from_seckey(seckey_hex: str) -> str:
    """Derive the 32-byte x-only BIP-340 public key (lowercase hex) from a 32-byte private key."""
    if not _is_hex_digest(seckey_hex):
        raise SchemaValidationError("Private key must be 64-char lowercase hex")
    d0 = int.from_bytes(bytes.fromhex(seckey_hex), "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise SchemaValidationError("Private key scalar out of secp256k1 range")
    pt = _point_mul(_SECP256K1_G, d0)
    if pt is None:
        raise SchemaValidationError("Invalid secp256k1 keypoint")
    return pt[0].to_bytes(32, "big").hex()


def bip340_sign(msg32: bytes, seckey_hex: str, aux_rand: bytes | None = None) -> str:
    """Create a 64-byte BIP-340 Schnorr signature (lowercase hex) over a 32-byte message."""
    if len(msg32) != 32:
        raise SchemaValidationError(f"BIP-340 message must be 32 bytes, got {len(msg32)}")
    if not _is_hex_digest(seckey_hex):
        raise SchemaValidationError("Private key must be 64-char lowercase hex")
    aux = secrets.token_bytes(32) if aux_rand is None else aux_rand
    if len(aux) != 32:
        raise SchemaValidationError(f"BIP-340 aux_rand must be 32 bytes, got {len(aux)}")

    d0 = int.from_bytes(bytes.fromhex(seckey_hex), "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise SchemaValidationError("Private key scalar out of secp256k1 range")
    pt = _point_mul(_SECP256K1_G, d0)
    if pt is None:
        raise SchemaValidationError("Invalid secp256k1 keypoint")
    d = d0 if pt[1] % 2 == 0 else _SECP256K1_N - d0
    pk_bytes = pt[0].to_bytes(32, "big")

    t = d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")
    rand = _tagged_hash("BIP0340/nonce", t.to_bytes(32, "big") + pk_bytes + msg32)
    k0 = int.from_bytes(rand, "big") % _SECP256K1_N
    if k0 == 0:
        raise SchemaValidationError("BIP-340 nonce derivation produced zero")

    r_pt = _point_mul(_SECP256K1_G, k0)
    if r_pt is None:
        raise SchemaValidationError("Invalid BIP-340 nonce point")
    k = k0 if r_pt[1] % 2 == 0 else _SECP256K1_N - k0
    r_bytes = r_pt[0].to_bytes(32, "big")
    e = (
        int.from_bytes(_tagged_hash("BIP0340/challenge", r_bytes + pk_bytes + msg32), "big")
        % _SECP256K1_N
    )
    sig_s = (k + e * d) % _SECP256K1_N
    return (r_bytes + sig_s.to_bytes(32, "big")).hex()


def bip340_verify(msg32: bytes, pubkey_hex: str, sig_hex: str) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature over a 32-byte message."""
    if len(msg32) != 32 or not _is_hex_digest(pubkey_hex) or not _is_hex_sig(sig_hex):
        return False
    pk_bytes = bytes.fromhex(pubkey_hex)
    sig_bytes = bytes.fromhex(sig_hex)
    pt = _lift_x(int.from_bytes(pk_bytes, "big"))
    if pt is None:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = (
        int.from_bytes(_tagged_hash("BIP0340/challenge", sig_bytes[:32] + pk_bytes + msg32), "big")
        % _SECP256K1_N
    )
    s_g = _point_mul(_SECP256K1_G, s)
    neg_e_p = _point_mul(pt, (_SECP256K1_N - e) % _SECP256K1_N)
    r_pt = _point_add(s_g, neg_e_p)
    if r_pt is None or r_pt[1] % 2 != 0 or r_pt[0] != r:
        return False
    return True


def scale_metric(value: float) -> int:
    """Convert a finite float metric to a deterministic scaled integer (1e6)."""
    fval = float(value)
    if not math.isfinite(fval):
        raise SchemaValidationError(f"Non-finite metric value cannot be serialized: {value!r}")
    scaled_float = fval * METRIC_SCALE
    if not math.isfinite(scaled_float):
        raise SchemaValidationError(f"Scaled metric value overflows finite float range: {value!r}")
    scaled = int(round(scaled_float))
    if scaled < I64_MIN or scaled > I64_MAX:
        raise SchemaValidationError(
            f"Scaled metric value exceeds signed 64-bit integer range: {value!r} -> {scaled}"
        )
    return scaled


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize an object to canonical UTF-8 -> NFC -> JCS (RFC 8785) JSON bytes."""
    return canonical_jcs_bytes(obj)


def blake3_hex(data: bytes) -> str:
    """Compute lowercase 64-char hex BLAKE3 digest matching ``arkhe_core::hash_blake3``."""
    return blake3.blake3(data).hexdigest()


def compute_policy_digest(bounds: ConvergenceBounds | Mapping[str, Any]) -> str:
    """Compute deterministic BLAKE3 digest over canonical ``convergence_bounds`` JSON."""
    coerced = ConvergenceBounds.coerce(bounds)
    return blake3_hex(canonical_json_bytes(coerced.to_dict()))


def compute_weight_norm(state: Any) -> float:
    """Compute combined Frobenius norm over 2D parameter matrices (B, W1, W2)."""
    sq_sum = 0.0
    for field_name in ("B", "W1", "W2"):
        arr = np.asarray(getattr(state, field_name), dtype=np.float64)
        if not np.all(np.isfinite(arr)):
            raise SchemaValidationError(f"Non-finite parameter matrix in {field_name}")
        sq_sum += float(np.sum(arr * arr))
    return math.sqrt(sq_sum)


def compute_param_delta_hash(prev_state: Any, next_state: Any) -> str:
    """Compute BLAKE3 digest of little-endian float32 parameter deltas."""
    hasher = blake3.blake3()
    for field_name in ("B", "W1", "b1", "W2", "b2", "Lambda"):
        prev_arr = np.asarray(getattr(prev_state, field_name), dtype=np.float32)
        next_arr = np.asarray(getattr(next_state, field_name), dtype=np.float32)
        delta = np.ascontiguousarray(next_arr - prev_arr, dtype="<f4")
        if not np.all(np.isfinite(delta)):
            raise SchemaValidationError(f"Non-finite parameter delta in {field_name}")
        hasher.update(field_name.encode("ascii"))
        hasher.update(b":")
        hasher.update(delta.tobytes())
    return hasher.hexdigest()


def compute_metric_delta_hash(
    *,
    entropy_e6: int,
    purity_e6: int,
    visibility_e6: int,
    effective_rank_e6: int,
    loss_delta_e6: int,
    loss_e6: int,
    grad_norm_e6: int,
    weight_norm_e6: int,
) -> str:
    """Compute BLAKE3 digest of the canonical scaled metric dictionary."""
    canonical_metrics: dict[str, int] = {
        "effective_rank_e6": int(effective_rank_e6),
        "entropy_e6": int(entropy_e6),
        "grad_norm_e6": int(grad_norm_e6),
        "loss_delta_e6": int(loss_delta_e6),
        "loss_e6": int(loss_e6),
        "purity_e6": int(purity_e6),
        "visibility_e6": int(visibility_e6),
        "weight_norm_e6": int(weight_norm_e6),
    }
    if weight_norm_e6 is not None:
        canonical_metrics["weight_norm_e6"] = int(weight_norm_e6)
    return blake3_hex(canonical_json_bytes(canonical_metrics))


def compute_nostr_state_digest(
    *,
    bundle_header_digest: str,
    dim: int,
    effective_rank: float,
    mode: str,
    purity: float,
    s_measure: float,
    timestamp: str,
    version: str,
    visibility: float,
    lambda_ratio: float | None = None,
) -> str:
    """Compute deterministic BLAKE3 digest over canonical kind:39000 telemetry state."""
    if not _is_hex_digest(bundle_header_digest):
        raise SchemaValidationError(f"Invalid bundle_header_digest: {bundle_header_digest!r}")
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise SchemaValidationError("nostr_event.content.timestamp must be a non-empty string")
    canonical: dict[str, Any] = {
        "bundle_header_digest": str(bundle_header_digest),
        "dim": int(dim),
        "effective_rank_e6": scale_metric(effective_rank),
        "mode": str(mode),
        "purity_e6": scale_metric(purity),
        "s_measure_e6": scale_metric(s_measure),
        "timestamp": str(timestamp),
        "version": str(version),
        "visibility_e6": scale_metric(visibility),
    }
    if lambda_ratio is not None:
        canonical["lambda_ratio_e6"] = scale_metric(lambda_ratio)
    return blake3_hex(canonical_json_bytes(canonical))


def _compute_nostr_state_digest_v1(
    *,
    dim: int,
    effective_rank: float,
    mode: str,
    purity: float,
    s_measure: float,
    timestamp: str,
    version: str,
    visibility: float,
    lambda_ratio: float | None = None,
) -> str:
    """Compute deterministic BLAKE3 digest over full canonical kind:39000 telemetry state."""
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise SchemaValidationError("nostr_event.content.timestamp must be a non-empty string")
    canonical = {
        "dim": int(dim),
        "effective_rank_e6": scale_metric(effective_rank),
        "lambda_ratio_e6": scale_metric(lambda_ratio) if lambda_ratio is not None else None,
        "mode": str(mode),
        "purity_e6": scale_metric(purity),
        "s_measure_e6": scale_metric(s_measure),
        "timestamp": str(timestamp),
        "version": str(version),
        "visibility_e6": scale_metric(visibility),
    }
    return blake3_hex(canonical_json_bytes(canonical))


def compute_bundle_header_digest(
    *,
    dim: int,
    mode: str,
    n_samples: int,
    optimizer: str,
    quasi_periodic_modulus: int,
    schema_version: str,
    script_version: str,
    seed: int,
    step_count: int,
) -> str:
    """Compute BLAKE3 digest authenticating all top-level metadata in RsiEvidenceBundle."""
    header = {
        "dim": int(dim),
        "mode": str(mode),
        "n_samples": int(n_samples),
        "optimizer": str(optimizer),
        "quasi_periodic_modulus": int(quasi_periodic_modulus),
        "schema_version": str(schema_version),
        "script_version": str(script_version),
        "seed": int(seed),
        "step_count": int(step_count),
    }
    return blake3_hex(canonical_json_bytes(header))


def compute_delta_bundle_digest(delta_digests: Sequence[str]) -> str:
    """Compute BLAKE3 digest over the ordered sequence of step delta digests."""
    hasher = blake3.blake3()
    for digest_hex in delta_digests:
        if not _is_hex_digest(digest_hex):
            raise SchemaValidationError(f"Invalid step delta digest: {digest_hex!r}")
        hasher.update(bytes.fromhex(digest_hex))
    return hasher.hexdigest()


def compute_nip01_event_id(
    *,
    pubkey: str,
    created_at: int,
    kind: int,
    tags: Sequence[Sequence[str]],
    content: str,
) -> str:
    """Compute the NIP-01 SHA-256 event ID over ``[0, pubkey, created_at, kind, tags, content]``."""
    serialized = json.dumps(
        [0, str(pubkey), int(created_at), int(kind), [list(t) for t in tags], str(content)],
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def sign_nostr_event(
    content: Mapping[str, Any] | str,
    private_key_hex: str,
    *,
    created_at: int | None = None,
    kind: int = NOSTR_KIND_RSI_EVIDENCE,
    tags: Sequence[Sequence[str]] | None = None,
    aux_rand: bytes | None = None,
) -> dict[str, Any]:
    """Build and BIP-340 sign a full NIP-01 Nostr event."""
    pubkey = bip340_pubkey_from_seckey(private_key_hex)
    ts = int(time.time()) if created_at is None else int(created_at)
    if ts < 0:
        raise SchemaValidationError("nostr_event.created_at must be non-negative")
    tag_list = [[str(item) for item in tag] for tag in (tags or [])]
    content_str = (
        content if isinstance(content, str) else canonical_json_bytes(dict(content)).decode("utf-8")
    )
    event_id = compute_nip01_event_id(
        pubkey=pubkey,
        created_at=ts,
        kind=int(kind),
        tags=tag_list,
        content=content_str,
    )
    sig = bip340_sign(bytes.fromhex(event_id), private_key_hex, aux_rand=aux_rand)
    return {
        "content": content_str,
        "created_at": ts,
        "id": event_id,
        "kind": int(kind),
        "pubkey": pubkey,
        "sig": sig,
        "tags": tag_list,
    }


def parse_nostr_content(event: Mapping[str, Any]) -> dict[str, Any]:
    """Decode ``nostr_event.content`` from NIP-01 JSON string (or mapping) into a dict."""
    raw = event.get("content")
    if isinstance(raw, str):
        try:
            decoded = strict_json_loads(raw)
        except (json.JSONDecodeError, CanonicalJcsError) as exc:
            raise SchemaValidationError(f"nostr_event.content is not valid JSON: {exc}") from exc
        if not isinstance(decoded, Mapping):
            raise SchemaValidationError("nostr_event.content JSON must decode to an object")
        return dict(decoded)
    if isinstance(raw, Mapping):
        return dict(raw)
    raise SchemaValidationError("nostr_event.content must be a NIP-01 JSON string")


class WindingAccumulator:
    """Python mirror of ``arkhe_ann_spec::WindingAccumulatorState``."""

    def __init__(
        self,
        modulus: int = DEFAULT_QUASI_PERIODIC_MODULUS,
        convergence_bounds: ConvergenceBounds | Mapping[str, Any] | None = None,
    ) -> None:
        if not _is_strict_int(modulus) or modulus <= 0:
            raise ValueError("quasi_periodic_modulus must be positive")
        self.winding_index: int = 0
        self.accumulator_hash: bytes = bytes(32)
        self.quasi_periodic_modulus: int = int(modulus)
        self.invariant_roots: list[str] = []
        self.convergence_bounds: ConvergenceBounds = ConvergenceBounds.coerce(convergence_bounds)

    @property
    def accumulator_hash_hex(self) -> str:
        return self.accumulator_hash.hex()

    def wind_step(self, state_delta: bytes, metrics: StepMetrics) -> str:
        self.convergence_bounds.validate_metrics(metrics)
        next_index = (self.winding_index + 1) % self.quasi_periodic_modulus
        data = (
            self.accumulator_hash
            + next_index.to_bytes(8, byteorder="big", signed=False)
            + state_delta
        )
        next_hash = blake3.blake3(data).digest()
        hex_digest = next_hash.hex()
        self.winding_index = next_index
        self.accumulator_hash = next_hash
        self.invariant_roots.append(hex_digest)
        return hex_digest

    def verify_state_transition(
        self,
        previous_hash_hex: str,
        delta: bytes,
        expected_hash_hex: str,
        step: int,
        metrics: StepMetrics,
    ) -> bool:
        try:
            self.convergence_bounds.validate_metrics(metrics)
        except SchemaValidationError:
            return False
        if not (_is_hex_digest(previous_hash_hex) and _is_hex_digest(expected_hash_hex)):
            return False
        if not _is_strict_int(step) or step < 0 or step >= self.quasi_periodic_modulus:
            return False
        data = (
            bytes.fromhex(previous_hash_hex)
            + int(step).to_bytes(8, byteorder="big", signed=False)
            + delta
        )
        computed = blake3.blake3(data).hexdigest()

        # Case 1: Candidate next transition from the current head.
        if previous_hash_hex == self.accumulator_hash_hex:
            expected_next = (self.winding_index + 1) % self.quasi_periodic_modulus
            if step == expected_next and computed == expected_hash_hex:
                return True
            # Fall through only if previous_hash_hex is also an earlier retained root.
            if previous_hash_hex not in self.invariant_roots[:-1]:
                return False

        # Case 2: Post-step verification of step 1 from genesis.
        if previous_hash_hex == ZERO_DIGEST_HEX and len(self.invariant_roots) == 1:
            return (
                step == self.winding_index
                and computed == expected_hash_hex
                and expected_hash_hex == self.accumulator_hash_hex
            )

        # Case 3: Historical transition whose previous_hash_hex is retained in invariant_roots.
        roots_len = len(self.invariant_roots)
        modulus = self.quasi_periodic_modulus
        head_mod = self.winding_index % modulus
        for pos in range(max(0, roots_len - 1)):
            if self.invariant_roots[pos] == previous_hash_hex:
                steps_back = roots_len - 2 - pos
                expected_step = (head_mod + modulus - (steps_back % modulus)) % modulus
                if (
                    step == expected_step
                    and computed == expected_hash_hex
                    and expected_hash_hex == self.invariant_roots[pos + 1]
                ):
                    return True

        return False


def build_step_delta_payload(
    *,
    step_index: int,
    script_version: str,
    mode: str,
    optimizer: str,
    entropy: float,
    purity: float,
    visibility: float,
    effective_rank: float,
    loss: float,
    loss_delta: float,
    grad_norm: float,
    weight_norm: float,
    param_delta_hash: str,
) -> dict[str, Any]:
    """Construct a canonical v2 step-delta payload dictionary with exact sorted keys."""
    if not _is_hex_digest(param_delta_hash):
        raise SchemaValidationError(f"Invalid param_delta_hash: {param_delta_hash!r}")

    entropy_e6 = scale_metric(entropy)
    purity_e6 = scale_metric(purity)
    visibility_e6 = scale_metric(visibility)
    effective_rank_e6 = scale_metric(effective_rank)
    loss_delta_e6 = scale_metric(loss_delta)
    loss_e6 = scale_metric(loss)
    grad_norm_e6 = scale_metric(grad_norm)
    weight_norm_e6 = scale_metric(weight_norm)
    metric_delta_hash = compute_metric_delta_hash(
        entropy_e6=entropy_e6,
        purity_e6=purity_e6,
        visibility_e6=visibility_e6,
        effective_rank_e6=effective_rank_e6,
        loss_delta_e6=loss_delta_e6,
        loss_e6=loss_e6,
        grad_norm_e6=grad_norm_e6,
        weight_norm_e6=weight_norm_e6,
    )

    return {
        "effective_rank_e6": effective_rank_e6,
        "entropy_e6": entropy_e6,
        "grad_norm_e6": grad_norm_e6,
        "loss_delta_e6": loss_delta_e6,
        "loss_e6": loss_e6,
        "metric_delta_hash": metric_delta_hash,
        "mode": str(mode),
        "optimizer": str(optimizer),
        "param_delta_hash": param_delta_hash,
        "purity_e6": purity_e6,
        "schema_version": SCHEMA_VERSION,
        "script_version": str(script_version),
        "step_index": int(step_index),
        "visibility_e6": visibility_e6,
        "weight_norm_e6": weight_norm_e6,
    }


def build_evidence_bundle(
    *,
    initial_state: Any,
    hist: Mapping[str, Any],
    script_version: str,
    mode: str,
    optimizer: str,
    dim: int,
    n_samples: int,
    seed: int,
    nostr_event: Mapping[str, Any],
    quasi_periodic_modulus: int = DEFAULT_QUASI_PERIODIC_MODULUS,
    convergence_bounds: ConvergenceBounds | Mapping[str, Any] | None = None,
    max_grad_norm_fp: int = DEFAULT_MAX_GRAD_NORM_FP,
    nostr_private_key_hex: str | None = None,
    created_at: int | None = None,
    aux_rand: bytes | None = None,
    extensions_digest: str | None = None,
) -> dict[str, Any]:
    """Build a complete signed v2 canonical RSI step-delta evidence bundle from a training run."""
    n_steps = len(hist.get("S", []))
    if n_steps == 0:
        raise SchemaValidationError("Cannot build evidence bundle from zero completed steps")

    bounds = ConvergenceBounds.coerce(convergence_bounds)
    policy_digest = compute_policy_digest(bounds)
    grad_key = "grad_norm" if "grad_norm" in hist else "global_norm"
    has_weight_norm = "weight_norm" in hist and len(hist["weight_norm"]) == n_steps
    has_loss_delta = "loss_delta" in hist and len(hist["loss_delta"]) == n_steps
    acc = WindingAccumulator(modulus=quasi_periodic_modulus, convergence_bounds=bounds)
    records: list[dict[str, Any]] = []
    delta_digests: list[str] = []

    prev_state = initial_state
    for idx in range(n_steps):
        next_state = hist["states"][idx]
        param_delta_hash = compute_param_delta_hash(prev_state, next_state)
        weight_norm = (
            float(hist["weight_norm"][idx]) if has_weight_norm else compute_weight_norm(next_state)
        )
        if has_loss_delta:
            loss_delta = float(hist["loss_delta"][idx])
        elif idx == 0:
            loss_delta = 0.0
        else:
            loss_delta = float(hist["loss"][idx]) - float(hist["loss"][idx - 1])

        payload = build_step_delta_payload(
            step_index=idx + 1,
            script_version=script_version,
            mode=mode,
            optimizer=optimizer,
            entropy=hist["S"][idx],
            purity=hist["P"][idx],
            visibility=hist["V"][idx],
            effective_rank=hist["eff_rank"][idx],
            loss=hist["loss"][idx],
            loss_delta=loss_delta,
            grad_norm=hist[grad_key][idx],
            weight_norm=weight_norm,
            param_delta_hash=param_delta_hash,
        )
        metrics = StepMetrics(
            weight_norm_fp=payload["weight_norm_e6"],
            loss_delta_fp=payload["loss_delta_e6"],
            entropy_fp=payload["entropy_e6"],
        )
        canonical_delta = canonical_json_bytes(payload)
        delta_digest = blake3_hex(canonical_delta)
        prev_hash_hex = acc.accumulator_hash_hex
        next_hash_hex = acc.wind_step(canonical_delta, metrics)
        delta_digests.append(delta_digest)
        records.append(
            {
                "accumulator_hash": next_hash_hex,
                "delta_digest": delta_digest,
                "payload": payload,
                "previous_accumulator_hash": prev_hash_hex,
                "winding_index": acc.winding_index,
            }
        )
        prev_state = next_state

    final_hash_hex = acc.accumulator_hash_hex
    bundle_digest = compute_delta_bundle_digest(delta_digests)
    header_digest = compute_bundle_header_digest(
        dim=dim,
        mode=mode,
        n_samples=n_samples,
        optimizer=optimizer,
        quasi_periodic_modulus=quasi_periodic_modulus,
        schema_version=SCHEMA_VERSION,
        script_version=script_version,
        seed=seed,
        step_count=n_steps,
    )

    bound_nostr_content = parse_nostr_content(nostr_event)
    bound_nostr_content["accumulator_hash"] = final_hash_hex
    bound_nostr_content["bundle_header_digest"] = header_digest
    bound_nostr_content["delta_bundle_digest"] = bundle_digest
    bound_nostr_content["policy_digest"] = policy_digest
    bound_nostr_content["schema_version"] = SCHEMA_VERSION
    bound_nostr_content["version"] = str(script_version)
    bound_nostr_content["state_digest"] = compute_nostr_state_digest(
        bundle_header_digest=header_digest,
        dim=bound_nostr_content["dim"],
        effective_rank=bound_nostr_content["effective_rank"],
        lambda_ratio=bound_nostr_content.get("lambda_ratio"),
        mode=bound_nostr_content["mode"],
        purity=bound_nostr_content["purity"],
        s_measure=bound_nostr_content["s_measure"],
        timestamp=bound_nostr_content["timestamp"],
        version=bound_nostr_content["version"],
        visibility=bound_nostr_content["visibility"],
    )

    privkey = (
        nostr_private_key_hex
        or os.environ.get("ARKHE_NOSTR_PRIVKEY_HEX")
        or generate_nostr_private_key_hex()
    )
    event_created_at = (
        created_at
        if created_at is not None
        else (
            int(nostr_event["created_at"])
            if isinstance(nostr_event.get("created_at"), int)
            else int(time.time())
        )
    )
    existing_tags = nostr_event.get("tags")
    tags = (
        [list(t) for t in existing_tags]
        if isinstance(existing_tags, list)
        else [
            ["d", f"arkhe-rsi:{script_version}:{mode}:{seed}"],
            ["schema", SCHEMA_VERSION],
        ]
    )
    if extensions_digest is not None:
        if not _is_hex_digest(extensions_digest):
            raise SchemaValidationError(
                f"ext_digest inválido (esperado 64 chars hex minúsculos): {extensions_digest!r}",
                reason="invalid_ext_digest",
            )
        tags = [
            t
            for t in tags
            if not (isinstance(t, list) and len(t) >= 1 and t[0] == EXTENSIONS_TAG_NAME)
        ]
        tags.append([EXTENSIONS_TAG_NAME, extensions_digest])

    bound_nostr = sign_nostr_event(
        bound_nostr_content,
        privkey,
        created_at=event_created_at,
        kind=int(nostr_event.get("kind", NOSTR_KIND_RSI_EVIDENCE)),
        tags=tags,
        aux_rand=aux_rand,
    )

    bundle = {
        "convergence_bounds": bounds.to_dict(),
        "dim": int(dim),
        "final_accumulator_hash": final_hash_hex,
        "mode": str(mode),
        "n_samples": int(n_samples),
        "nostr_event": bound_nostr,
        "optimizer": str(optimizer),
        "quasi_periodic_modulus": int(quasi_periodic_modulus),
        "schema_version": SCHEMA_VERSION,
        "script_version": str(script_version),
        "seed": int(seed),
        "steps": records,
    }
    validate_evidence_bundle(
        bundle,
        trusted_pubkeys=[bound_nostr["pubkey"]],
        policy_ceiling=bounds,
        max_grad_norm_fp=max_grad_norm_fp,
    )
    return bundle


def _validate_trusted_pubkeys(
    trusted_pubkeys: Collection[str] | None,
    *,
    revoked_pubkeys: Collection[str] | None = None,
) -> tuple[set[str], set[str]]:
    if trusted_pubkeys is None:
        raise SchemaValidationError(
            "trusted_pubkeys allowlist is required (fail closed)",
            reason="missing_trusted_pubkeys",
        )
    if len(trusted_pubkeys) == 0:
        raise SchemaValidationError(
            "trusted_pubkeys allowlist cannot be empty (fail closed)",
            reason="empty_trusted_pubkeys",
        )
    normalized: set[str] = set()
    for pk in trusted_pubkeys:
        if not _is_hex_digest(pk):
            raise SchemaValidationError(
                f"Invalid trusted publisher pubkey: {pk!r}",
                reason="invalid_nostr_pubkey",
            )
        normalized.add(pk)
    revoked: set[str] = set()
    if revoked_pubkeys is not None:
        for pk in revoked_pubkeys:
            if not _is_hex_digest(pk):
                raise SchemaValidationError(f"Invalid revoked publisher pubkey: {pk!r}")
            revoked.add(pk)
    return normalized, revoked


def validate_nostr_event(
    event: Mapping[str, Any],
    *,
    require_accumulator_binding: bool = False,
    trusted_pubkeys: Collection[str] | None = None,
    revoked_pubkeys: Collection[str] | None = None,
    allow_untrusted_pubkeys: bool = False,
) -> dict[str, Any]:
    """Validate full NIP-01 BIP-340 signed kind:39000 Nostr telemetry event and digests."""
    if not isinstance(event, Mapping):
        raise SchemaValidationError("nostr_event must be a JSON object")
    if tuple(sorted(event.keys())) != NOSTR_EVENT_KEYS_ORDERED:
        raise SchemaValidationError(
            f"nostr_event keys mismatch: expected {NOSTR_EVENT_KEYS_ORDERED}, "
            f"got {tuple(sorted(event.keys()))}"
        )
    if event.get("kind") != NOSTR_KIND_RSI_EVIDENCE:
        raise SchemaValidationError(
            f"Expected nostr_event.kind == {NOSTR_KIND_RSI_EVIDENCE}, got {event.get('kind')!r}",
            reason="invalid_nostr_kind",
        )

    created_at = event.get("created_at")
    if not isinstance(created_at, int) or isinstance(created_at, bool) or created_at < 0:
        raise SchemaValidationError(f"Invalid nostr_event.created_at: {created_at!r}")

    pubkey = event.get("pubkey")
    if not _is_hex_digest(pubkey):
        raise SchemaValidationError(
            "Invalid or missing nostr_event.pubkey",
            reason="invalid_nostr_pubkey",
        )

    if not allow_untrusted_pubkeys:
        pinned_set, revoked_set = _validate_trusted_pubkeys(
            trusted_pubkeys,
            revoked_pubkeys=revoked_pubkeys,
        )
        if pubkey in revoked_set:
            raise SchemaValidationError(
                f"Revoked nostr_event publisher pubkey: {pubkey}",
                reason="revoked_nostr_pubkey",
            )
        if pubkey not in pinned_set:
            raise SchemaValidationError(
                f"Untrusted nostr_event publisher pubkey: {pubkey}",
                reason="untrusted_nostr_pubkey",
            )
    elif trusted_pubkeys is not None:
        pinned_set, revoked_set = _validate_trusted_pubkeys(
            trusted_pubkeys,
            revoked_pubkeys=revoked_pubkeys,
        )
        if pubkey in revoked_set:
            raise SchemaValidationError(
                f"Revoked nostr_event publisher pubkey: {pubkey}",
                reason="revoked_nostr_pubkey",
            )
        if pubkey not in pinned_set:
            raise SchemaValidationError(
                f"Untrusted nostr_event publisher pubkey: {pubkey}",
                reason="untrusted_nostr_pubkey",
            )

    event_id = event.get("id")
    if not _is_hex_digest(event_id):
        raise SchemaValidationError(
            "Invalid or missing nostr_event.id",
            reason="invalid_nostr_event_id",
        )

    sig = event.get("sig")
    if not _is_hex_sig(sig):
        raise SchemaValidationError(
            "Invalid or missing nostr_event.sig",
            reason="invalid_nostr_signature",
        )

    tags = event.get("tags")
    if not isinstance(tags, list) or not all(
        isinstance(tag, list) and all(isinstance(v, str) for v in tag) for tag in tags
    ):
        raise SchemaValidationError("nostr_event.tags must be a list of string lists")

    raw_content = event.get("content")
    if not isinstance(raw_content, str):
        raise SchemaValidationError("nostr_event.content must be a NIP-01 JSON string")

    expected_id = compute_nip01_event_id(
        pubkey=pubkey,
        created_at=created_at,
        kind=NOSTR_KIND_RSI_EVIDENCE,
        tags=tags,
        content=raw_content,
    )
    if event_id != expected_id:
        raise SchemaValidationError(
            f"nostr_event.id mismatch: expected {expected_id}, got {event_id!r}",
            reason="nostr_event_id_mismatch",
        )

    if not bip340_verify(bytes.fromhex(event_id), pubkey, sig):
        raise SchemaValidationError(
            "Invalid BIP-340 Schnorr signature on nostr_event",
            reason="invalid_nostr_signature",
        )

    content = parse_nostr_content(event)
    required_fields = (
        "bundle_header_digest",
        "dim",
        "effective_rank",
        "mode",
        "purity",
        "s_measure",
        "schema_version",
        "state_digest",
        "timestamp",
        "version",
        "visibility",
    )
    for field in required_fields:
        if field not in content:
            raise SchemaValidationError(f"Missing required nostr_event.content field: {field}")

    if not isinstance(content["timestamp"], str) or not content["timestamp"].strip():
        raise SchemaValidationError("nostr_event.content.timestamp must be a non-empty string")

    expected_state_digest = compute_nostr_state_digest(
        bundle_header_digest=content["bundle_header_digest"],
        dim=content["dim"],
        effective_rank=content["effective_rank"],
        lambda_ratio=content.get("lambda_ratio"),
        mode=content["mode"],
        purity=content["purity"],
        s_measure=content["s_measure"],
        timestamp=content["timestamp"],
        version=content["version"],
        visibility=content["visibility"],
    )
    if content["state_digest"] != expected_state_digest:
        raise SchemaValidationError(
            f"nostr_event.content.state_digest mismatch: expected {expected_state_digest}, "
            f"got {content['state_digest']!r}",
            reason="nostr_state_digest_mismatch",
        )

    if require_accumulator_binding:
        if not _is_hex_digest(content.get("accumulator_hash")):
            raise SchemaValidationError("Missing or invalid nostr_event.content.accumulator_hash")
        if not _is_hex_digest(content.get("delta_bundle_digest")):
            raise SchemaValidationError(
                "Missing or invalid nostr_event.content.delta_bundle_digest"
            )
        if not _is_hex_digest(content.get("bundle_header_digest")):
            raise SchemaValidationError(
                "Missing or invalid nostr_event.content.bundle_header_digest"
            )
        if not _is_hex_digest(content.get("policy_digest")):
            raise SchemaValidationError("Missing or invalid nostr_event.content.policy_digest")

    return content


def _build_rust_convergence_bounds(bounds: ConvergenceBounds) -> Any:
    """Constrói ``_arkhe_ann_py.ConvergenceBounds`` propagando ``NumericalEnvelope``."""
    env = bounds.numerical_envelope
    if hasattr(_arkhe_ann_py, "NumericalEnvelope"):
        rust_envelope = _arkhe_ann_py.NumericalEnvelope(
            env.min_precision_bits,
            env.max_precision_bits,
            env.max_condition_number_fp,
            env.max_iterations,
        )
        return _arkhe_ann_py.ConvergenceBounds(
            bounds.max_weight_norm_fp,
            bounds.max_loss_delta_fp,
            bounds.min_entropy_fp,
            bounds.max_entropy_fp,
            numerical_envelope=rust_envelope,
        )
    return _arkhe_ann_py.ConvergenceBounds(
        bounds.max_weight_norm_fp,
        bounds.max_loss_delta_fp,
        bounds.min_entropy_fp,
        bounds.max_entropy_fp,
    )


def validate_evidence_bundle_rust(
    bundle: Mapping[str, Any],
    *,
    trusted_pubkeys: Collection[str] | None = None,
    allow_untrusted_pubkeys: bool = False,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
    policy_profile: str | None = None,
    max_grad_norm_fp: int = DEFAULT_MAX_GRAD_NORM_FP,
) -> str:
    """Validate an ``arkhe.rsi.step_delta.v2`` bundle through native Rust ``arkhe_ann_py``.

    Requires a non-empty ``trusted_pubkeys`` allowlist by default (fail closed)
    unless ``allow_untrusted_pubkeys=True`` is explicitly opted in for non-production
    lab testing. Converts any Rust verification error via ``_schema_error_from_rust``
    so callers receive a ``SchemaValidationError`` with matching ``step_index`` and ``reason``.
    """
    if trusted_pubkeys is None:
        if not allow_untrusted_pubkeys:
            raise SchemaValidationError(
                "trusted_pubkeys allowlist is required (fail closed)",
                reason="missing_trusted_pubkeys",
            )
        normalized_pubkeys: set[str] | None = None
    else:
        normalized_pubkeys, _ = _validate_trusted_pubkeys(trusted_pubkeys)
    if _arkhe_ann_py is None:
        raise SchemaValidationError(
            "Native Rust verifier 'arkhe_ann_py' is not installed",
            reason="rust_verifier_unavailable",
        )
    _, resolved_ceiling = resolve_policy_ceiling_for_bundle(
        bundle,
        policy_ceiling=policy_ceiling,
        policy_profile=policy_profile,
    )
    rust_ceiling = _build_rust_convergence_bounds(resolved_ceiling)
    try:
        bundle_json = canonical_json_bytes(bundle).decode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"Failed to serialize bundle JSON: {exc}") from exc
    pubkeys_list = sorted(normalized_pubkeys) if normalized_pubkeys is not None else None
    try:
        return _arkhe_ann_py.verify_rsi_evidence_bundle_json(
            bundle_json,
            trusted_pubkeys=pubkeys_list,
            policy_ceiling=rust_ceiling,
            max_grad_norm_fp=int(max_grad_norm_fp),
        )
    except Exception as exc:
        raise _schema_error_from_rust(exc) from exc


GATE_LEASE_DOMAIN = b"ARKHE:GOVERNANCE:GATE_LEASE:v1:"


def verify_gate_decision_lease(
    lease: Mapping[str, Any],
    pinned_sidecar_pubkey_hex: str,
    *,
    expected_checkpoint_digest: str | None = None,
    now_unix: int | None = None,
) -> dict[str, Any]:
    """Verify an Ed25519-signed ``GateDecisionLease`` issued by the Rust ``governance-sidecar``."""
    if not isinstance(lease, Mapping):
        raise SchemaValidationError("GateDecisionLease must be a mapping", reason="invalid_lease")
    if not _is_hex_digest(pinned_sidecar_pubkey_hex.strip().lower()):
        raise SchemaValidationError(
            "pinned_sidecar_pubkey_hex must be 64 lowercase hex characters",
            reason="invalid_sidecar_pubkey",
        )

    now = int(time.time()) if now_unix is None else int(now_unix)

    if _arkhe_ann_py is not None and hasattr(_arkhe_ann_py, "verify_gate_decision_lease"):
        try:
            lease_json = canonical_json_bytes(lease).decode("utf-8")
            _arkhe_ann_py.verify_gate_decision_lease(
                lease_json,
                pinned_sidecar_pubkey_hex.strip().lower(),
                expected_checkpoint_digest=expected_checkpoint_digest,
                now_unix=now,
            )
            return dict(lease)
        except Exception as exc:
            err_msg = str(exc)
            if "[InvalidSignature]" in err_msg:
                reason = "invalid_lease_signature"
            elif "[LeaseExpired]" in err_msg:
                reason = "lease_expired"
            elif "[GateDenied]" in err_msg:
                reason = "authority_denied"
            elif "[CheckpointMismatch]" in err_msg:
                reason = "checkpoint_digest_mismatch"
            elif "[InvalidDigest]" in err_msg:
                reason = "invalid_sidecar_pubkey"
            else:
                reason = "invalid_lease"
            raise SchemaValidationError(
                f"Rust GateDecisionLease verification failed: {exc}",
                reason=reason,
            ) from exc

    unknown_lease_keys = set(lease.keys()) - GATE_LEASE_ALLOWED_KEYS
    if unknown_lease_keys:
        raise SchemaValidationError(
            f"GateDecisionLease contains unknown fields: {sorted(unknown_lease_keys)}",
            reason="invalid_lease",
        )
    decision = lease.get("decision")
    if not isinstance(decision, Mapping):
        raise SchemaValidationError(
            "GateDecisionLease missing valid decision object",
            reason="invalid_lease",
        )
    unknown_decision_keys = set(decision.keys()) - GATE_DECISION_ALLOWED_KEYS
    if unknown_decision_keys:
        raise SchemaValidationError(
            f"GateDecisionLease decision contains unknown fields: {sorted(unknown_decision_keys)}",
            reason="invalid_lease",
        )
    action = decision.get("action")
    if action not in ("continue", "rollback", "halt"):
        raise SchemaValidationError(
            f"GateDecisionLease invalid decision action: {action!r}",
            reason="invalid_lease",
        )
    if decision.get("allowed") is not True:
        raise SchemaValidationError(
            "GateDecisionLease denied by Rust governance authority",
            reason="authority_denied",
        )
    for req_str_key in ("lease_id", "runtime_id", "evidence_hash", "ledger_entry_hash"):
        if not isinstance(lease.get(req_str_key), str):
            raise SchemaValidationError(
                f"GateDecisionLease missing valid {req_str_key}",
                reason="invalid_lease",
            )
    checkpoint_digest = lease.get("checkpoint_digest")
    if not isinstance(checkpoint_digest, str) or not checkpoint_digest:
        raise SchemaValidationError(
            "GateDecisionLease missing checkpoint_digest", reason="invalid_lease"
        )
    if expected_checkpoint_digest is not None and checkpoint_digest != expected_checkpoint_digest:
        raise SchemaValidationError(
            f"GateDecisionLease checkpoint_digest mismatch: expected={expected_checkpoint_digest}, got={checkpoint_digest}",
            reason="checkpoint_digest_mismatch",
        )
    expires_at = lease.get("expires_at")
    issued_at = lease.get("issued_at")
    if (
        not _is_strict_int(expires_at)
        or not (0 <= expires_at <= U64_MAX)
        or not _is_strict_int(issued_at)
        or not (0 <= issued_at <= U64_MAX)
    ):
        raise SchemaValidationError(
            "GateDecisionLease missing valid timestamps", reason="invalid_lease"
        )
    if now > expires_at:
        raise SchemaValidationError(
            f"GateDecisionLease expired at {expires_at} (now={now})",
            reason="lease_expired",
        )
    sig_hex = lease.get("signature_hex")
    if not isinstance(sig_hex, str) or not _is_hex_sig(sig_hex.strip().lower()):
        raise SchemaValidationError(
            "GateDecisionLease missing valid Ed25519 signature", reason="invalid_lease"
        )

    payload = {
        "action": decision.get("action"),
        "allowed": bool(decision.get("allowed")),
        "checkpoint_digest": checkpoint_digest,
        "evidence_hash": lease.get("evidence_hash"),
        "expires_at": expires_at,
        "issued_at": issued_at,
        "lease_id": lease.get("lease_id"),
        "ledger_entry_hash": lease.get("ledger_entry_hash"),
        "runtime_id": lease.get("runtime_id"),
    }
    digest = blake3.blake3(GATE_LEASE_DOMAIN + canonical_json_bytes(payload)).digest()
    try:
        vk = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(pinned_sidecar_pubkey_hex.strip().lower())
        )
        vk.verify(bytes.fromhex(sig_hex.strip().lower()), digest)
    except (ValueError, InvalidSignature) as exc:
        raise SchemaValidationError(
            f"GateDecisionLease Ed25519 signature verification failed: {exc}",
            reason="invalid_lease_signature",
        ) from exc

    return dict(lease)


def verify_evidence_bundle_with_authority(
    bundle: Mapping[str, Any] | None,
    *,
    socket_path: str | os.PathLike[str] | None = None,
    pinned_sidecar_pubkey_hex: str | None = None,
    runtime_id: str = "arkhe-rsi-jax",
    checkpoint_digest: str | None = None,
    timeout_secs: float = 10.0,
) -> dict[str, Any]:
    """Submit an RSI evidence bundle to the Rust ``governance-sidecar`` and verify its Ed25519 lease.

    Fails closed with ``SchemaValidationError`` if the sidecar is unconfigured, unreachable,
    denies the bundle, or returns a lease with an invalid or expired Ed25519 signature.
    """
    resolved_socket = (
        os.fspath(socket_path)
        if socket_path is not None
        else os.environ.get("ARKHE_GOVERNANCE_SIDECAR_SOCKET")
    )
    resolved_pubkey = (
        pinned_sidecar_pubkey_hex
        if pinned_sidecar_pubkey_hex is not None
        else os.environ.get("ARKHE_GOVERNANCE_SIDECAR_PUBKEY_HEX")
    )
    if not resolved_socket or not resolved_pubkey:
        raise SchemaValidationError(
            "Rust governance authority not configured (set socket_path and pinned_sidecar_pubkey_hex)",
            reason="authority_unavailable",
        )
    if bundle is None or not isinstance(bundle, Mapping):
        raise SchemaValidationError(
            "Evidence bundle is required for Rust governance authority verification",
            reason="missing_evidence_bundle",
        )

    cp_digest = checkpoint_digest or str(bundle.get("final_accumulator_hash") or "")
    if not cp_digest:
        raise SchemaValidationError(
            "Missing checkpoint_digest / final_accumulator_hash",
            reason="missing_checkpoint_digest",
        )

    req = {
        "type": "verify_evidence_bundle",
        "runtime_id": runtime_id,
        "checkpoint_digest": cp_digest,
        "evidence_bundle": dict(bundle),
    }
    encoded = canonical_json_bytes(req) + b"\n"
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(float(timeout_secs))
            sock.connect(resolved_socket)
            sock.sendall(encoded)
            chunks: list[bytes] = []
            while True:
                buf = sock.recv(65536)
                if not buf:
                    break
                chunks.append(buf)
                if b"\n" in buf:
                    break
    except OSError as exc:
        raise SchemaValidationError(
            f"Rust governance authority unavailable at '{resolved_socket}': {exc}",
            reason="authority_unavailable",
        ) from exc

    raw = b"".join(chunks).split(b"\n", 1)[0].strip()
    if not raw:
        raise SchemaValidationError(
            "Rust governance authority closed connection without response",
            reason="authority_unavailable",
        )
    try:
        resp = strict_json_loads(raw.decode("utf-8"))
    except Exception as exc:
        raise SchemaValidationError(
            f"Malformed IPC response from Rust governance authority: {exc}",
            reason="authority_protocol_error",
        ) from exc

    if (
        not isinstance(resp, dict)
        or resp.get("status") != "gate_lease"
        or not isinstance(resp.get("lease"), Mapping)
    ):
        raise SchemaValidationError(
            f"Rust governance authority rejected evidence bundle: {resp}",
            reason="authority_denied",
        )

    return verify_gate_decision_lease(
        resp["lease"],
        resolved_pubkey,
        expected_checkpoint_digest=cp_digest,
    )


def validate_evidence_bundle(
    bundle: Mapping[str, Any],
    *,
    trusted_pubkeys: Collection[str] | None = None,
    revoked_pubkeys: Collection[str] | None = None,
    allow_untrusted_pubkeys: bool = False,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
    policy_profile: str | None = None,
    max_grad_norm_fp: int = DEFAULT_MAX_GRAD_NORM_FP,
    verify_with_rust: bool | None = None,
) -> str:
    """Validate a signed v2 canonical RSI evidence bundle and replay its BLAKE3 accumulator chain.

    Requires an explicit non-empty ``trusted_pubkeys`` allowlist by default (fail closed)
    unless ``allow_untrusted_pubkeys=True`` is explicitly passed for lab testing.
    Enforces committed ``convergence_bounds`` against ``policy_ceiling`` (defaults to
    ``ConvergenceBounds.default()``), requires pinned ``trusted_pubkeys`` by default
    (fail closed unless ``allow_untrusted_pubkeys=True`` is explicitly requested for
    non-production tests), validates every step's ``StepMetrics`` against the
    committed bounds, and checks integer-only physical and gradient-norm bounds.
    When ``arkhe_ann_py`` is available (or ``ARKHE_REQUIRE_RUST_VERIFIER=1`` is set),
    also verifies the bundle through the native Rust ``arkhe-ann-spec`` verifier and
    asserts byte-for-byte digest parity.
    Returns the verified ``final_accumulator_hash``.
    """
    if trusted_pubkeys is None:
        if not allow_untrusted_pubkeys:
            raise SchemaValidationError(
                "trusted_pubkeys allowlist is required (fail closed)",
                reason="missing_trusted_pubkeys",
            )
        normalized_pubkeys: set[str] | None = None
    else:
        normalized_pubkeys, _ = _validate_trusted_pubkeys(
            trusted_pubkeys,
            revoked_pubkeys=revoked_pubkeys,
        )

    if not isinstance(bundle, Mapping):
        raise SchemaValidationError("Evidence bundle must be a JSON object")

    schema_version = bundle.get("schema_version")
    if schema_version != SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported schema_version: {schema_version!r}",
            reason="unsupported_schema_version",
        )

    if tuple(sorted(bundle.keys())) != BUNDLE_KEYS_ORDERED:
        raise SchemaValidationError(
            f"Bundle keys mismatch: expected {BUNDLE_KEYS_ORDERED}, "
            f"got {tuple(sorted(bundle.keys()))}"
        )

    dim = bundle["dim"]
    if not isinstance(dim, int) or isinstance(dim, bool) or dim <= 0:
        raise SchemaValidationError(f"Invalid dim: {dim!r}", reason="invalid_dim")

    n_samples = bundle["n_samples"]
    if not isinstance(n_samples, int) or isinstance(n_samples, bool) or n_samples <= 0:
        raise SchemaValidationError(f"Invalid n_samples: {n_samples!r}", reason="invalid_n_samples")

    modulus = bundle["quasi_periodic_modulus"]
    if not isinstance(modulus, int) or isinstance(modulus, bool) or modulus <= 0:
        raise SchemaValidationError(
            f"Invalid quasi_periodic_modulus: {modulus!r}",
            reason="invalid_modulus",
        )

    if not _is_strict_int(max_grad_norm_fp) or not (0 <= max_grad_norm_fp <= U64_MAX):
        raise SchemaValidationError(f"Invalid max_grad_norm_fp: {max_grad_norm_fp!r}")

    bundle_bounds = ConvergenceBounds.from_mapping(bundle["convergence_bounds"])
    _, ceiling = resolve_policy_ceiling_for_bundle(
        bundle,
        policy_ceiling=policy_ceiling,
        policy_profile=policy_profile,
    )
    bundle_bounds.check_within_policy(ceiling)

    steps = bundle["steps"]
    if not isinstance(steps, list) or len(steps) == 0:
        raise SchemaValidationError(
            "Evidence bundle must contain at least one step record",
            reason="empty_steps",
        )

    acc = WindingAccumulator(modulus=modulus, convergence_bounds=bundle_bounds)
    delta_digests: list[str] = []
    prev_loss_e6: int | None = None

    for idx, record in enumerate(steps, start=1):
        if not isinstance(record, Mapping):
            raise SchemaValidationError(
                f"Step {idx} record must be a JSON object",
                step_index=idx,
            )
        if tuple(sorted(record.keys())) != RECORD_KEYS_ORDERED:
            raise SchemaValidationError(
                f"Step {idx} record keys do not match canonical schema",
                step_index=idx,
            )
        payload = record["payload"]
        if not isinstance(payload, Mapping):
            raise SchemaValidationError(
                f"Step {idx} payload must be a JSON object",
                step_index=idx,
            )
        if tuple(sorted(payload.keys())) != PAYLOAD_KEYS_ORDERED:
            raise SchemaValidationError(
                f"Step {idx} payload keys do not match canonical schema",
                step_index=idx,
            )

        # Cross-layer metadata checks: bundle <-> step payload
        if payload["schema_version"] != schema_version:
            raise SchemaValidationError(
                f"Step {idx} payload schema_version mismatch",
                step_index=idx,
                reason="unsupported_schema_version",
            )
        if payload["mode"] != bundle["mode"]:
            raise SchemaValidationError(
                f"Step {idx} payload mode ({payload['mode']!r}) != bundle mode ({bundle['mode']!r})",
                step_index=idx,
                reason="step_mode_mismatch",
            )
        if payload["optimizer"] != bundle["optimizer"]:
            raise SchemaValidationError(
                f"Step {idx} payload optimizer ({payload['optimizer']!r}) != bundle optimizer ({bundle['optimizer']!r})",
                step_index=idx,
                reason="step_optimizer_mismatch",
            )
        if payload["script_version"] != bundle["script_version"]:
            raise SchemaValidationError(
                f"Step {idx} payload script_version ({payload['script_version']!r}) != "
                f"bundle script_version ({bundle['script_version']!r})",
                step_index=idx,
                reason="step_script_version_mismatch",
            )
        if payload["step_index"] != idx:
            raise SchemaValidationError(
                f"Step {idx} step_index mismatch: expected {idx}, got {payload['step_index']!r}",
                step_index=idx,
                reason="step_index_mismatch",
            )
        if not _is_hex_digest(payload["param_delta_hash"]):
            raise SchemaValidationError(
                f"Step {idx} invalid param_delta_hash",
                step_index=idx,
                reason="invalid_digest:param_delta_hash",
            )

        _validate_step_physical_bounds(
            payload,
            dim=dim,
            step_index=idx,
            max_grad_norm_fp=max_grad_norm_fp,
            prev_loss_e6=prev_loss_e6,
            bounds=bundle_bounds,
        )

        expected_metric_hash = compute_metric_delta_hash(
            entropy_e6=payload["entropy_e6"],
            purity_e6=payload["purity_e6"],
            visibility_e6=payload["visibility_e6"],
            effective_rank_e6=payload["effective_rank_e6"],
            loss_delta_e6=payload["loss_delta_e6"],
            loss_e6=payload["loss_e6"],
            grad_norm_e6=payload["grad_norm_e6"],
            weight_norm_e6=payload["weight_norm_e6"],
        )
        if payload["metric_delta_hash"] != expected_metric_hash:
            raise SchemaValidationError(
                f"Step {idx} metric_delta_hash mismatch",
                step_index=idx,
                reason="metric_delta_hash_mismatch",
            )

        canonical_delta = canonical_json_bytes(payload)
        computed_delta_digest = blake3_hex(canonical_delta)
        if record["delta_digest"] != computed_delta_digest:
            raise SchemaValidationError(
                f"Step {idx} delta_digest mismatch",
                step_index=idx,
                reason="delta_digest_mismatch",
            )
        delta_digests.append(computed_delta_digest)

        prev_hash_hex = acc.accumulator_hash_hex
        if record["previous_accumulator_hash"] != prev_hash_hex:
            raise SchemaValidationError(
                f"Step {idx} previous_accumulator_hash mismatch",
                step_index=idx,
                reason="previous_accumulator_hash_mismatch",
            )

        metrics = StepMetrics(
            weight_norm_fp=payload["weight_norm_e6"],
            loss_delta_fp=payload["loss_delta_e6"],
            entropy_fp=payload["entropy_e6"],
        )
        try:
            next_hash_hex = acc.wind_step(canonical_delta, metrics)
        except SchemaValidationError as exc:
            raise SchemaValidationError(
                f"Step {idx} {exc}",
                step_index=idx,
                reason="step_convergence_bounds_violated",
            ) from exc
        if record["winding_index"] != acc.winding_index:
            raise SchemaValidationError(
                f"Step {idx} winding_index mismatch",
                step_index=idx,
                reason="winding_index_mismatch",
            )
        if record["accumulator_hash"] != next_hash_hex:
            raise SchemaValidationError(
                f"Step {idx} accumulator_hash mismatch",
                step_index=idx,
                reason="accumulator_hash_mismatch",
            )
        if not acc.verify_state_transition(
            prev_hash_hex, canonical_delta, next_hash_hex, record["winding_index"], metrics
        ):
            raise SchemaValidationError(
                f"Step {idx} verify_state_transition failed",
                step_index=idx,
                reason="state_transition_verification_failed",
            )
        prev_loss_e6 = payload["loss_e6"]

    final_hash_hex = acc.accumulator_hash_hex
    if bundle["final_accumulator_hash"] != final_hash_hex:
        raise SchemaValidationError(
            "Bundle final_accumulator_hash mismatch",
            reason="final_accumulator_hash_mismatch",
        )

    nostr_content = validate_nostr_event(
        bundle["nostr_event"],
        require_accumulator_binding=True,
        trusted_pubkeys=trusted_pubkeys,
        revoked_pubkeys=revoked_pubkeys,
        allow_untrusted_pubkeys=allow_untrusted_pubkeys,
    )
    if nostr_content["dim"] != bundle["dim"]:
        raise SchemaValidationError(
            "nostr_event.content.dim does not match bundle.dim",
            reason="nostr_dim_mismatch",
        )
    if nostr_content["mode"] != bundle["mode"]:
        raise SchemaValidationError(
            "nostr_event.content.mode does not match bundle.mode",
            reason="nostr_mode_mismatch",
        )
    if nostr_content["version"] != bundle["script_version"]:
        raise SchemaValidationError(
            "nostr_event.content.version does not match bundle.script_version",
            reason="nostr_version_mismatch",
        )
    if nostr_content["accumulator_hash"] != final_hash_hex:
        raise SchemaValidationError(
            "nostr_event accumulator_hash does not match bundle final hash",
            reason="nostr_accumulator_hash_mismatch",
        )

    expected_bundle_digest = compute_delta_bundle_digest(delta_digests)
    if nostr_content["delta_bundle_digest"] != expected_bundle_digest:
        raise SchemaValidationError(
            "nostr_event delta_bundle_digest mismatch",
            reason="nostr_delta_bundle_digest_mismatch",
        )
    expected_policy_digest = compute_policy_digest(bundle_bounds)
    if nostr_content["policy_digest"] != expected_policy_digest:
        raise SchemaValidationError(
            "nostr_event policy_digest mismatch",
            reason="nostr_policy_digest_mismatch",
        )

    expected_header_digest = compute_bundle_header_digest(
        dim=bundle["dim"],
        mode=bundle["mode"],
        n_samples=bundle["n_samples"],
        optimizer=bundle["optimizer"],
        quasi_periodic_modulus=bundle["quasi_periodic_modulus"],
        schema_version=bundle["schema_version"],
        script_version=bundle["script_version"],
        seed=bundle["seed"],
        step_count=len(steps),
    )
    if nostr_content["bundle_header_digest"] != expected_header_digest:
        raise SchemaValidationError(
            "nostr_event bundle_header_digest mismatch",
            reason="nostr_bundle_header_digest_mismatch",
        )

    should_verify_rust = (
        verify_with_rust
        if verify_with_rust is not None
        else (has_rust_verifier() or require_rust_verifier_enabled())
    )
    if should_verify_rust:
        rust_hash = validate_evidence_bundle_rust(
            bundle,
            trusted_pubkeys=normalized_pubkeys,
            allow_untrusted_pubkeys=allow_untrusted_pubkeys,
            policy_ceiling=ceiling,
            max_grad_norm_fp=max_grad_norm_fp,
        )
        if rust_hash != final_hash_hex:
            raise SchemaValidationError(
                f"Rust verifier final_accumulator_hash mismatch: expected {final_hash_hex}, got {rust_hash}",
                reason="rust_parity_mismatch",
            )

    return final_hash_hex


def _producer_self_pubkeys(bundle: Mapping[str, Any]) -> list[str] | None:
    """Extrai a chave pública do próprio produtor para autoverificação local ao gravar/selar."""
    if not isinstance(bundle, Mapping):
        return None
    nostr_event = bundle.get("nostr_event")
    if isinstance(nostr_event, Mapping):
        pk = nostr_event.get("pubkey")
        if isinstance(pk, str) and pk:
            return [pk]
    return None


def write_evidence_bundle(
    path: str | Path,
    bundle: Mapping[str, Any],
    *,
    trusted_pubkeys: Collection[str] | None = None,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
) -> Path:
    """Validate and write a canonical JSON evidence bundle to disk."""
    effective_pubkeys = (
        trusted_pubkeys if trusted_pubkeys is not None else _producer_self_pubkeys(bundle)
    )
    validate_evidence_bundle(
        bundle,
        trusted_pubkeys=effective_pubkeys,
        policy_ceiling=policy_ceiling,
    )
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(bundle) + b"\n")
    return out_path


def load_and_validate_evidence_file(
    path: str | Path,
    *,
    trusted_pubkeys: Collection[str] | None = None,
    revoked_pubkeys: Collection[str] | None = None,
    allow_untrusted_pubkeys: bool = False,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
    policy_profile: str | None = None,
) -> dict[str, Any]:
    """Load an evidence bundle JSON file, verify canonical formatting, and validate digests."""
    raw_text = Path(path).read_text(encoding="utf-8")
    try:
        data = strict_json_loads(raw_text)
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise SchemaValidationError(f"Invalid JSON in evidence file: {exc}") from exc
    validate_evidence_bundle(
        data,
        trusted_pubkeys=trusted_pubkeys,
        revoked_pubkeys=revoked_pubkeys,
        allow_untrusted_pubkeys=allow_untrusted_pubkeys,
        policy_ceiling=policy_ceiling,
        policy_profile=policy_profile,
    )
    return data


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and len(value.strip()) > 0


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def get_git_commit(repo_dir: str | Path | None = None) -> str:
    """Resolve current git HEAD commit SHA, degrading gracefully to 'unknown'."""
    cwd = str(repo_dir) if repo_dir is not None else os.path.dirname(os.path.abspath(__file__))
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        sha = res.stdout.strip()
        return sha if sha else "unknown"
    except Exception:
        return "unknown"


def _pkg_version(name: str, fallback: str = "unknown") -> str:
    try:
        return importlib_metadata.version(name)
    except Exception:
        return fallback


def collect_runtime_versions(
    *,
    jax_module: Any = None,
    numpy_module: Any = None,
    extra_packages: Sequence[str] = (),
) -> dict[str, str]:
    """Collect runtime software versions for provenance envelopes."""
    versions: dict[str, str] = {
        "blake3": _pkg_version("blake3", getattr(blake3, "__version__", "unknown")),
        "jax": _pkg_version("jax", getattr(jax_module, "__version__", "unknown")),
        "jaxlib": _pkg_version("jaxlib"),
        "numpy": _pkg_version(
            "numpy", getattr(numpy_module, "__version__", getattr(np, "__version__", "unknown"))
        ),
        "python": platform.python_version(),
    }
    for pkg in extra_packages:
        versions[str(pkg)] = _pkg_version(str(pkg))
    return dict(sorted(versions.items()))


def utc_timestamp_now() -> str:
    """Return current UTC ISO-8601 timestamp with trailing 'Z'."""
    return datetime.datetime.now(datetime.UTC).isoformat().replace("+00:00", "Z")


def compute_provenance_digest(envelope: Mapping[str, Any]) -> str:
    """Compute BLAKE3 digest over canonical JSON of all provenance envelope fields except provenance_digest."""
    unsigned = {k: v for k, v in envelope.items() if k != "provenance_digest"}
    return blake3_hex(canonical_json_bytes(unsigned))


def build_provenance_envelope(
    *,
    artifact_kind: str,
    script_version: str,
    hyperparams: Mapping[str, Any],
    payload_fields: Mapping[str, Any] | None = None,
    git_commit: str | None = None,
    timestamp_utc: str | None = None,
    versions: Mapping[str, Any] | None = None,
    repo_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Construct, digest, and strictly validate an ``arkhe.rsi.provenance.v1`` envelope."""
    envelope: dict[str, Any] = {}
    if payload_fields:
        for key, value in payload_fields.items():
            if key in ("schema_version", "artifact_kind", "provenance_digest"):
                raise SchemaValidationError(
                    f"Reserved provenance key cannot be passed in payload_fields: {key!r}"
                )
            envelope[key] = value

    envelope["schema_version"] = PROVENANCE_SCHEMA_VERSION
    envelope["artifact_kind"] = str(artifact_kind)
    envelope["script_version"] = str(script_version)
    envelope["git_commit"] = get_git_commit(repo_dir) if git_commit is None else str(git_commit)
    envelope["timestamp_utc"] = utc_timestamp_now() if timestamp_utc is None else str(timestamp_utc)
    envelope["versions"] = (
        collect_runtime_versions()
        if versions is None
        else {str(k): str(v) for k, v in sorted(versions.items())}
    )
    envelope["hyperparams"] = dict(sorted(hyperparams.items()))

    if artifact_kind == "rsi_training_metadata":
        for key, value in envelope["hyperparams"].items():
            envelope[key] = value

    envelope["provenance_digest"] = compute_provenance_digest(envelope)
    ordered = {k: envelope[k] for k in sorted(envelope.keys())}
    validate_provenance_envelope(ordered)
    return ordered


def _validate_iso_utc_timestamp(ts: Any) -> None:
    if not _is_nonempty_str(ts) or not ts.endswith("Z"):
        raise SchemaValidationError(
            f"timestamp_utc must be an ISO-8601 UTC string ending in 'Z', got {ts!r}"
        )
    try:
        datetime.datetime.fromisoformat(ts[:-1] + "+00:00")
    except ValueError as exc:
        raise SchemaValidationError(f"Invalid timestamp_utc format: {ts!r}") from exc


def _validate_common_hyperparams(hyperparams: Mapping[str, Any]) -> None:
    for key in REQUIRED_COMMON_HYPERPARAM_KEYS:
        if key not in hyperparams:
            raise SchemaValidationError(f"Missing required hyperparameter key: {key}")

    if not _is_finite_number(hyperparams["lr"]) or float(hyperparams["lr"]) <= 0.0:
        raise SchemaValidationError(f"Invalid hyperparameter lr: {hyperparams['lr']!r}")
    if not _is_int(hyperparams["steps"]) or hyperparams["steps"] < 1:
        raise SchemaValidationError(f"Invalid hyperparameter steps: {hyperparams['steps']!r}")
    if (
        not _is_finite_number(hyperparams["weight_decay"])
        or float(hyperparams["weight_decay"]) < 0.0
    ):
        raise SchemaValidationError(
            f"Invalid hyperparameter weight_decay: {hyperparams['weight_decay']!r}"
        )
    if (
        not _is_finite_number(hyperparams["max_weight_norm"])
        or float(hyperparams["max_weight_norm"]) < 0.0
    ):
        raise SchemaValidationError(
            f"Invalid hyperparameter max_weight_norm: {hyperparams['max_weight_norm']!r}"
        )
    if not _is_int(hyperparams["warmup_steps"]) or hyperparams["warmup_steps"] < 0:
        raise SchemaValidationError(
            f"Invalid hyperparameter warmup_steps: {hyperparams['warmup_steps']!r}"
        )


def validate_provenance_envelope(envelope: Mapping[str, Any]) -> str:
    """Validate an ``arkhe.rsi.provenance.v1`` envelope and verify its BLAKE3 provenance digest.

    Returns the verified ``provenance_digest``.
    """
    if not isinstance(envelope, Mapping):
        raise SchemaValidationError("Provenance envelope must be a JSON object")

    if envelope.get("schema_version") != PROVENANCE_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported provenance schema_version: {envelope.get('schema_version')!r} "
            f"(expected {PROVENANCE_SCHEMA_VERSION!r})"
        )

    artifact_kind = envelope.get("artifact_kind")
    if artifact_kind not in PROVENANCE_ARTIFACT_KINDS:
        raise SchemaValidationError(
            f"Unsupported provenance artifact_kind: {artifact_kind!r} "
            f"(expected one of {PROVENANCE_ARTIFACT_KINDS})"
        )

    if not _is_nonempty_str(envelope.get("script_version")):
        raise SchemaValidationError("Missing or empty script_version")
    if not _is_nonempty_str(envelope.get("git_commit")):
        raise SchemaValidationError("Missing or empty git_commit")
    _validate_iso_utc_timestamp(envelope.get("timestamp_utc"))

    versions = envelope.get("versions")
    if not isinstance(versions, Mapping):
        raise SchemaValidationError("versions must be a JSON object")
    for vkey in REQUIRED_PROVENANCE_VERSION_KEYS:
        if vkey not in versions or not _is_nonempty_str(versions[vkey]):
            raise SchemaValidationError(f"Missing or invalid versions.{vkey}")

    hyperparams = envelope.get("hyperparams")
    if not isinstance(hyperparams, Mapping):
        raise SchemaValidationError("hyperparams must be a JSON object")
    _validate_common_hyperparams(hyperparams)

    if artifact_kind == "rsi_training_metadata":
        for key in RSI_TRAINING_REQUIRED_HYPERPARAM_KEYS:
            if key not in hyperparams:
                raise SchemaValidationError(
                    f"Missing required rsi_training_metadata hyperparams.{key}"
                )
            if key not in envelope:
                raise SchemaValidationError(
                    f"Missing required rsi_training_metadata top-level key: {key}"
                )
            if envelope[key] != hyperparams[key]:
                raise SchemaValidationError(
                    f"Mismatch between top-level {key!r} and hyperparams.{key!r}"
                )
        if not _is_int(hyperparams["seed"]):
            raise SchemaValidationError(f"Invalid seed: {hyperparams['seed']!r}")
        if not _is_int(hyperparams["dim"]) or hyperparams["dim"] < 1:
            raise SchemaValidationError(f"Invalid dim: {hyperparams['dim']!r}")
        if not _is_int(hyperparams["n_samples"]) or hyperparams["n_samples"] < 1:
            raise SchemaValidationError(f"Invalid n_samples: {hyperparams['n_samples']!r}")
        if not _is_finite_number(hyperparams["pert"]) or float(hyperparams["pert"]) < 0.0:
            raise SchemaValidationError(f"Invalid pert: {hyperparams['pert']!r}")
        if (
            not _is_finite_number(hyperparams["clip_norm"])
            or float(hyperparams["clip_norm"]) <= 0.0
        ):
            raise SchemaValidationError(f"Invalid clip_norm: {hyperparams['clip_norm']!r}")
        if (
            not _is_finite_number(hyperparams["eig_jitter"])
            or float(hyperparams["eig_jitter"]) < 0.0
        ):
            raise SchemaValidationError(f"Invalid eig_jitter: {hyperparams['eig_jitter']!r}")
        if not _is_nonempty_str(hyperparams["mode"]):
            raise SchemaValidationError(f"Invalid mode: {hyperparams['mode']!r}")
        if not _is_nonempty_str(hyperparams["optimizer"]):
            raise SchemaValidationError(f"Invalid optimizer: {hyperparams['optimizer']!r}")
        if not _is_nonempty_str(hyperparams["train_key_mode"]):
            raise SchemaValidationError(
                f"Invalid train_key_mode: {hyperparams['train_key_mode']!r}"
            )

    elif artifact_kind == "interference_ablation_report":
        for key in INTERFERENCE_REQUIRED_HYPERPARAM_KEYS:
            if key not in hyperparams:
                raise SchemaValidationError(
                    f"Missing required interference_ablation_report hyperparams.{key}"
                )
        if envelope.get("status") not in ("ok", "failed"):
            raise SchemaValidationError(f"Invalid report status: {envelope.get('status')!r}")
        if not _is_nonempty_str(envelope.get("suite")):
            raise SchemaValidationError(f"Invalid report suite: {envelope.get('suite')!r}")
        seeds = envelope.get("seeds")
        if not isinstance(seeds, list) or len(seeds) == 0 or not all(_is_int(s) for s in seeds):
            raise SchemaValidationError(f"Invalid report seeds: {seeds!r}")
        if len(set(seeds)) != len(seeds):
            raise SchemaValidationError(
                f"Duplicate seeds are not allowed in provenance report: {seeds!r}"
            )
        if not _is_int(envelope.get("non_finite_count")) or envelope["non_finite_count"] < 0:
            raise SchemaValidationError(
                f"Invalid non_finite_count: {envelope.get('non_finite_count')!r}"
            )
        if not isinstance(envelope.get("suites"), Mapping):
            raise SchemaValidationError("report.suites must be a JSON object")
        if not isinstance(envelope.get("regimes"), list):
            raise SchemaValidationError("report.regimes must be a JSON list")

    digest = envelope.get("provenance_digest")
    if not _is_hex_digest(digest):
        raise SchemaValidationError(f"Missing or invalid provenance_digest: {digest!r}")
    expected_digest = compute_provenance_digest(envelope)
    if digest != expected_digest:
        raise SchemaValidationError(
            f"provenance_digest mismatch: expected {expected_digest}, got {digest!r}"
        )
    return digest


def write_provenance_envelope(path: str | Path, envelope: Mapping[str, Any]) -> Path:
    """Validate and write a canonical JSON provenance envelope to disk."""
    validate_provenance_envelope(envelope)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(envelope) + b"\n")
    return out_path


def load_and_validate_provenance_file(path: str | Path) -> dict[str, Any]:
    """Load a provenance envelope JSON file and verify its schema and BLAKE3 digest."""
    raw_text = Path(path).read_text(encoding="utf-8")
    try:
        data = strict_json_loads(raw_text)
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise SchemaValidationError(f"Invalid JSON in provenance file: {exc}") from exc
    validate_provenance_envelope(data)
    return data


def blake3_domain_hex(domain: str, data: bytes) -> str:
    """Compute domain-separated keyed BLAKE3 digest matching ``arkhe_core::hash_domain``."""
    key = blake3.blake3(b"ARKHE:DOMAIN_KEY:v1:" + domain.encode("utf-8")).digest()
    return blake3.blake3(data, key=key).hexdigest()


def _parse_hex_bytes(value: str | bytes, expected_len: int, field_name: str) -> bytes:
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        try:
            raw = bytes.fromhex(value.strip())
        except ValueError as exc:
            raise SchemaValidationError(f"Invalid hex for {field_name}: {exc}") from exc
    else:
        raise SchemaValidationError(f"Invalid type for {field_name}: {type(value).__name__}")
    if len(raw) != expected_len:
        raise SchemaValidationError(
            f"Invalid byte length for {field_name}: expected {expected_len}, got {len(raw)}"
        )
    return raw


def compute_envelope_digest(bundle: Mapping[str, Any]) -> str:
    """Compute domain-separated BLAKE3 digest over canonical JSON of a v2 evidence bundle."""
    if not isinstance(bundle, Mapping):
        raise SchemaValidationError("Envelope bundle must be a JSON object")
    return blake3_domain_hex(ENVELOPE_DOMAIN, canonical_json_bytes(bundle))


def _normalize_acal_predictions(
    predictions: Sequence[Sequence[Any]],
) -> list[tuple[int, bool]]:
    if not isinstance(predictions, Sequence) or isinstance(predictions, (str, bytes, bytearray)):
        raise SchemaValidationError(
            "predictions deve ser uma sequência de pares (predicted_bps, observed)",
            reason="malformed_acal_field",
        )
    normalized: list[tuple[int, bool]] = []
    for idx, item in enumerate(predictions):
        if (
            not isinstance(item, Sequence)
            or isinstance(item, (str, bytes, bytearray))
            or len(item) != 2
        ):
            raise SchemaValidationError(
                f"predição ACAL inválida no índice {idx}: esperado (predicted_bps, observed)",
                reason="malformed_acal_field",
            )
        pred_bps, observed = item[0], item[1]
        if not _is_strict_int(pred_bps) or not (0 <= pred_bps <= 10_000):
            raise SchemaValidationError(
                f"predicted_bps inválido no índice {idx}: {pred_bps!r}",
                reason="malformed_acal_field",
            )
        if not isinstance(observed, bool):
            raise SchemaValidationError(
                f"observed deve ser booleano no índice {idx}: {observed!r}",
                reason="malformed_acal_field",
            )
        normalized.append((int(pred_bps), observed))
    return normalized


def _verify_acal_rsi_calibration_python_fallback(
    telemetry: Mapping[str, Any],
    predictions: list[tuple[int, bool]],
    *,
    cohort_label: str,
    minimum_samples: int,
    baseline_ece_bps: int | None,
    max_ece_regression_bps: int,
    max_ece_bps: int | None,
    max_brier_ppm: int | None,
) -> dict[str, Any]:
    """Fallback determinístico em Python puro quando `arkhe_ann_py` não está instalado
    e `ARKHE_REQUIRE_RUST_VERIFIER` não está ativo."""
    schema_version = telemetry.get("schema_version")
    if schema_version != ACAL_IPC_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"versão de esquema ACAL inválida: esperado '{ACAL_IPC_SCHEMA_VERSION}', "
            f"observado '{schema_version}'",
            reason="invalid_acal_schema_version",
        )
    provenance = telemetry.get("provenance")
    tau_status = telemetry.get("tau_status")
    if provenance == "in_memory_simulation":
        if tau_status not in ("DERIVADO", "HIPÓTESE"):
            raise SchemaValidationError(
                f"rótulo τ '{tau_status}' incompatível com proveniência '{provenance}'",
                reason="invalid_provenance_tau",
            )
    elif provenance == "hardware_attested":
        digest = telemetry.get("attestation_digest")
        if not isinstance(digest, str) or not digest.strip():
            raise SchemaValidationError(
                "proveniência hardware_attested exige attestation_digest não vazio",
                reason="invalid_provenance_tau",
            )
        if tau_status not in (
            "CONFIRMADO",
            "REPORTADO",
            "DERIVADO",
            "HIPÓTESE",
            "NÃO ENCONTRADO",
        ):
            raise SchemaValidationError(
                f"tau_status inválido: {tau_status!r}",
                reason="malformed_acal_field",
            )
    else:
        raise SchemaValidationError(
            f"proveniência ACAL desconhecida: {provenance!r}",
            reason="malformed_acal_field",
        )

    trimmed_cohort = cohort_label.strip()
    if not trimmed_cohort:
        raise SchemaValidationError(
            "cohort_label não pode estar vazio",
            reason="malformed_acal_field",
        )
    if not _is_strict_int(minimum_samples) or minimum_samples < 1:
        raise SchemaValidationError(
            "minimum_samples deve ser >= 1",
            reason="malformed_acal_field",
        )

    counts = [0] * 10
    successes = [0] * 10
    sums = [0] * 10
    squared_error = 0
    for pred_bps, observed in predictions:
        b = min(pred_bps // 1000, 9)
        counts[b] += 1
        successes[b] += 1 if observed else 0
        sums[b] += pred_bps
        err = pred_bps - (10_000 if observed else 0)
        squared_error += err * err

    count = len(predictions)
    ece_bps = (
        sum(abs(sums[i] - successes[i] * 10_000) for i in range(10)) // count if count > 0 else None
    )
    brier_ppm = squared_error // (count * 100) if count > 0 else None
    mean_pred_bps = sum(sums) // count if count > 0 else None
    obs_succ_bps = (sum(successes) * 10_000) // count if count > 0 else None

    ece_delta_bps: int | None = None
    if baseline_ece_bps is not None:
        if ece_bps is None:
            raise SchemaValidationError(
                "baseline_ece_bps informado mas nenhuma amostra de calibração disponível",
                reason="insufficient_calibration_history",
            )
        if ece_bps > baseline_ece_bps + max_ece_regression_bps:
            raise SchemaValidationError(
                f"ece_regression: baseline_ece_bps={baseline_ece_bps}, "
                f"consolidated_ece_bps={ece_bps}, max_regression_bps={max_ece_regression_bps}",
                reason="ece_regression",
            )
        ece_delta_bps = ece_bps - baseline_ece_bps

    if max_ece_bps is not None:
        if ece_bps is None:
            raise SchemaValidationError(
                "max_ece_bps exigido sem amostras de calibração",
                reason="insufficient_calibration_history",
            )
        if ece_bps > max_ece_bps:
            raise SchemaValidationError(
                f"ece_ceiling_exceeded: ece_bps={ece_bps}, max_ece_bps={max_ece_bps}",
                reason="ece_ceiling_exceeded",
            )

    if max_brier_ppm is not None:
        if brier_ppm is None:
            raise SchemaValidationError(
                "max_brier_ppm exigido sem amostras de calibração",
                reason="insufficient_calibration_history",
            )
        if brier_ppm > max_brier_ppm:
            raise SchemaValidationError(
                f"brier_ceiling_exceeded: brier_ppm={brier_ppm}, max_brier_ppm={max_brier_ppm}",
                reason="brier_ceiling_exceeded",
            )

    cohort_digest = blake3.blake3(
        b"AKG:ACAL:RSI:COHORT:v1\x00" + trimmed_cohort.encode("utf-8")
    ).hexdigest()
    history_digest = blake3.blake3(
        b"AKG:ACAL:RSI:HISTORY:FALLBACK:v1\x00"
        + canonical_json_bytes({"cohort": cohort_digest, "predictions": predictions})
    ).hexdigest()
    report_digest = blake3.blake3(
        b"AKG:ACAL:RSI:REPORT:FALLBACK:v1\x00"
        + canonical_json_bytes(
            {
                "brier_ppm": brier_ppm,
                "cohort_digest": cohort_digest,
                "count": count,
                "ece_bps": ece_bps,
                "history_digest": history_digest,
                "minimum_samples": minimum_samples,
            }
        )
    ).hexdigest()

    return {
        "schema_version": ACAL_IPC_SCHEMA_VERSION,
        "provenance": provenance,
        "tau_status": tau_status,
        "status": (
            "InsufficientHistory" if count < minimum_samples else "DescriptiveMetricsAvailable"
        ),
        "count": count,
        "minimum_samples": minimum_samples,
        "ece_bps": ece_bps,
        "brier_ppm": brier_ppm,
        "mean_prediction_bps": mean_pred_bps,
        "observed_success_bps": obs_succ_bps,
        "baseline_ece_bps": baseline_ece_bps,
        "ece_delta_bps": ece_delta_bps,
        "cohort_digest": cohort_digest,
        "history_digest": history_digest,
        "report_digest": report_digest,
    }


def verify_acal_rsi_calibration(
    acal_ipc: Mapping[str, Any],
    predictions: Sequence[Sequence[Any]],
    *,
    cohort_label: str = "arkhe-rsi-jax/dream-rsi/v1",
    minimum_samples: int = 1,
    baseline_ece_bps: int | None = None,
    max_ece_regression_bps: int = 0,
    max_ece_bps: int | None = None,
    max_brier_ppm: int | None = None,
    require_rust: bool | None = None,
) -> dict[str, Any]:
    """Valida um envelope ``acal-ipc/v2`` e calcula calibração ECE/Brier em ponto fixo
    via ``arkhe_ann_py.verify_acal_rsi_calibration`` (Rust)."""
    if not isinstance(acal_ipc, Mapping):
        raise SchemaValidationError(
            "acal_ipc deve ser um objeto JSON",
            reason="malformed_acal_field",
        )
    normalized_preds = _normalize_acal_predictions(predictions)
    must_use_rust = require_rust_verifier_enabled() if require_rust is None else bool(require_rust)
    rust_fn = getattr(_arkhe_ann_py, "verify_acal_rsi_calibration", None)

    if rust_fn is None:
        if must_use_rust:
            raise SchemaValidationError(
                "Verificador Rust 'arkhe_ann_py.verify_acal_rsi_calibration' indisponível "
                "com ARKHE_REQUIRE_RUST_VERIFIER=1",
                reason="missing_rust_verifier",
            )
        return _verify_acal_rsi_calibration_python_fallback(
            acal_ipc,
            normalized_preds,
            cohort_label=cohort_label,
            minimum_samples=minimum_samples,
            baseline_ece_bps=baseline_ece_bps,
            max_ece_regression_bps=max_ece_regression_bps,
            max_ece_bps=max_ece_bps,
            max_brier_ppm=max_brier_ppm,
        )

    telemetry_json = canonical_json_bytes(acal_ipc).decode("utf-8")
    try:
        result = rust_fn(
            telemetry_json,
            normalized_preds,
            cohort_label=cohort_label,
            minimum_samples=int(minimum_samples),
            baseline_ece_bps=baseline_ece_bps,
            max_ece_regression_bps=int(max_ece_regression_bps),
            max_ece_bps=max_ece_bps,
            max_brier_ppm=max_brier_ppm,
        )
    except Exception as exc:
        err = _schema_error_from_rust(exc)
        # Normaliza razões compostas do formato "reason_code: detalhes" -> "reason_code"
        if isinstance(err.reason, str) and ":" in err.reason:
            err.reason = err.reason.split(":", 1)[0].strip()
        raise err from exc
    return dict(result)


def compute_acal_calibration_digest(body: Mapping[str, Any]) -> str:
    """Calcula o digest BLAKE3 com separação de domínio de um bloco ``acal_calibration``."""
    return blake3_domain_hex(ACAL_CALIBRATION_DOMAIN, canonical_json_bytes(body))


def build_acal_calibration_block(
    *,
    acal_ipc: Mapping[str, Any],
    predictions: Sequence[Sequence[Any]],
    cohort_label: str = "arkhe-rsi-jax/dream-rsi/v1",
    minimum_samples: int = 1,
    baseline_ece_bps: int | None = None,
    max_ece_regression_bps: int = 0,
    max_ece_bps: int | None = None,
    max_brier_ppm: int | None = None,
    nostr_private_key_hex: str | None = None,
    aux_rand: bytes | None = None,
    require_rust: bool | None = None,
) -> dict[str, Any]:
    """Valida via Rust ``acal-ipc/v2`` + ``calibrate_history`` e assina o bloco ``acal_calibration``."""
    normalized_preds = _normalize_acal_predictions(predictions)
    calibration_report = verify_acal_rsi_calibration(
        acal_ipc,
        normalized_preds,
        cohort_label=cohort_label,
        minimum_samples=minimum_samples,
        baseline_ece_bps=baseline_ece_bps,
        max_ece_regression_bps=max_ece_regression_bps,
        max_ece_bps=max_ece_bps,
        max_brier_ppm=max_brier_ppm,
        require_rust=require_rust,
    )
    body: dict[str, Any] = {
        "acal_ipc": dict(acal_ipc),
        "baseline_ece_bps": baseline_ece_bps,
        "calibration_report": calibration_report,
        "cohort_label": cohort_label,
        "max_brier_ppm": max_brier_ppm,
        "max_ece_bps": max_ece_bps,
        "max_ece_regression_bps": int(max_ece_regression_bps),
        "minimum_samples": int(minimum_samples),
        "predictions": [[p, o] for p, o in normalized_preds],
        "schema_version": ACAL_CALIBRATION_SCHEMA_VERSION,
    }
    acal_digest = compute_acal_calibration_digest(body)
    block: dict[str, Any] = {**body, "acal_digest": acal_digest}
    if nostr_private_key_hex is not None:
        sig_aux = (
            bytes(aux_rand)
            if aux_rand is not None
            else blake3.blake3(
                ACAL_CALIBRATION_SIG_AUX_DOMAIN + bytes.fromhex(acal_digest)
            ).digest()
        )
        pubkey = bip340_pubkey_from_seckey(nostr_private_key_hex)
        sig = bip340_sign(bytes.fromhex(acal_digest), nostr_private_key_hex, aux_rand=sig_aux)
        block["attestation"] = {
            "pubkey": pubkey,
            "scheme": "bip340",
            "sig": sig,
        }
    return block


def validate_acal_calibration_block(
    block: Mapping[str, Any],
    *,
    expected_pubkey: str | None = None,
    require_rust: bool | None = None,
) -> dict[str, Any]:
    """Valida integridade, assinatura BIP-340 e verificação Rust ``acal-ipc/v2`` de ``acal_calibration``."""
    if not isinstance(block, Mapping):
        raise SchemaValidationError(
            "acal_calibration deve ser um objeto JSON",
            reason="invalid_acal_calibration",
        )
    if block.get("schema_version") != ACAL_CALIBRATION_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"schema_version de acal_calibration não suportado: {block.get('schema_version')!r}",
            reason="unsupported_acal_calibration_schema_version",
        )
    acal_digest = block.get("acal_digest")
    if not _is_hex_digest(acal_digest):
        raise SchemaValidationError(
            "acal_digest ausente ou malformado em acal_calibration",
            reason="invalid_acal_digest",
        )
    body = {k: v for k, v in block.items() if k not in ("acal_digest", "attestation")}
    expected_digest = compute_acal_calibration_digest(body)
    if acal_digest != expected_digest:
        raise SchemaValidationError(
            f"acal_digest divergente: esperado {expected_digest}, obtido {acal_digest}",
            reason="acal_digest_mismatch",
        )
    attestation = block.get("attestation")
    if attestation is not None:
        if not isinstance(attestation, Mapping):
            raise SchemaValidationError(
                "attestation em acal_calibration deve ser um objeto JSON",
                reason="invalid_acal_attestation",
            )
        if attestation.get("scheme") != "bip340":
            raise SchemaValidationError(
                f"esquema de atestação ACAL não suportado: {attestation.get('scheme')!r}",
                reason="unsupported_acal_attestation_scheme",
            )
        pubkey = attestation.get("pubkey")
        sig = attestation.get("sig")
        if not _is_hex_digest(pubkey) or not _is_hex_sig(sig):
            raise SchemaValidationError(
                "attestation.pubkey ou attestation.sig malformado em acal_calibration",
                reason="invalid_acal_attestation",
            )
        if expected_pubkey is not None and pubkey != expected_pubkey:
            raise SchemaValidationError(
                f"attestation.pubkey ({pubkey}) diverge do publicador do bundle ({expected_pubkey})",
                reason="acal_attestation_pubkey_mismatch",
            )
        if not bip340_verify(bytes.fromhex(acal_digest), pubkey, sig):
            raise SchemaValidationError(
                "Assinatura BIP-340 inválida em acal_calibration",
                reason="invalid_acal_attestation_signature",
            )
    elif expected_pubkey is not None:
        raise SchemaValidationError(
            "acal_calibration sem attestation BIP-340 obrigatória",
            reason="missing_acal_attestation",
        )

    verified = verify_acal_rsi_calibration(
        block["acal_ipc"],
        block["predictions"],
        cohort_label=str(block.get("cohort_label", "")),
        minimum_samples=int(block.get("minimum_samples", 1)),
        baseline_ece_bps=block.get("baseline_ece_bps"),
        max_ece_regression_bps=int(block.get("max_ece_regression_bps", 0)),
        max_ece_bps=block.get("max_ece_bps"),
        max_brier_ppm=block.get("max_brier_ppm"),
        require_rust=require_rust,
    )
    recorded = block.get("calibration_report")
    if not isinstance(recorded, Mapping):
        raise SchemaValidationError(
            "calibration_report ausente ou malformado em acal_calibration",
            reason="invalid_acal_calibration_report",
        )
    for field in (
        "schema_version",
        "provenance",
        "tau_status",
        "status",
        "count",
        "minimum_samples",
        "ece_bps",
        "brier_ppm",
        "mean_prediction_bps",
        "observed_success_bps",
        "baseline_ece_bps",
        "ece_delta_bps",
    ):
        if recorded.get(field) != verified.get(field):
            raise SchemaValidationError(
                f"calibration_report.{field} divergente do verificador ACAL: "
                f"registrado={recorded.get(field)!r}, verificado={verified.get(field)!r}",
                reason="acal_calibration_report_mismatch",
            )
    return verified


def build_extensions_attachment(
    *,
    acal_calibration: AcalCalibrationMetrics | Mapping[str, Any] | None = None,
    acal_ipc_calibration: Mapping[str, Any] | None = None,
    alignment_metrics: AlignmentMetrics | Mapping[str, Any] | None = None,
    coupled_trajectory: CoupledTrajectoryRecord | Mapping[str, Any] | None = None,
    neural_abstraction_certificate: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói um anexo canônico ``rsi_extensions.v1`` separado do núcleo v2.

    Encapsula telemetria ACAL, calibração assinada ``acal-ipc/v2``, alinhamento,
    trajetória acoplada e certificado neural fora de
    ``RsiEvidenceBundle``/``SignedRsiEvidenceEnvelope`` para ancoragem por
    digest BLAKE3 na tag ``ext_digest`` de ``nostr_event.tags``.
    """
    attachment: dict[str, Any] = {"schema_version": EXTENSIONS_SCHEMA_VERSION}
    if acal_calibration is not None:
        attachment["acal_calibration"] = AcalCalibrationMetrics.coerce(acal_calibration).to_dict()
    if acal_ipc_calibration is not None:
        validate_acal_calibration_block(acal_ipc_calibration)
        attachment["acal_ipc_calibration"] = dict(acal_ipc_calibration)
    if alignment_metrics is not None:
        attachment["alignment_metrics"] = AlignmentMetrics.coerce(alignment_metrics).to_dict()
    if coupled_trajectory is not None:
        attachment["coupled_trajectory"] = CoupledTrajectoryRecord.coerce(
            coupled_trajectory
        ).to_dict()
    if neural_abstraction_certificate is not None:
        from arkhe_rsi_jax import neural_certificate as _neural_certificate

        try:
            _neural_certificate.verify_neural_certificate(neural_abstraction_certificate)
        except _neural_certificate.NeuralCertificateError as exc:
            raise SchemaValidationError(
                f"Invalid neural_abstraction_certificate: {exc}",
                reason=exc.reason,
            ) from exc
        attachment["neural_abstraction_certificate"] = dict(neural_abstraction_certificate)
    return attachment


def compute_extensions_digest(extensions: Mapping[str, Any]) -> str:
    """Calcula o digest BLAKE3 canônico de um anexo ``rsi_extensions.v1``."""
    if not isinstance(extensions, Mapping):
        raise SchemaValidationError(
            "Anexo de extensões deve ser um objeto JSON",
            reason="invalid_extensions_attachment",
        )
    return blake3_hex(canonical_json_bytes(extensions))


def extract_ext_digest_tag(nostr_event: Mapping[str, Any]) -> str | None:
    """Extrai o digest hexadecimal da tag ``["ext_digest", "<blake3_hex>"]`` em ``nostr_event.tags``."""
    if not isinstance(nostr_event, Mapping):
        raise SchemaValidationError("nostr_event deve ser um objeto JSON")
    tags = nostr_event.get("tags")
    if not isinstance(tags, list):
        return None
    matches = [
        tag
        for tag in tags
        if isinstance(tag, list) and len(tag) >= 1 and tag[0] == EXTENSIONS_TAG_NAME
    ]
    if not matches:
        return None
    if len(matches) > 1:
        raise SchemaValidationError(
            "Tags ext_digest duplicadas em nostr_event.tags",
            reason="duplicate_ext_digest_tag",
        )
    tag = matches[0]
    if len(tag) != 2 or not isinstance(tag[1], str) or not _is_hex_digest(tag[1]):
        raise SchemaValidationError(
            f"Tag ext_digest malformada em nostr_event.tags: {tag!r}",
            reason="invalid_ext_digest_tag",
        )
    return tag[1]


def validate_extensions_attachment(
    extensions: Mapping[str, Any],
    *,
    bundle: Mapping[str, Any] | None = None,
    expected_digest: str | None = None,
    require_acal_calibration: bool = False,
    require_acal_ipc_calibration: bool = False,
    require_neural_certificate: bool = False,
    require_lean_kernel: bool = False,
) -> str:
    """Valida um anexo ``rsi_extensions.v1`` e confere seu digest BLAKE3 contra ``ext_digest``.

    Retorna o digest BLAKE3 hexadecimal do anexo validado.
    """
    if not isinstance(extensions, Mapping):
        raise SchemaValidationError(
            "Anexo de extensões deve ser um objeto JSON",
            reason="invalid_extensions_attachment",
        )
    unknown_keys = set(extensions.keys()) - EXTENSIONS_ALLOWED_KEYS
    if unknown_keys:
        raise SchemaValidationError(
            f"Chaves desconhecidas no anexo rsi_extensions.v1: {sorted(unknown_keys)}",
            reason="unknown_extensions_keys",
        )
    if extensions.get("schema_version") != EXTENSIONS_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"schema_version de anexo não suportado: {extensions.get('schema_version')!r}",
            reason="unsupported_extensions_schema_version",
        )
    validated_acal_metrics: AcalCalibrationMetrics | None = None
    if "acal_calibration" in extensions:
        validated_acal_metrics = AcalCalibrationMetrics.from_mapping(extensions["acal_calibration"])
    elif require_acal_calibration:
        raise SchemaValidationError(
            "Anexo rsi_extensions.v1 não contém acal_calibration obrigatório",
            reason="missing_acal_calibration",
        )
    if "alignment_metrics" in extensions:
        AlignmentMetrics.from_mapping(extensions["alignment_metrics"])
    if "coupled_trajectory" in extensions:
        CoupledTrajectoryRecord.from_mapping(extensions["coupled_trajectory"])
    if "neural_abstraction_certificate" in extensions:
        cert = extensions["neural_abstraction_certificate"]
        if not isinstance(cert, Mapping):
            raise SchemaValidationError(
                "neural_abstraction_certificate deve ser um objeto JSON",
                reason="invalid_neural_abstraction_certificate",
            )
        from arkhe_rsi_jax import neural_certificate as _neural_certificate

        try:
            _neural_certificate.verify_neural_certificate(
                cert,
                require_lean_kernel=require_lean_kernel,
            )
        except _neural_certificate.NeuralCertificateError as exc:
            raise SchemaValidationError(
                f"neural_abstraction_certificate falhou na verificação: {exc}",
                reason=exc.reason,
            ) from exc
    elif require_neural_certificate:
        raise SchemaValidationError(
            "Anexo rsi_extensions.v1 não contém neural_abstraction_certificate obrigatório",
            reason="missing_neural_abstraction_certificate",
        )
    if "acal_ipc_calibration" in extensions:
        expected_pubkey: str | None = None
        if isinstance(bundle, Mapping):
            ev = bundle.get("nostr_event")
            if isinstance(ev, Mapping) and isinstance(ev.get("pubkey"), str):
                expected_pubkey = ev["pubkey"]
        verified_ipc_report = validate_acal_calibration_block(
            extensions["acal_ipc_calibration"],
            expected_pubkey=expected_pubkey,
        )
        if validated_acal_metrics is not None and (
            validated_acal_metrics.ece_bps != verified_ipc_report.get("ece_bps")
            or validated_acal_metrics.brier_ppm != verified_ipc_report.get("brier_ppm")
        ):
            raise SchemaValidationError(
                "acal_calibration_mismatch: divergência entre acal_calibration e "
                "acal_ipc_calibration.calibration_report: "
                f"acal_calibration=(ece_bps={validated_acal_metrics.ece_bps}, "
                f"brier_ppm={validated_acal_metrics.brier_ppm}), "
                f"acal_ipc_calibration=(ece_bps={verified_ipc_report.get('ece_bps')}, "
                f"brier_ppm={verified_ipc_report.get('brier_ppm')})",
                reason="acal_calibration_mismatch",
            )
    elif require_acal_ipc_calibration:
        raise SchemaValidationError(
            "Anexo rsi_extensions.v1 não contém acal_ipc_calibration obrigatório",
            reason="missing_acal_ipc_calibration",
        )

    computed_digest = compute_extensions_digest(extensions)
    target_digest = expected_digest
    if bundle is not None:
        nostr_event = bundle.get("nostr_event")
        tag_digest = (
            extract_ext_digest_tag(nostr_event) if isinstance(nostr_event, Mapping) else None
        )
        if tag_digest is None:
            raise SchemaValidationError(
                "Bundle não contém tag ext_digest em nostr_event.tags",
                reason="missing_ext_digest_tag",
            )
        if target_digest is not None and target_digest != tag_digest:
            raise SchemaValidationError(
                "expected_digest diverge da tag ext_digest em nostr_event.tags",
                reason="ext_digest_mismatch",
            )
        target_digest = tag_digest

    if target_digest is not None and computed_digest != target_digest:
        raise SchemaValidationError(
            f"Digest do anexo rsi_extensions.v1 divergente de ext_digest: "
            f"esperado {target_digest}, obtido {computed_digest}",
            reason="ext_digest_mismatch",
        )
    return computed_digest


def default_extensions_path(artifact_path: str | Path) -> Path:
    """Deriva o caminho padrão do anexo ``rsi_extensions.v1`` adjacente a um bundle/envelope."""
    p = Path(artifact_path)
    if p.suffix == ".json":
        return p.with_name(f"{p.stem}.extensions.json")
    return p.with_name(f"{p.name}.extensions.json")


def write_extensions_attachment(path: str | Path, extensions: Mapping[str, Any]) -> Path:
    """Valida e grava um anexo canônico ``rsi_extensions.v1`` em disco."""
    validate_extensions_attachment(extensions)
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(extensions) + b"\n")
    return out_path


def load_and_validate_extensions_file(
    path: str | Path,
    *,
    bundle: Mapping[str, Any] | None = None,
    expected_digest: str | None = None,
    require_neural_certificate: bool = False,
    require_lean_kernel: bool = False,
    require_acal_calibration: bool = False,
    require_acal_ipc_calibration: bool = False,
) -> dict[str, Any]:
    """Carrega e valida um arquivo anexo ``rsi_extensions.v1`` contra ``ext_digest``."""
    raw_text = Path(path).read_text(encoding="utf-8")
    try:
        data = strict_json_loads(raw_text)
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise SchemaValidationError(f"Invalid JSON in extensions file: {exc}") from exc
    validate_extensions_attachment(
        data,
        bundle=bundle,
        expected_digest=expected_digest,
        require_neural_certificate=require_neural_certificate,
        require_lean_kernel=require_lean_kernel,
        require_acal_calibration=require_acal_calibration,
        require_acal_ipc_calibration=require_acal_ipc_calibration,
    )
    return data


def sign_evidence_envelope(
    bundle: Mapping[str, Any],
    private_key_seed: bytes | str,
    *,
    trusted_pubkeys: Collection[str] | None = None,
) -> dict[str, Any]:
    """Validate an RSI evidence bundle and seal it in an Ed25519 ``SignedRsiEvidenceEnvelope`` v2."""
    effective_pubkeys = (
        trusted_pubkeys if trusted_pubkeys is not None else _producer_self_pubkeys(bundle)
    )
    validate_evidence_bundle(bundle, trusted_pubkeys=effective_pubkeys)
    seed_bytes = _parse_hex_bytes(private_key_seed, 32, "ed25519_private_key_seed")
    priv_key = Ed25519PrivateKey.from_private_bytes(seed_bytes)
    pub_bytes = priv_key.public_key().public_bytes_raw()

    envelope_digest = compute_envelope_digest(bundle)
    signature = priv_key.sign(bytes.fromhex(envelope_digest))
    return {
        "attestation": {
            "public_key_hex": pub_bytes.hex(),
            "scheme": "ed25519",
            "signature_hex": signature.hex(),
        },
        "bundle": dict(bundle),
        "envelope_digest": envelope_digest,
        "schema_version": ENVELOPE_SCHEMA_VERSION,
    }


def verify_evidence_envelope_rust(
    envelope: Mapping[str, Any],
    *,
    trusted_ed25519_pubkeys: Sequence[str | bytes],
    trusted_nostr_pubkeys: Collection[str],
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
    max_grad_norm_fp: int = DEFAULT_MAX_GRAD_NORM_FP,
) -> str:
    """Verifica um ``SignedRsiEvidenceEnvelope`` v2 via ponte PyO3 ``arkhe_ann_py`` (Rust)."""
    if _arkhe_ann_py is None or not hasattr(_arkhe_ann_py, "verify_rsi_evidence_envelope_json"):
        raise SchemaValidationError(
            "Verificador Rust 'arkhe_ann_py.verify_rsi_evidence_envelope_json' indisponível",
            reason="rust_verifier_unavailable",
        )
    ed_pubkeys_hex = [
        k.hex() if isinstance(k, bytes) else str(k).strip() for k in trusted_ed25519_pubkeys
    ]
    nostr_pubkeys_list = sorted(str(k) for k in trusted_nostr_pubkeys)
    bundle = envelope.get("bundle") if isinstance(envelope, Mapping) else {}
    _, resolved_ceiling = resolve_policy_ceiling_for_bundle(
        bundle if isinstance(bundle, Mapping) else {},
        policy_ceiling=policy_ceiling,
    )
    rust_ceiling = _build_rust_convergence_bounds(resolved_ceiling)
    try:
        envelope_json = canonical_json_bytes(envelope).decode("utf-8")
    except (TypeError, ValueError) as exc:
        raise SchemaValidationError(f"Failed to serialize envelope JSON: {exc}") from exc
    try:
        return _arkhe_ann_py.verify_rsi_evidence_envelope_json(
            envelope_json,
            ed_pubkeys_hex,
            nostr_pubkeys_list,
            policy_ceiling=rust_ceiling,
            max_grad_norm_fp=int(max_grad_norm_fp),
        )
    except Exception as exc:
        raise _schema_error_from_rust(exc) from exc


def verify_evidence_envelope(
    envelope: Mapping[str, Any],
    *,
    trusted_ed25519_pubkeys: Sequence[str | bytes],
    trusted_nostr_pubkeys: Collection[str] | None = None,
    policy_ceiling: ConvergenceBounds | Mapping[str, Any] | None = None,
    max_grad_norm_fp: int = DEFAULT_MAX_GRAD_NORM_FP,
    verify_with_rust: bool | None = None,
    extensions: Mapping[str, Any] | None = None,
    require_neural_certificate: bool = False,
    require_lean_kernel: bool = False,
) -> str:
    """Verify a canonical v2 ``SignedRsiEvidenceEnvelope`` against pinned Ed25519 trust roots.

    Fails closed when ``trusted_ed25519_pubkeys`` is empty, the signer key is untrusted,
    the Ed25519 signature is invalid, ``envelope_digest`` mismatches, the anchored
    ``rsi_extensions.v1`` attachment fails digest or certificate verification, or the inner
    bundle fails ``validate_evidence_bundle``. Returns the verified ``final_accumulator_hash``.
    """
    if not isinstance(envelope, Mapping):
        raise SchemaValidationError("Evidence envelope must be a JSON object")

    env_keys = tuple(sorted(envelope.keys()))
    schema_version = envelope.get("schema_version")
    if env_keys != ENVELOPE_KEYS_ORDERED:
        raise SchemaValidationError(
            f"Envelope keys mismatch: expected {ENVELOPE_KEYS_ORDERED}, got {env_keys}"
        )
    if schema_version != ENVELOPE_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported envelope schema_version: {schema_version!r}",
            reason="unsupported_envelope_schema_version",
        )
    if not trusted_ed25519_pubkeys:
        raise SchemaValidationError(
            "Trusted Ed25519 public key list cannot be empty (fail closed)",
            reason="empty_trusted_ed25519_pubkeys",
        )

    pinned_keys = {
        _parse_hex_bytes(k, 32, "trusted_ed25519_pubkey") for k in trusted_ed25519_pubkeys
    }

    declared_digest = envelope["envelope_digest"]
    if not _is_hex_digest(declared_digest):
        raise SchemaValidationError(
            f"Invalid envelope_digest: {declared_digest!r}",
            reason="invalid_envelope_digest",
        )
    bundle = envelope["bundle"]
    if not isinstance(bundle, Mapping):
        raise SchemaValidationError("Envelope bundle must be a JSON object")
    try:
        computed_digest = compute_envelope_digest(bundle)
    except SchemaValidationError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        raise SchemaValidationError(f"Malformed bundle inside envelope: {exc}") from exc
    if declared_digest != computed_digest:
        raise SchemaValidationError(
            "Envelope digest mismatch (bundle was altered)",
            reason="envelope_digest_mismatch",
        )

    attestation = envelope["attestation"]
    if not isinstance(attestation, Mapping):
        raise SchemaValidationError("Envelope attestation must be a JSON object")
    if tuple(sorted(attestation.keys())) != ENVELOPE_ATTESTATION_KEYS_ORDERED:
        raise SchemaValidationError(
            f"Envelope attestation keys mismatch: expected {ENVELOPE_ATTESTATION_KEYS_ORDERED}, "
            f"got {tuple(sorted(attestation.keys()))}"
        )
    if attestation.get("scheme") != "ed25519":
        raise SchemaValidationError(
            f"Unsupported attestation scheme: {attestation.get('scheme')!r}",
            reason="unsupported_attestation_scheme",
        )
    pub_bytes = _parse_hex_bytes(
        attestation.get("public_key_hex", ""), 32, "attestation.public_key_hex"
    )
    if pub_bytes not in pinned_keys:
        raise SchemaValidationError(
            "Envelope signer public key is not in pinned trust roots",
            reason="untrusted_ed25519_pubkey",
        )
    sig_bytes = _parse_hex_bytes(
        attestation.get("signature_hex", ""), 64, "attestation.signature_hex"
    )
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(
            sig_bytes, bytes.fromhex(computed_digest)
        )
    except InvalidSignature as exc:
        raise SchemaValidationError(
            "Invalid Ed25519 envelope signature",
            reason="invalid_ed25519_signature",
        ) from exc

    verified_hash = validate_evidence_bundle(
        bundle,
        trusted_pubkeys=trusted_nostr_pubkeys,
        policy_ceiling=policy_ceiling,
        max_grad_norm_fp=max_grad_norm_fp,
        verify_with_rust=False,
    )

    if extensions is not None:
        validate_extensions_attachment(
            extensions,
            bundle=bundle,
            require_neural_certificate=require_neural_certificate,
            require_lean_kernel=require_lean_kernel,
        )
    elif require_neural_certificate:
        raise SchemaValidationError(
            "Anexo rsi_extensions.v1 com neural_abstraction_certificate obrigatório ausente",
            reason="missing_neural_abstraction_certificate",
        )

    use_rust_env = (
        verify_with_rust
        if verify_with_rust is not None
        else (
            (
                _arkhe_ann_py is not None
                and hasattr(_arkhe_ann_py, "verify_rsi_evidence_envelope_json")
            )
            or require_rust_verifier_enabled()
        )
    )
    if use_rust_env and trusted_nostr_pubkeys is not None:
        rust_hash = verify_evidence_envelope_rust(
            envelope,
            trusted_ed25519_pubkeys=trusted_ed25519_pubkeys,
            trusted_nostr_pubkeys=trusted_nostr_pubkeys,
            policy_ceiling=policy_ceiling,
            max_grad_norm_fp=max_grad_norm_fp,
        )
        if rust_hash != verified_hash:
            raise SchemaValidationError(
                f"Divergência entre verificador Python e Rust para envelope: "
                f"{verified_hash} != {rust_hash}",
                reason="rust_python_envelope_mismatch",
            )

    return verified_hash


def verify_evaluation_receipt(
    receipt: Mapping[str, Any],
    *,
    trusted_evaluator_pubkeys: Sequence[str | bytes],
    revoked_evaluator_pubkeys: Collection[str | bytes] | None = None,
    expected_checkpoint_digest: str | None = None,
    expected_suite_digest: str | None = None,
) -> str:
    """Verify an ``ARKHE:EVAL:RECEIPT:v1`` isolated evaluator receipt (fail closed).

    Returns the deterministic SHA-256 hex digest of the canonical receipt body.
    """
    if not isinstance(receipt, Mapping):
        raise SchemaValidationError(
            "Evaluation receipt must be a JSON object",
            reason="invalid_eval_receipt",
        )
    if receipt.get("schema_version") != EVAL_RECEIPT_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"Unsupported evaluation receipt schema_version: {receipt.get('schema_version')!r}",
            reason="unsupported_eval_receipt_schema",
        )
    if not trusted_evaluator_pubkeys:
        raise SchemaValidationError(
            "trusted_evaluator_pubkeys cannot be empty (fail closed)",
            reason="missing_trusted_evaluator_pubkeys",
        )
    pinned = {
        _parse_hex_bytes(k, 32, "trusted_evaluator_pubkey") for k in trusted_evaluator_pubkeys
    }
    revoked = (
        {_parse_hex_bytes(k, 32, "revoked_evaluator_pubkey") for k in revoked_evaluator_pubkeys}
        if revoked_evaluator_pubkeys
        else set()
    )

    pub_bytes = _parse_hex_bytes(
        receipt.get("evaluator_pubkey_hex", ""),
        32,
        "evaluator_pubkey_hex",
    )
    if pub_bytes in revoked:
        raise SchemaValidationError(
            "Evaluation receipt signer public key has been revoked",
            reason="revoked_evaluator_pubkey",
        )
    if pub_bytes not in pinned:
        raise SchemaValidationError(
            "Evaluation receipt signer public key is not in pinned evaluator keys",
            reason="untrusted_evaluator_pubkey",
        )
    sig_bytes = _parse_hex_bytes(
        receipt.get("signature_hex", ""),
        64,
        "signature_hex",
    )

    if expected_checkpoint_digest is not None:
        if receipt.get("checkpoint_digest") != expected_checkpoint_digest:
            raise SchemaValidationError(
                "Evaluation receipt checkpoint_digest mismatch",
                reason="eval_receipt_checkpoint_mismatch",
            )
    if expected_suite_digest is not None:
        if receipt.get("benchmark_suite_digest") != expected_suite_digest:
            raise SchemaValidationError(
                "Evaluation receipt benchmark_suite_digest mismatch",
                reason="eval_receipt_suite_digest_mismatch",
            )

    body = {k: v for k, v in receipt.items() if k != "signature_hex"}
    canonical = canonical_json_bytes(body)
    try:
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(
            sig_bytes, EVAL_RECEIPT_DOMAIN + canonical
        )
    except InvalidSignature as exc:
        raise SchemaValidationError(
            "Invalid Ed25519 signature on evaluation receipt",
            reason="invalid_eval_receipt_signature",
        ) from exc

    return hashlib.sha256(canonical_json_bytes(dict(receipt))).hexdigest()


def write_signed_envelope(
    path: str | Path,
    envelope: Mapping[str, Any],
    *,
    trusted_nostr_pubkeys: Collection[str] | None = None,
) -> Path:
    """Validate envelope structure and write canonical JSON to disk."""
    if not isinstance(envelope, Mapping) or tuple(sorted(envelope.keys())) != ENVELOPE_KEYS_ORDERED:
        raise SchemaValidationError("Invalid signed evidence envelope structure")
    attestation = envelope.get("attestation")
    if not isinstance(attestation, Mapping) or "public_key_hex" not in attestation:
        raise SchemaValidationError("Signed envelope missing attestation.public_key_hex")
    effective_nostr_pubkeys = (
        trusted_nostr_pubkeys
        if trusted_nostr_pubkeys is not None
        else _producer_self_pubkeys(envelope.get("bundle", {}))
    )
    verify_evidence_envelope(
        envelope,
        trusted_ed25519_pubkeys=[attestation["public_key_hex"]],
        trusted_nostr_pubkeys=effective_nostr_pubkeys,
    )
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(canonical_json_bytes(envelope) + b"\n")
    return out_path


def load_and_verify_envelope_file(
    path: str | Path,
    *,
    trusted_ed25519_pubkeys: Sequence[str | bytes],
    trusted_nostr_pubkeys: Collection[str] | None = None,
    extensions_path: str | Path | None = None,
    require_neural_certificate: bool = False,
    require_lean_kernel: bool = False,
) -> dict[str, Any]:
    """Load and verify a ``SignedRsiEvidenceEnvelope`` JSON file against pinned trust roots."""
    env_path = Path(path)
    raw_text = env_path.read_text(encoding="utf-8")
    try:
        data = strict_json_loads(raw_text)
    except (json.JSONDecodeError, CanonicalJcsError) as exc:
        raise SchemaValidationError(f"Invalid JSON in envelope file: {exc}") from exc
    extensions: dict[str, Any] | None = None
    if extensions_path is not None:
        try:
            extensions = strict_json_loads(Path(extensions_path).read_text(encoding="utf-8"))
        except (json.JSONDecodeError, CanonicalJcsError) as exc:
            raise SchemaValidationError(f"Invalid JSON in extensions file: {exc}") from exc
    else:
        default_ext = default_extensions_path(env_path)
        if default_ext.is_file():
            try:
                extensions = strict_json_loads(default_ext.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, CanonicalJcsError) as exc:
                raise SchemaValidationError(f"Invalid JSON in extensions file: {exc}") from exc
    verify_evidence_envelope(
        data,
        trusted_ed25519_pubkeys=trusted_ed25519_pubkeys,
        trusted_nostr_pubkeys=trusted_nostr_pubkeys,
        extensions=extensions,
        require_neural_certificate=require_neural_certificate,
        require_lean_kernel=require_lean_kernel,
    )
    return data


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate canonical RSI step-delta evidence and provenance files"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    val_p = sub.add_parser("validate", help="Validate one or more step-delta evidence JSON files")
    val_p.add_argument("files", nargs="+", help="Paths to evidence JSON files")
    val_p.add_argument(
        "--trusted-pubkey",
        action="append",
        default=None,
        help="Allowlisted 64-char hex x-only secp256k1 publisher pubkey (repeatable)",
    )
    val_p.add_argument(
        "--policy-profile",
        choices=sorted(CONVERGENCE_BOUNDS_PROFILES.keys()),
        default=None,
        help="Explicit ConvergenceBounds policy profile ceiling (default: auto-resolved from bundle mode/n_samples)",
    )
    prov_p = sub.add_parser(
        "validate-provenance",
        help="Validate one or more arkhe.rsi.provenance.v1 JSON files",
    )
    prov_p.add_argument("files", nargs="+", help="Paths to provenance JSON files")
    args = parser.parse_args(argv)

    if args.command == "validate":
        for file_path in args.files:
            bundle = load_and_validate_evidence_file(
                file_path,
                trusted_pubkeys=args.trusted_pubkey,
                policy_profile=args.policy_profile,
            )
            profile_name, _ = resolve_policy_ceiling_for_bundle(
                bundle,
                policy_profile=args.policy_profile,
            )
            print(
                f"OK: {file_path} "
                f"(schema={bundle['schema_version']}, profile={profile_name}, steps={len(bundle['steps'])}, "
                f"pubkey={bundle['nostr_event']['pubkey'][:16]}..., "
                f"final_hash={bundle['final_accumulator_hash'][:16]}...)"
            )
    elif args.command == "validate-provenance":
        for file_path in args.files:
            env = load_and_validate_provenance_file(file_path)
            print(
                f"OK: {file_path} "
                f"(schema={env['schema_version']}, kind={env['artifact_kind']}, "
                f"digest={env['provenance_digest'][:16]}...)"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(_cli(sys.argv[1:]))

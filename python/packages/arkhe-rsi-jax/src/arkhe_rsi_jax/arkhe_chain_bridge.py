"""Bridge between ``arkhe-rsi-jax`` benchmarks and ``arkhe-chain`` cognitive crates.

Mirrors the exact domain-separated BLAKE3 digest formulas and ``WorkerExecutionRecord``
contracts defined in:
- ``arkhe-chain/cognition/arkhe-world-model/src/lib.rs``
- ``arkhe-chain/cognition/arkhe-learning/src/lib.rs``

Never bypasses containment review or shadow-run policies enforced by ``arkhe-learning``.
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import blake3

from arkhe_rsi_jax._canonical_jcs import canonical_jcs_bytes, strict_json_loads

WORLD_SCENARIO_DOMAIN = b"AKG:WORLD:SCENARIO:v0\0"
WORLD_FORECAST_DOMAIN = b"AKG:WORLD:FORECAST:v0\0"
LEARNING_PROPOSAL_DOMAIN = b"AKG:LEARNING:PROPOSAL:v0\0"
CONTINUAL_TRANSITION_DOMAIN = b"AKG:CONTINUAL:TRANSITION:v0\0"

FIXED_POINT_SCALE = 1_000_000

WORLD_UNCERTAINTY_BPS = 5000
WORLD_UNCERTAINTY_NOTE = "reference simulator; causal validity not demonstrated"
LEARNING_POLICY_NOTE = "proposal only; requires containment review and shadow run"


def _domain_blake3_hex(domain: bytes, payload: bytes) -> str:
    hasher = blake3.blake3()
    hasher.update(domain)
    hasher.update(payload)
    return hasher.hexdigest()


def _validate_digest_hex(label: str, value: str) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or not all(c in "0123456789abcdef" for c in value)
    ):
        raise ValueError(f"{label} must be a 64-character lowercase hex digest, got {value!r}")
    return bytes.fromhex(value)


@dataclass(frozen=True)
class WorldModelForecast:
    """Mirror of ``arkhe_world_model::Forecast``."""

    scenario_digest: str
    forecast_digest: str
    uncertainty_bps: int = WORLD_UNCERTAINTY_BPS


@dataclass(frozen=True)
class LearningProposal:
    """Mirror of ``arkhe_learning::Proposal``."""

    baseline_ref: str
    candidate_ref: str
    evaluation_ref: str
    rollback_ref: str

    def to_dict(self) -> dict[str, str]:
        return {
            "baseline_ref": self.baseline_ref,
            "candidate_ref": self.candidate_ref,
            "evaluation_ref": self.evaluation_ref,
            "rollback_ref": self.rollback_ref,
        }


def world_model_simulate(
    scenario: bytes,
    *,
    module_version: str = "0.1.0",
) -> tuple[WorldModelForecast, dict[str, Any]]:
    """Simulate a scenario byte payload matching ``arkhe-world-model::simulate``."""
    if not isinstance(scenario, (bytes, bytearray)) or len(scenario) == 0:
        raise ValueError("scenario must be non-empty bytes")
    scenario_bytes = bytes(scenario)
    scenario_digest = _domain_blake3_hex(WORLD_SCENARIO_DOMAIN, scenario_bytes)
    forecast_digest = _domain_blake3_hex(WORLD_FORECAST_DOMAIN, scenario_bytes)
    forecast = WorldModelForecast(
        scenario_digest=scenario_digest,
        forecast_digest=forecast_digest,
        uncertainty_bps=WORLD_UNCERTAINTY_BPS,
    )
    record: dict[str, Any] = {
        "module_id": "arkhe-world-model",
        "module_version": module_version,
        "input_digest": scenario_digest,
        "output_digest": forecast_digest,
        "evidence_refs": [],
        "confidence_bps": WORLD_UNCERTAINTY_BPS,
        "uncertainty_note": WORLD_UNCERTAINTY_NOTE,
        "execution_id": f"world:{forecast_digest}",
    }
    return forecast, record


def learning_propose(
    proposal: LearningProposal,
    *,
    module_version: str = "0.1.0",
) -> dict[str, Any]:
    """Construct a learning proposal ``WorkerExecutionRecord`` matching ``arkhe-learning::propose``.

    Preserves ``confidence_bps=None`` and the mandatory containment review / shadow-run
    policy note without bypassing governance checks.
    """
    payload = (
        _validate_digest_hex("baseline_ref", proposal.baseline_ref)
        + _validate_digest_hex("candidate_ref", proposal.candidate_ref)
        + _validate_digest_hex("evaluation_ref", proposal.evaluation_ref)
        + _validate_digest_hex("rollback_ref", proposal.rollback_ref)
    )
    out_digest = _domain_blake3_hex(LEARNING_PROPOSAL_DOMAIN, payload)
    return {
        "module_id": "arkhe-learning",
        "module_version": module_version,
        "input_digest": proposal.baseline_ref,
        "output_digest": out_digest,
        "evidence_refs": [proposal.evaluation_ref, proposal.rollback_ref],
        "confidence_bps": None,
        "uncertainty_note": LEARNING_POLICY_NOTE,
        "execution_id": f"learn:{out_digest}",
    }


def validate_learning_record_policy(record: Mapping[str, Any]) -> None:
    """Assert that a ``WorkerExecutionRecord`` complies with ``arkhe-learning`` containment policy."""
    if record.get("module_id") != "arkhe-learning":
        raise ValueError(f"Expected module_id='arkhe-learning', got {record.get('module_id')!r}")
    if record.get("confidence_bps") is not None:
        raise ValueError(
            "Learning proposal must keep confidence_bps=None before containment review"
        )
    note = str(record.get("uncertainty_note") or "")
    for required_phrase in ("proposal only", "containment review", "shadow run"):
        if required_phrase not in note:
            raise ValueError(
                f"Learning proposal uncertainty_note missing required policy phrase {required_phrase!r}: {note!r}"
            )
    evidence_refs = record.get("evidence_refs")
    if not isinstance(evidence_refs, list) or len(evidence_refs) != 2:
        raise ValueError(
            "Learning proposal must bind [evaluation_ref, rollback_ref] in evidence_refs"
        )
    _validate_digest_hex("input_digest", str(record.get("input_digest", "")))
    _validate_digest_hex("output_digest", str(record.get("output_digest", "")))
    for i, ref in enumerate(evidence_refs):
        _validate_digest_hex(f"evidence_refs[{i}]", str(ref))
    expected_exec_id = f"learn:{record['output_digest']}"
    if record.get("execution_id") != expected_exec_id:
        raise ValueError(
            f"execution_id mismatch: expected {expected_exec_id!r}, got {record.get('execution_id')!r}"
        )


def build_bridge_payload(
    *,
    scenario: bytes,
    forecast: WorldModelForecast,
    proposal: LearningProposal,
    learning_record: Mapping[str, Any],
) -> dict[str, Any]:
    """Assemble a JSON-serializable payload for ``arkhe-chain`` Rust verification."""
    validate_learning_record_policy(learning_record)
    return {
        "scenario_hex": bytes(scenario).hex(),
        "expected_scenario_digest": forecast.scenario_digest,
        "expected_forecast_digest": forecast.forecast_digest,
        "proposal": proposal.to_dict(),
        "expected_proposal_output_digest": learning_record["output_digest"],
        "expected_execution_id": learning_record["execution_id"],
    }


def verify_bridge_with_arkhe_chain_rust(
    bridge_payload: Mapping[str, Any],
    arkhe_chain_dir: str | Path,
    *,
    timeout_s: int = 180,
) -> dict[str, Any]:
    """Verify a Dream-RSI bridge payload against real ``arkhe-chain`` Rust crates.

    Executes ``cargo run -p arkhe-learning --example verify_rsi_bridge`` and verifies
    that Rust ``arkhe-world-model::simulate`` and ``arkhe-learning::propose`` accept
    the payload and return matching digests and containment-policy fields.
    """
    chain_root = Path(arkhe_chain_dir).resolve()
    if not (chain_root / "Cargo.toml").is_file():
        raise FileNotFoundError(f"arkhe-chain Cargo.toml not found at {chain_root}")

    with tempfile.NamedTemporaryFile(
        mode="w",
        suffix=".json",
        prefix="arkhe_rsi_bridge_",
        encoding="utf-8",
        delete=False,
    ) as tmp:
        json.dump(dict(bridge_payload), tmp, sort_keys=True, allow_nan=False)
        tmp_path = Path(tmp.name)

    try:
        env = dict(os.environ)
        env["RUSTFLAGS"] = ""
        proc = subprocess.run(
            [
                "cargo",
                "run",
                "--quiet",
                "-p",
                "arkhe-learning",
                "--example",
                "verify_rsi_bridge",
                "--",
                str(tmp_path),
            ],
            cwd=str(chain_root),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"arkhe-chain verify_rsi_bridge failed (exit={proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        verified = strict_json_loads(proc.stdout)
        if verified.get("status") != "verified":
            raise RuntimeError(f"Unexpected verify_rsi_bridge response: {verified!r}")
        validate_learning_record_policy(verified["learning_record"])
        return verified
    finally:
        tmp_path.unlink(missing_ok=True)


RSI_JAX_BASELINE_DOMAIN = b"AKG:RSI_JAX:BASELINE:v1\0"
RSI_JAX_CANDIDATE_DOMAIN = b"AKG:RSI_JAX:CANDIDATE:v1\0"
RSI_JAX_EVALUATION_DOMAIN = b"AKG:RSI_JAX:EVALUATION:v1\0"
RSI_JAX_ROLLBACK_DOMAIN = b"AKG:RSI_JAX:ROLLBACK:v1\0"


def _maybe_hex64(value: Any) -> str | None:
    if isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value):
        return value
    return None


def _validate_finite_metric(name: str, value: Any) -> float:
    """Valida que uma métrica de telemetria é numérica finita (rejeita bool e NaN/Inf)."""
    if isinstance(value, bool):
        raise ValueError(f"Métrica de telemetria '{name}' não pode ser booleano: {value!r}")
    try:
        numeric = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"Métrica de telemetria '{name}' deve ser número finito, recebido {value!r}"
        ) from exc
    if not math.isfinite(numeric):
        raise ValueError(
            f"Métrica de telemetria '{name}' deve ser finita (NaN/Inf proibido), recebido {value!r}"
        )
    return numeric


def _validate_finite_telemetry(
    telemetry: Mapping[str, Any],
) -> tuple[float, float, float, float]:
    """Contrato fail-closed para validar finitude das 4 métricas canônicas de telemetria.

    Rejeita booleanos, valores não numéricos e não finitos (``NaN``/``Inf``/``-Inf``)
    levantando ``ValueError`` antes de construir o payload canônico ou classificar ações.
    """
    return (
        _validate_finite_metric("cpu_usage", telemetry.get("cpu_usage", 0.0)),
        _validate_finite_metric("network_latency", telemetry.get("network_latency", 0.0)),
        _validate_finite_metric("active_connections", telemetry.get("active_connections", 0.0)),
        _validate_finite_metric("memory_usage", telemetry.get("memory_usage", 0.0)),
    )


def propose_from_telemetry(
    telemetry: Mapping[str, Any],
    *,
    external_goal: str | None = None,
    module_version: str = "0.1.0",
) -> dict[str, Any]:
    """Generate a bounded cognitive proposal from host telemetry using ``world_model_simulate``
    and ``arkhe_chain_handoff.build_worker_execution_record`` without writing files to disk.
    """
    from arkhe_rsi_jax.arkhe_chain_handoff import build_worker_execution_record

    cpu_usage, network_latency, active_connections, memory_usage = _validate_finite_telemetry(
        telemetry
    )
    scenario_id = telemetry.get("scenario_id")
    scenario_metadata = telemetry.get("scenario_metadata")
    if not isinstance(scenario_metadata, Mapping):
        scenario_metadata = {}

    scenario_payload = {
        "cpu_usage": cpu_usage,
        "network_latency": network_latency,
        "active_connections": active_connections,
        "memory_usage": memory_usage,
        "external_goal": external_goal,
        "scenario_id": scenario_id,
        "scenario_metadata": dict(scenario_metadata),
    }
    scenario_bytes = canonical_jcs_bytes(scenario_payload)

    forecast, world_record = world_model_simulate(
        scenario_bytes,
        module_version=module_version,
    )

    baseline_ref = _maybe_hex64(scenario_metadata.get("baseline_ref")) or _domain_blake3_hex(
        RSI_JAX_BASELINE_DOMAIN,
        bytes.fromhex(forecast.scenario_digest),
    )
    candidate_ref = _maybe_hex64(scenario_metadata.get("candidate_ref")) or _domain_blake3_hex(
        RSI_JAX_CANDIDATE_DOMAIN,
        bytes.fromhex(forecast.forecast_digest),
    )
    evaluation_ref = _maybe_hex64(scenario_metadata.get("evaluation_ref")) or _domain_blake3_hex(
        RSI_JAX_EVALUATION_DOMAIN,
        scenario_bytes,
    )
    rollback_ref = _maybe_hex64(scenario_metadata.get("rollback_ref")) or _domain_blake3_hex(
        RSI_JAX_ROLLBACK_DOMAIN,
        bytes.fromhex(baseline_ref),
    )

    worker_record = build_worker_execution_record(
        baseline_ref=baseline_ref,
        candidate_ref=candidate_ref,
        evaluation_ref=evaluation_ref,
        rollback_ref=rollback_ref,
        module_version=module_version,
    )
    validate_learning_record_policy(worker_record)

    if cpu_usage > 85.0 or network_latency > 400.0:
        anchor = "CRITICAL_STRESS"
        action = "SHED_LIGHT_LOAD"
        saturation = min(1.0, max(0.85, max(cpu_usage / 100.0, network_latency / 500.0)))
        horizon = 1
    elif cpu_usage < 15.0 and network_latency < 50.0:
        anchor = "NOMINAL_IDLE"
        action = "MAINTAIN_STEADY_STATE"
        saturation = max(0.0, min(1.0, cpu_usage / 100.0))
        horizon = 3
    else:
        anchor = "NOMINAL_ACTIVE"
        action = "RSI_WORLD_MODEL_PROPOSE"
        saturation = max(0.0, min(1.0, (cpu_usage + memory_usage) / 200.0))
        horizon = 2

    prediction_error = round(forecast.uncertainty_bps / 10_000.0, 6)
    goal = (
        external_goal.strip()
        if isinstance(external_goal, str) and external_goal.strip()
        else "VIABILITY"
    )

    return {
        "anchor": anchor,
        "action": action,
        "saturation": saturation,
        "goal": goal,
        "prediction_error": prediction_error,
        "horizon": horizon,
        "backend": "rsi_jax",
        "scenario_id": scenario_id,
        "world_model_forecast": {
            "scenario_digest": forecast.scenario_digest,
            "forecast_digest": forecast.forecast_digest,
            "uncertainty_bps": forecast.uncertainty_bps,
        },
        "world_model_record": world_record,
        "worker_record": worker_record,
    }

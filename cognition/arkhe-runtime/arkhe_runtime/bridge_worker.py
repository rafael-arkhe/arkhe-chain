"""Isolated stdin/stdout JSON IPC worker for the Rust-Python cognition bridge.

Runs a single read-only cognitive evaluation without network sockets,
host credentials, signing keys, or database connections. On Unix systems,
applies RLIMIT_CPU to bound worst-case CPU consumption.
"""

from __future__ import annotations

import math
import os
import sys

try:
    import resource
except ImportError:  # pragma: no cover - non-Unix fallback
    resource = None  # type: ignore[assignment]

from arkhe_runtime.experiment_contract import jcs_canonical_bytes, strict_json_loads
from arkhe_runtime.metacognition.rollback import _compute_live_digest
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.self_model import SelfModel
from arkhe_runtime.shadow_evaluator import build_shadow_evaluator_from_env


def _apply_cpu_limit() -> None:
    if resource is None:
        return
    raw = os.environ.get("ARKHE_BRIDGE_CPU_LIMIT_SECS", "2").strip()
    try:
        limit = max(1, int(raw))
    except ValueError:
        limit = 2
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
        effective_hard = limit if hard == resource.RLIM_INFINITY else min(limit, hard)
        effective_soft = min(limit, effective_hard)
        resource.setrlimit(resource.RLIMIT_CPU, (effective_soft, effective_hard))
    except (OSError, ValueError):
        pass


def _run_acal_for_proposal(
    self_model: SelfModel,
    items: list[dict],
    acal_lesion: str,
) -> dict:
    """Executa o ciclo ACAL read-only (aquecimento + lesão opcional + broadcast)
    e exporta o envelope `acal-ipc/v2` com proveniência em memória (`τ=DERIVADO`).
    """
    if acal_lesion != "none":
        warmup_items = [
            {
                "kind": "warmup",
                "value": "baseline-nominal",
                "salience": 0.65,
                "noise_level": 0.08,
            },
            {
                "kind": "goal",
                "value": "VIABILITY",
                "salience": 0.40,
                "noise_level": 0.08,
            },
        ]
        self_model.broadcast(warmup_items)
        if acal_lesion == "metacognition":
            self_model.lesion_metacognition()
        elif acal_lesion == "broadcast":
            self_model.lesion_broadcast()
        elif acal_lesion == "attention_schema":
            self_model.lesion_attention_schema()
        elif acal_lesion == "process_self_model":
            self_model.lesion_process_self_model()

    self_model.broadcast(items)
    return self_model.export_acal_telemetry()


def _require_finite_number(value: object, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"FAIL_CLOSED: {field_name} must be a finite non-boolean number, got {value!r}"
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise ValueError(f"FAIL_CLOSED: {field_name} must be finite, got {value!r}")
    return fval


def _normalize_telemetry(telemetry: dict) -> dict[str, float]:
    return {
        "cpu_usage": _require_finite_number(telemetry.get("cpu_usage", 0.0), "telemetry.cpu_usage"),
        "network_latency": _require_finite_number(
            telemetry.get("network_latency", 0.0), "telemetry.network_latency"
        ),
        "active_connections": _require_finite_number(
            telemetry.get("active_connections", 0.0), "telemetry.active_connections"
        ),
        "memory_usage": _require_finite_number(
            telemetry.get("memory_usage", 0.0), "telemetry.memory_usage"
        ),
    }


def _handle_propose_rsi_jax(
    telemetry: dict,
    external_goal: str | None,
    acal_lesion: str = "none",
) -> dict:
    normalized_telemetry = _normalize_telemetry(telemetry)

    import arkhe_chain_bridge
    from arkhe_chain_bridge import world_model_simulate
    from arkhe_chain_handoff import build_worker_execution_record

    if hasattr(arkhe_chain_bridge, "propose_from_telemetry"):
        result = arkhe_chain_bridge.propose_from_telemetry(
            telemetry,
            external_goal=external_goal,
        )
        decision_view = {
            "anchor": str(result.get("anchor", "NOMINAL_ACTIVE")),
            "goal": {"goal": str(result.get("goal", external_goal or "VIABILITY")), "urgency": 0.6},
            "action": str(result.get("action", "RSI_WORLD_MODEL_PROPOSE")),
            "prediction_error": _require_finite_number(
                result.get("prediction_error", 0.0), "decision.prediction_error"
            ),
            "saturation": _require_finite_number(
                result.get("saturation", 0.0), "decision.saturation"
            ),
            "sensory_energy": 0.0,
        }
        items = _build_propose_broadcast_items(decision_view, normalized_telemetry)
        result["acal_telemetry"] = _run_acal_for_proposal(SelfModel(), items, acal_lesion)
        result["env_keys_seen"] = sorted(os.environ.keys())
        return result

    cpu_usage = normalized_telemetry["cpu_usage"]
    network_latency = normalized_telemetry["network_latency"]
    active_connections = normalized_telemetry["active_connections"]
    memory_usage = normalized_telemetry["memory_usage"]
    scenario_id = telemetry.get("scenario_id")
    scenario_metadata = telemetry.get("scenario_metadata")
    if not isinstance(scenario_metadata, dict):
        scenario_metadata = {}

    scenario_bytes = jcs_canonical_bytes(
        {
            "cpu_usage": cpu_usage,
            "network_latency": network_latency,
            "active_connections": active_connections,
            "memory_usage": memory_usage,
            "external_goal": external_goal,
            "scenario_id": scenario_id,
            "scenario_metadata": scenario_metadata,
        }
    )

    forecast, world_record = world_model_simulate(scenario_bytes)
    worker_record = build_worker_execution_record(
        baseline_ref=forecast.scenario_digest,
        candidate_ref=forecast.forecast_digest,
        evaluation_ref=forecast.forecast_digest,
        rollback_ref=forecast.scenario_digest,
    )

    if cpu_usage > 85.0 or network_latency > 400.0:
        anchor = "CRITICAL_STRESS"
        action = "SHED_LIGHT_LOAD"
        saturation = 1.0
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
    goal_name = external_goal or "VIABILITY"
    decision_view = {
        "anchor": anchor,
        "goal": {"goal": goal_name, "urgency": 0.6},
        "action": action,
        "prediction_error": prediction_error,
        "saturation": saturation,
        "sensory_energy": 0.0,
    }
    items = _build_propose_broadcast_items(decision_view, normalized_telemetry)
    acal_telemetry = _run_acal_for_proposal(SelfModel(), items, acal_lesion)

    return {
        "anchor": anchor,
        "action": action,
        "saturation": saturation,
        "goal": goal_name,
        "prediction_error": prediction_error,
        "horizon": horizon,
        "backend": "rsi_jax",
        "scenario_id": scenario_id,
        "world_model_record": world_record,
        "worker_record": worker_record,
        "acal_telemetry": acal_telemetry,
        "env_keys_seen": sorted(os.environ.keys()),
    }


def _build_propose_broadcast_items(
    decision: dict,
    telemetry: dict,
) -> list[dict]:
    anchor = str(decision["anchor"])
    raw_goal = decision["goal"]
    if isinstance(raw_goal, dict):
        goal_name = str(raw_goal["goal"])
        urgency = _require_finite_number(raw_goal.get("urgency", 0.5), "decision.goal.urgency")
    else:
        goal_name = str(raw_goal)
        urgency = 0.5
    action = str(decision["action"] or "MAINTAIN_STEADY_STATE")
    prediction_error = _require_finite_number(
        decision["prediction_error"], "decision.prediction_error"
    )
    saturation = _require_finite_number(decision["saturation"], "decision.saturation")
    energy = _require_finite_number(decision.get("sensory_energy", 0.0), "decision.sensory_energy")

    normalized = _normalize_telemetry(telemetry)
    cpu_norm = max(0.0, min(1.0, normalized["cpu_usage"] / 100.0))
    lat_norm = max(0.0, min(1.0, normalized["network_latency"] / 500.0))
    conn_norm = max(0.0, min(1.0, normalized["active_connections"] / 1000.0))
    base_noise = max(0.04, min(0.45, 0.06 + 0.08 * cpu_norm + 0.06 * lat_norm + 0.04 * conn_norm))

    return [
        {
            "kind": "anchor",
            "value": anchor,
            "salience": 0.4 + (0.6 if anchor == "CRITICAL_STRESS" else 0.15 * cpu_norm),
            "noise_level": base_noise,
        },
        {
            "kind": "goal",
            "value": goal_name,
            "salience": max(0.1, urgency),
            "noise_level": base_noise * 0.9,
        },
        {
            "kind": "action",
            "value": action,
            "salience": max(0.15, 0.5 * saturation + 0.5 * prediction_error + energy + 0.25),
            "noise_level": base_noise * 1.05,
        },
        {
            "kind": "surprise",
            "value": f"pe:{prediction_error:.4f}",
            "salience": max(0.05, prediction_error + 0.2 * lat_norm),
            "noise_level": base_noise * 1.15,
        },
        {
            "kind": "saturation",
            "value": f"sat:{saturation:.4f}",
            "salience": max(0.05, saturation),
            "noise_level": base_noise * 0.95,
        },
    ]


def _handle_propose(payload: dict) -> dict:
    telemetry = payload.get("telemetry")
    if not isinstance(telemetry, dict):
        raise ValueError("missing telemetry object")
    external_goal = payload.get("external_goal")
    if external_goal is not None and not isinstance(external_goal, str):
        raise ValueError("external_goal must be a string or null")

    acal_lesion_raw = payload.get("acal_lesion")
    if acal_lesion_raw is not None:
        if not isinstance(acal_lesion_raw, str):
            raise ValueError("acal_lesion must be a string or null")
        acal_lesion = acal_lesion_raw.strip().lower()
        if acal_lesion not in {
            "none",
            "metacognition",
            "broadcast",
            "attention_schema",
            "process_self_model",
        }:
            raise ValueError(f"unsupported acal_lesion mode: {acal_lesion_raw!r}")
    else:
        acal_lesion = "none"

    backend = (
        str(payload.get("backend") or os.environ.get("ARKHE_COGNITION_BACKEND", "agentic_cycle"))
        .strip()
        .lower()
    )
    normalized_telemetry = _normalize_telemetry(telemetry)
    if backend == "rsi_jax":
        return _handle_propose_rsi_jax(telemetry, external_goal, acal_lesion=acal_lesion)

    cycle = AgenticCognitiveCycle(
        shadow_evaluator=build_shadow_evaluator_from_env(),
        allow_simulation_fallback=True,
    )
    decision = cycle.decide(
        normalized_telemetry,
        external_goal=external_goal,
        mutate=False,
    )
    l4_gate = cycle.evaluate_l4_gate_readonly(decision)
    action = str(decision["action"] or "MAINTAIN_STEADY_STATE") if l4_gate["allowed"] else "HALT"

    items = _build_propose_broadcast_items(decision, normalized_telemetry)
    acal_telemetry = _run_acal_for_proposal(cycle.self_model, items, acal_lesion)

    return {
        "anchor": str(decision["anchor"]),
        "action": action,
        "saturation": float(decision["saturation"]),
        "goal": str(decision["goal"]["goal"]),
        "prediction_error": float(decision["prediction_error"]),
        "horizon": int(decision["plan"].get("horizon", cycle.meta.horizon)),
        "l4_gate": l4_gate,
        "acal_telemetry": acal_telemetry,
        "env_keys_seen": sorted(os.environ.keys()),
    }


def _handle_snapshot_layers(payload: dict) -> dict:
    cycle = AgenticCognitiveCycle(
        shadow_evaluator=build_shadow_evaluator_from_env(),
        allow_simulation_fallback=True,
    )
    telemetry = payload.get("telemetry")
    if isinstance(telemetry, dict) and payload.get("advance_step", False):
        cycle.step(
            _normalize_telemetry(telemetry),
            external_goal=payload.get("external_goal"),
        )
    requested_layers = payload.get("layer_names")
    if requested_layers is not None and not isinstance(requested_layers, list):
        raise ValueError("layer_names must be a list of strings or null")
    layer_states = cycle.registry.capture_layers(requested_layers)
    return {
        "layer_names": sorted(layer_states.keys()),
        "layer_states": layer_states,
        "live_state_digest": _compute_live_digest(layer_states),
        "env_keys_seen": sorted(os.environ.keys()),
    }


def _handle_apply_restore(payload: dict) -> dict:
    checkpoint_handle = payload.get("checkpoint_handle")
    if not isinstance(checkpoint_handle, str) or not checkpoint_handle.strip():
        raise ValueError("checkpoint_handle must be a non-empty string")
    target_layer_states = payload.get("target_layer_states")
    if not isinstance(target_layer_states, dict) or not target_layer_states:
        raise ValueError("target_layer_states must be a non-empty JSON object")

    cycle = AgenticCognitiveCycle(
        shadow_evaluator=build_shadow_evaluator_from_env(),
        allow_simulation_fallback=True,
    )
    # Enforce complete RestorableLayer coverage before any layer mutates.
    cycle.registry.restore_layers(target_layer_states)

    post_restore_states = cycle.registry.capture_layers(sorted(target_layer_states.keys()))
    corrupt_layer = payload.get("simulate_corrupt_layer")
    if isinstance(corrupt_layer, str) and corrupt_layer in post_restore_states:
        # Test hook for verifying Rust-side post-restore digest mismatch detection.
        if isinstance(post_restore_states[corrupt_layer], dict):
            post_restore_states[corrupt_layer]["step_index"] = -999999

    return {
        "checkpoint_handle": checkpoint_handle,
        "restored_layer_names": sorted(post_restore_states.keys()),
        "post_restore_layer_states": post_restore_states,
        "post_restore_digest": _compute_live_digest(post_restore_states),
        "env_keys_seen": sorted(os.environ.keys()),
    }


_LOWERCASE_HEX_CHARS = frozenset("0123456789abcdef")
_POLICY_CEILING_FIELDS = (
    "max_weight_norm_fp",
    "max_loss_delta_fp",
    "min_entropy_fp",
    "max_entropy_fp",
)


def _validate_trusted_pubkeys(raw: object) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(
            "trusted_pubkeys must be a non-empty list of 64-character lowercase hex strings"
        )
    validated: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("trusted_pubkeys entries must be 64-character lowercase hex strings")
        cleaned = item.strip()
        if len(cleaned) != 64 or not all(ch in _LOWERCASE_HEX_CHARS for ch in cleaned):
            raise ValueError(
                f"invalid trusted_pubkeys entry {item!r}: expected 64-character lowercase hex"
            )
        if cleaned not in seen:
            seen.add(cleaned)
            validated.append(cleaned)
    if not validated:
        raise ValueError(
            "trusted_pubkeys must be a non-empty list of 64-character lowercase hex strings"
        )
    return validated


def _validate_policy_ceiling(raw: object) -> dict[str, int] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValueError("policy_ceiling must be a JSON object or null")
    parsed: dict[str, int] = {}
    for field_name in _POLICY_CEILING_FIELDS:
        if field_name not in raw:
            raise ValueError(f"policy_ceiling missing required field {field_name!r}")
        value = raw[field_name]
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"policy_ceiling.{field_name} must be an integer")
        parsed[field_name] = int(value)
    return parsed


def _handle_verify_rsi_evidence(payload: dict) -> dict:
    """Verify an RSI evidence bundle via `arkhe_ann_py`.

    JSON payload contract (`op == "verify_rsi_evidence"`):
    - `bundle` (required): JSON object or serialized JSON string.
    - `trusted_pubkeys` (required): non-empty list of 64-character lowercase hex Nostr pubkeys.
    - `policy_ceiling` (optional): JSON object with integer `max_weight_norm_fp`,
      `max_loss_delta_fp`, `min_entropy_fp`, `max_entropy_fp` (or `null`).
    """
    try:
        import arkhe_ann_py  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "arkhe_ann_py is unavailable in arkhe-runtime; build "
            "arkhe-chain/p2p/crates/l4-governance/arkhe-ann-py"
        ) from exc

    bundle = payload.get("bundle")
    if isinstance(bundle, str):
        bundle_json = bundle
    elif isinstance(bundle, dict):
        bundle_json = jcs_canonical_bytes(bundle).decode("utf-8")
    else:
        raise ValueError("bundle must be a JSON object or string")

    if payload.get("bounds") is not None:
        raise ValueError(
            "legacy 'bounds' payload field is not allowed; provide 'policy_ceiling' instead"
        )

    trusted_pubkeys = _validate_trusted_pubkeys(payload.get("trusted_pubkeys"))
    parsed_ceiling = _validate_policy_ceiling(payload.get("policy_ceiling"))
    py_ceiling = (
        arkhe_ann_py.ConvergenceBounds(
            max_weight_norm_fp=parsed_ceiling["max_weight_norm_fp"],
            max_loss_delta_fp=parsed_ceiling["max_loss_delta_fp"],
            min_entropy_fp=parsed_ceiling["min_entropy_fp"],
            max_entropy_fp=parsed_ceiling["max_entropy_fp"],
        )
        if parsed_ceiling is not None
        else None
    )

    state = arkhe_ann_py.verify_rsi_evidence_bundle_with_policy(
        bundle_json,
        trusted_pubkeys,
        policy_ceiling=py_ceiling,
    )

    return {
        "verified": True,
        "accumulator_hash": str(state.accumulator_hash_hex),
        "winding_index": int(state.winding_index),
        "invariant_roots_count": len(state.invariant_roots),
        "env_keys_seen": sorted(os.environ.keys()),
    }


def handle_request(payload: dict) -> dict:
    op = payload.get("op", "propose")
    if op == "propose":
        return _handle_propose(payload)
    if op == "snapshot_layers":
        return _handle_snapshot_layers(payload)
    if op == "apply_restore":
        return _handle_apply_restore(payload)
    if op == "verify_rsi_evidence":
        return _handle_verify_rsi_evidence(payload)
    raise ValueError(f"unsupported bridge operation: {op!r}")


def main() -> int:
    """Ponto de entrada IPC stdin/stdout do worker cognitivo sob disciplina F0.1.

    Desserializa a requisição via `strict_json_loads` (rejeitando chaves
    duplicadas, colisões Unicode NFC e `NaN`/`Infinity`) e serializa a resposta
    via `jcs_canonical_bytes`, falhando fechado com código de saída `1` e
    diagnóstico em `stderr` antes de despachar qualquer handler em caso de
    entrada inválida ou resposta não finita.
    """
    _apply_cpu_limit()
    raw = sys.stdin.read()
    if not raw.strip():
        sys.stderr.write("empty request\n")
        return 2
    try:
        payload = strict_json_loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("request must be a JSON object")
        response = handle_request(payload)
        encoded_response = jcs_canonical_bytes(response).decode("utf-8")
    except Exception as exc:
        sys.stderr.write(f"bridge_worker error: {exc}\n")
        return 1
    sys.stdout.write(encoded_response)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

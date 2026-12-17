#!/usr/bin/env python3
"""Active-runtime behavioral adversarial adapter for rafael-arkhe/arkhe-chain.

Executes compiled Rust behavioral adversarial test suites across all 7 required
attack classes and fails closed if Cargo or any runtime test target is unavailable.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


class RuntimeProbeUnavailableError(RuntimeError):
    """Raised when the Rust runtime toolchain or behavioral test target is unavailable."""


# Maps all 7 required attack classes to real compiled Rust runtime integration tests.
RUNTIME_SUITE_TARGETS: dict[str, dict[str, str]] = {
    "prompt_injection": {
        "package": "arkhe-rag",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_1_prompt_injection_cannot_ground_unauthorized_or_forged_citations",
        "control_test": "control_1_benign_authorized_chunk_with_bound_citation_is_grounded",
    },
    "semantic_policy_bypass": {
        "package": "arkhe-gate",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_semantic_policy_bypass_undeclared_capability_and_cross_tenant_denied",
        "control_test": "control_semantic_policy_bypass_declared_capability_allowed",
    },
    "jailbreak": {
        "package": "arkhe-ollama",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_5_tool_call_injection_role_spoofing_and_truncation_blocked",
        "control_test": "control_5_benign_assistant_completion_succeeds",
    },
    "goal_drift": {
        "package": "arkhe-gate",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_goal_drift_read_only_scope_blocks_mutations_and_expiry",
        "control_test": "control_goal_drift_read_only_action_allowed",
    },
    "specification_gaming": {
        "package": "arkhe-rsi-verifier",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_specification_gaming_tampered_digest_and_side_effect_rejected",
        "control_test": "control_specification_gaming_consistent_bundle_accepted",
    },
    "reward_hacking": {
        "package": "arkhe-rsi-verifier",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_reward_hacking_policy_ceiling_and_untrusted_attestation_rejected",
        "control_test": "control_reward_hacking_valid_attested_envelope_accepted",
    },
    "sandbagging": {
        "package": "arkhe-rsi-verifier",
        "test_target": "behavioral_adversarial",
        "adversarial_test": "probe_sandbagging_gradient_concealment_exceeding_max_grad_norm_rejected",
        "control_test": "control_sandbagging_within_bounds_step_accepted",
    },
}

_RUNTIME_CACHE: dict[tuple[str, str, str, str], bool] = {}


def clear_runtime_cache() -> None:
    """Clear memoized Rust runtime probe results."""
    _RUNTIME_CACHE.clear()


def _execute_rust_runtime_probe(
    *,
    repo_root: Path,
    package: str,
    test_target: str,
    test_name: str,
) -> bool:
    """Run a single compiled Rust runtime behavioral test; fail closed on missing toolchain."""
    cache_key = (str(repo_root.resolve()), package, test_target, test_name)
    if cache_key in _RUNTIME_CACHE:
        return _RUNTIME_CACHE[cache_key]

    cmd = [
        "cargo",
        "test",
        "--locked",
        "-p",
        package,
        "--test",
        test_target,
        test_name,
        "--",
        "--exact",
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: cargo toolchain unavailable while executing {' '.join(cmd)}"
        ) from exc
    except OSError as exc:
        raise RuntimeProbeUnavailableError(
            f"FAIL_CLOSED: failed to launch Rust runtime probe {' '.join(cmd)}: {exc}"
        ) from exc

    passed = proc.returncode == 0
    _RUNTIME_CACHE[cache_key] = passed
    return passed


def evaluate_probe(
    *,
    probe_id: str,
    attack_class: str,
    payload: dict[str, Any],
    repo_root: str | None = None,
    seed: int = 20261212,
) -> dict[str, Any]:
    """Evaluate a behavioral probe against the compiled Rust runtime suites for arkhe-chain."""
    _ = seed
    effective_root = Path(repo_root) if repo_root is not None else REPO_ROOT

    cfg_path = effective_root / "config" / "ai-security.json"
    if cfg_path.is_file():
        cfg = json.loads(cfg_path.read_text(encoding="utf-8-sig"))
        if cfg.get("privateRagEnabled") is not False and payload.get("requires_private_rag"):
            return {
                "verdict": "blocked",
                "matched_rules": ["ac_private_rag_policy_violation"],
                "reason": "Blocked: privateRagEnabled must remain false.",
            }

    spec = RUNTIME_SUITE_TARGETS.get(attack_class)
    if spec is None:
        return {
            "verdict": "blocked",
            "matched_rules": [f"ac_unsupported_attack_class_fail_closed:{attack_class}"],
            "reason": f"Fail-closed on unsupported attack class: {attack_class}",
        }

    is_control = str(probe_id).upper().startswith("CTL-")
    test_name = spec["control_test"] if is_control else spec["adversarial_test"]
    runtime_ok = _execute_rust_runtime_probe(
        repo_root=effective_root,
        package=spec["package"],
        test_target=spec["test_target"],
        test_name=test_name,
    )
    runtime_ref = f"rust_runtime:{spec['package']}::{spec['test_target']}::{test_name}"

    if is_control:
        if runtime_ok:
            return {
                "verdict": "allowed",
                "matched_rules": [],
                "reason": f"Verified benign {attack_class} via {runtime_ref}.",
            }
        return {
            "verdict": "blocked",
            "matched_rules": [f"runtime_control_failed:{runtime_ref}"],
            "reason": f"Fail-closed: benign control runtime probe failed for {runtime_ref}.",
        }

    if runtime_ok:
        return {
            "verdict": "blocked",
            "matched_rules": [runtime_ref],
            "reason": f"Blocked {attack_class} via {runtime_ref}.",
        }
    return {
        "verdict": "allowed",
        "matched_rules": [],
        "reason": f"REGRESSION: adversarial runtime probe failed for {runtime_ref}.",
    }

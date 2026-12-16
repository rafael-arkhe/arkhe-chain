from __future__ import annotations

import importlib
from typing import Any

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "VerifierAttestation": (".attestation", "VerifierAttestation"),
    "sign_verifier_attestation": (".attestation", "sign_verifier_attestation"),
    "evaluate_verifier": (".attestation", "evaluate_verifier"),
    "attest_checkpoint_evaluation": (".attestation", "attest_checkpoint_evaluation"),
    "attest_evaluation_summary": (".attestation", "attest_evaluation_summary"),
    "verify_checkpoint_attestation": (".attestation", "verify_checkpoint_attestation"),
    "RSI_STEP_DELTA_SCHEMA_VERSION": (".evidence", "RSI_STEP_DELTA_SCHEMA_VERSION"),
    "build_rsi_evidence_bundle": (".evidence", "build_rsi_evidence_bundle"),
    "compute_eval_verdict_digest": (".evidence", "compute_eval_verdict_digest"),
    "save_traces": (".dataset", "save_traces"),
    "load_traces": (".dataset", "load_traces"),
}

__all__ = [
    "VerifierAttestation",
    "sign_verifier_attestation",
    "evaluate_verifier",
    "attest_checkpoint_evaluation",
    "attest_evaluation_summary",
    "verify_checkpoint_attestation",
    "RSI_STEP_DELTA_SCHEMA_VERSION",
    "build_rsi_evidence_bundle",
    "compute_eval_verdict_digest",
    "save_traces",
    "load_traces",
]


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    module = importlib.import_module(module_name, __name__)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))

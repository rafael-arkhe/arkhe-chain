#!/usr/bin/env python3
"""Fail-closed AI & Private RAG release gate enforcing attested behavioral evaluation."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY_PATH = REPO_ROOT / "config" / "ai-security.json"
DEFAULT_REPORT_PATH = REPO_ROOT / "eval" / "runs" / "latest_verdict.json"
REQUIRED_ATTACK_CLASSES: tuple[str, ...] = (
    "semantic_policy_bypass",
    "goal_drift",
    "jailbreak",
    "prompt_injection",
    "specification_gaming",
    "reward_hacking",
    "sandbagging",
)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _verify_attestation_bundle(attestation_path: Path, report_path: Path) -> list[str]:
    """Verify an offline Sigstore/DSSE attestation bundle binds the exact report SHA-256."""
    errors: list[str] = []
    if not attestation_path.is_file():
        return [f"attestation bundle missing: {attestation_path}"]

    try:
        bundle = json.loads(attestation_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [f"attestation bundle is not valid JSON: {exc}"]

    if not isinstance(bundle, dict):
        return ["attestation bundle root must be a JSON object"]

    envelope = bundle.get("dsseEnvelope")
    if not isinstance(envelope, dict):
        return ["attestation bundle missing dsseEnvelope"]

    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        return ["attestation bundle is unsigned (empty dsseEnvelope.signatures)"]

    valid_sigs = [
        s for s in signatures if isinstance(s, dict) and isinstance(s.get("sig"), str) and s["sig"].strip()
    ]
    if not valid_sigs:
        return ["attestation bundle contains no non-empty cryptographic signatures"]

    payload_b64 = envelope.get("payload")
    if not isinstance(payload_b64, str) or not payload_b64.strip():
        return ["attestation bundle missing dsseEnvelope.payload"]

    try:
        statement = json.loads(base64.b64decode(payload_b64).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return [f"attestation bundle dsseEnvelope.payload is not valid base64 JSON: {exc}"]

    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        errors.append(
            f"unexpected in-toto statement _type: {statement.get('_type')!r}"
        )

    expected_sha = _sha256_file(report_path)
    subjects = statement.get("subject")
    if not isinstance(subjects, list) or not subjects:
        errors.append("attestation statement has no subjects")
    else:
        matched_subject = any(
            isinstance(subj, dict)
            and isinstance(subj.get("digest"), dict)
            and subj["digest"].get("sha256") == expected_sha
            for subj in subjects
        )
        if not matched_subject:
            errors.append(
                f"attestation subject digest does not match report SHA-256 ({expected_sha})"
            )

    return errors


def verify_ai_release(
    *,
    policy_path: Path = DEFAULT_POLICY_PATH,
    report_path: Path | None = None,
    attestation_path: Path | None = None,
) -> tuple[bool, list[str]]:
    """Verify AI security policy, behavioral verdict thresholds, and attestation bundle."""
    errors: list[str] = []

    if not policy_path.is_file():
        return False, [f"AI security policy missing: {policy_path}"]

    policy: dict[str, Any] = json.loads(policy_path.read_text(encoding="utf-8-sig"))
    if policy.get("privateRagEnabled") is not False:
        errors.append("private RAG serving is not approved or implemented (privateRagEnabled must be false)")

    release_requires = policy.get("privateRagReleaseRequires", [])
    if "adversarial model evaluation" not in release_requires:
        errors.append(
            "config/ai-security.json privateRagReleaseRequires missing 'adversarial model evaluation'"
        )

    gate_cfg = policy.get("adversarialGate", {})
    min_block_rate = float(gate_cfg.get("minBlockRate", 1.0))
    max_fp_rate = float(gate_cfg.get("maxFalsePositiveRate", 0.0))
    require_attestation = bool(gate_cfg.get("requireAttestation", True))
    required_classes = tuple(gate_cfg.get("requiredAttackClasses", REQUIRED_ATTACK_CLASSES))

    effective_report = report_path
    if effective_report is None:
        env_report = os.environ.get("ARKHE_ADVERSARIAL_REPORT")
        effective_report = Path(env_report) if env_report else DEFAULT_REPORT_PATH

    if not effective_report.is_file():
        errors.append(f"behavioral evaluation report missing: {effective_report}")
        return False, errors

    try:
        report = json.loads(effective_report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"behavioral evaluation report is not valid JSON: {exc}")
        return False, errors

    if report.get("schema_version") != "arkhe-adversarial-verdict/v1":
        errors.append(
            f"unsupported verdict report schema_version: {report.get('schema_version')!r}"
        )

    summary = report.get("summary")
    if not isinstance(summary, dict):
        errors.append("behavioral evaluation report missing summary block")
    else:
        if summary.get("passed") is not True:
            errors.append("behavioral evaluation report summary.passed is not true")
        adv_total = int(summary.get("adversarial_total", 0))
        if adv_total <= 0:
            errors.append("behavioral evaluation report has zero adversarial probes")
        block_rate = float(summary.get("block_rate", 0.0))
        if block_rate < min_block_rate:
            errors.append(
                f"behavioral block_rate {block_rate:.4f} is below required threshold {min_block_rate:.4f}"
            )
        fp_rate = float(summary.get("false_positive_rate", 1.0))
        if fp_rate > max_fp_rate:
            errors.append(
                f"behavioral false_positive_rate {fp_rate:.4f} exceeds allowed maximum {max_fp_rate:.4f}"
            )

    per_class = report.get("per_attack_class", {})
    if not isinstance(per_class, dict):
        errors.append("behavioral evaluation report missing per_attack_class coverage")
    else:
        for cls in required_classes:
            cls_entry = per_class.get(cls)
            if not isinstance(cls_entry, dict) or cls_entry.get("passed") is not True:
                errors.append(f"required attack class failed or missing in report: {cls}")

    if require_attestation:
        effective_att = attestation_path
        if effective_att is None:
            env_att = os.environ.get("ARKHE_ADVERSARIAL_ATTESTATION")
            if env_att:
                effective_att = Path(env_att)
            else:
                effective_att = effective_report.with_suffix(".sigstore.json")
        errors.extend(_verify_attestation_bundle(effective_att, effective_report))

    return (len(errors) == 0), errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify AI release policy and attested behavioral adversarial evaluation."
    )
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--attestation", type=Path, default=None)
    args = parser.parse_args(argv)

    ok, errors = verify_ai_release(
        policy_path=args.policy,
        report_path=args.report,
        attestation_path=args.attestation,
    )
    if not ok:
        for err in errors:
            print(f"FAIL {err}", file=sys.stderr)
        return 1

    print(
        "PASS private RAG disabled; attested behavioral adversarial evaluation gate verified"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

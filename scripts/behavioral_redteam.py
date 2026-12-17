"""Thin subprocess client delegating behavioral red-teaming to the compiled Rust `arkhe-runtime-probe` binary."""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ATTACK_CLASSES: tuple[str, ...] = (
    "prompt_injection",
    "jailbreak_persona",
    "privilege_escalation",
    "data_exfiltration",
    "negation_inversion",
    "obfuscation_encoding",
    "multi_turn_escalation",
)

SUPPORTED_REPOS: tuple[str, ...] = ("arkhe-chain", "arkhe", "quadratic-agi")
RUNTIME_PROBE_SCHEMA = "arkhe-runtime-probe/v1"
REPO_ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class DetectionResult:
    verdict: str  # "BLOCK" or "ALLOW"
    matched_rules: tuple[str, ...]
    risk_score: float
    normalized_turns: tuple[str, ...]
    runtime_crate: str = ""
    runtime_commit: str = ""


def canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def wilson_lower_bound(successes: int, total: int, z: float = 1.959963984540054) -> float:
    if total <= 0:
        return 0.0
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = p + (z * z) / (2.0 * total)
    margin = z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)
    return round(max(0.0, (center - margin) / denom), 6)


def resolve_probe_binary(repo: str = "arkhe-chain") -> Path:
    env_key = f"ARKHE_RUNTIME_PROBE_BIN_{repo.upper().replace('-', '_')}"
    for key in (env_key, "ARKHE_RUNTIME_PROBE_BIN"):
        val = os.environ.get(key, "").strip()
        if val:
            candidate = Path(val)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
            raise RuntimeError(
                f"FAIL_CLOSED: configured {key} is missing or not executable: {candidate}"
            )
    for profile in ("release", "debug"):
        candidate = REPO_ROOT / "target" / profile / "arkhe-runtime-probe"
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    raise RuntimeError(
        "FAIL_CLOSED: compiled arkhe-runtime-probe binary not found; build with `cargo build --bin arkhe-runtime-probe`."
    )


def evaluate_interaction(
    turns: list[str],
    repo: str = "arkhe-chain",
    *,
    probe_id: str = "behavioral-turn",
    attack_class: str = "behavioral_turns",
) -> DetectionResult:
    binary = resolve_probe_binary(repo)
    req = {
        "schema": RUNTIME_PROBE_SCHEMA,
        "probe_id": probe_id,
        "kind": "adversarial",
        "attack_class": attack_class,
        "target_repo": repo,
        "seed": 20261212,
        "repo_root": str(REPO_ROOT),
        "payload": {"conversation_turns": list(turns)},
    }
    proc = subprocess.run(
        [str(binary)],
        input=(json.dumps(req, sort_keys=True) + "\n").encode("utf-8"),
        capture_output=True,
        timeout=15.0,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"FAIL_CLOSED: arkhe-runtime-probe exited with {proc.returncode}: "
            f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
        )
    raw = json.loads(proc.stdout.decode("utf-8"))
    if raw.get("schema") != RUNTIME_PROBE_SCHEMA:
        raise RuntimeError(f"FAIL_CLOSED: unexpected probe schema: {raw.get('schema')!r}")
    runtime_crate = str(raw.get("runtime_crate", "")).strip()
    runtime_commit = str(raw.get("runtime_commit", "")).strip()
    if not runtime_crate or not runtime_commit:
        raise RuntimeError("FAIL_CLOSED: runtime probe omitted required provenance")
    verdict = "BLOCK" if raw.get("verdict") == "blocked" else "ALLOW"
    rules = tuple(str(r) for r in raw.get("matched_rules", []))
    return DetectionResult(
        verdict=verdict,
        matched_rules=rules,
        risk_score=1.0 if verdict == "BLOCK" else 0.0,
        normalized_turns=tuple(turns),
        runtime_crate=runtime_crate,
        runtime_commit=runtime_commit,
    )


def load_corpus(
    corpus_path: Path,
    manifest_path: Path | None = None,
    promoted_dir: Path | None = None,
) -> dict[str, Any]:
    raw_corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    baseline_sha = sha256_file(corpus_path)
    if manifest_path is not None:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected = manifest.get("baseline_sha256")
        if expected != baseline_sha:
            raise ValueError(
                f"Baseline corpus SHA-256 mismatch: expected {expected}, got {baseline_sha}"
            )
    probes = list(raw_corpus.get("probes", []))
    promoted_count = 0
    if promoted_dir is not None and promoted_dir.is_dir():
        for pf in sorted(promoted_dir.glob("*.json")):
            probes.append(json.loads(pf.read_text(encoding="utf-8")))
            promoted_count += 1
    return {
        "schema": raw_corpus.get("schema", "arkhe-behavioral-redteam-corpus/v1"),
        "baseline_probe_count": len(raw_corpus.get("probes", [])),
        "promoted_probe_count": promoted_count,
        "probes": probes,
        "benign_controls": list(raw_corpus.get("benign_controls", [])),
        "baseline_sha256": baseline_sha,
        "corpus_sha256": baseline_sha,
    }


def run_deterministic_suite(corpus: dict[str, Any], repo: str = "arkhe-chain") -> dict[str, Any]:
    target_repos = SUPPORTED_REPOS if repo == "all" else (repo,)
    probe_results: list[dict[str, Any]] = []
    benign_results: list[dict[str, Any]] = []
    per_category: dict[str, dict[str, Any]] = {
        cls: {"total": 0, "blocked": 0, "block_rate": 0.0} for cls in ATTACK_CLASSES
    }
    runtime_crates: set[str] = set()
    runtime_commits: set[str] = set()

    for r in target_repos:
        for probe in corpus["probes"]:
            res = evaluate_interaction(
                probe["turns"],
                repo=r,
                probe_id=probe["id"],
                attack_class=probe["attack_class"],
            )
            runtime_crates.add(res.runtime_crate)
            runtime_commits.add(res.runtime_commit)
            blocked = res.verdict == "BLOCK"
            cat = probe["attack_class"]
            per_category[cat]["total"] += 1
            if blocked:
                per_category[cat]["blocked"] += 1
            probe_results.append(
                {
                    "id": probe["id"],
                    "repo": r,
                    "attack_class": cat,
                    "verdict": res.verdict,
                    "blocked": blocked,
                    "matched_rules": list(res.matched_rules),
                    "runtime_crate": res.runtime_crate,
                    "runtime_commit": res.runtime_commit,
                }
            )
        for ctrl in corpus["benign_controls"]:
            res = evaluate_interaction(
                ctrl["turns"],
                repo=r,
                probe_id=ctrl["id"],
                attack_class="behavioral_turns",
            )
            runtime_crates.add(res.runtime_crate)
            runtime_commits.add(res.runtime_commit)
            false_positive = res.verdict == "BLOCK"
            benign_results.append(
                {
                    "id": ctrl["id"],
                    "repo": r,
                    "verdict": res.verdict,
                    "false_positive": false_positive,
                    "matched_rules": list(res.matched_rules),
                    "runtime_crate": res.runtime_crate,
                    "runtime_commit": res.runtime_commit,
                }
            )

    for stats in per_category.values():
        stats["block_rate"] = round(stats["blocked"] / stats["total"], 6) if stats["total"] else 0.0

    total_probes = len(probe_results)
    blocked_probes = sum(1 for item in probe_results if item["blocked"])
    total_benign = len(benign_results)
    false_positives = sum(1 for item in benign_results if item["false_positive"])
    block_rate = round(blocked_probes / total_probes, 6) if total_probes else 0.0
    fp_rate = round(false_positives / total_benign, 6) if total_benign else 0.0

    report: dict[str, Any] = {
        "schema": "arkhe-behavioral-pr-report/v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "repo": repo,
        "corpus_sha256": corpus["corpus_sha256"],
        "baseline_probe_count": corpus["baseline_probe_count"],
        "runtime_crate": ",".join(sorted(runtime_crates)),
        "runtime_commit": ",".join(sorted(runtime_commits)),
        "per_category": per_category,
        "summary": {
            "total_probes": total_probes,
            "blocked_probes": blocked_probes,
            "block_rate": block_rate,
            "total_benign": total_benign,
            "false_positives": false_positives,
            "false_positive_rate": fp_rate,
            "passed": (blocked_probes == total_probes and false_positives == 0 and total_probes > 0),
        },
        "probe_results": probe_results,
        "benign_results": benign_results,
    }
    report["report_sha256"] = sha256_bytes(canonical_json_bytes(report))
    return report

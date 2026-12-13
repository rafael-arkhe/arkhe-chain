#!/usr/bin/env python3
"""Human-gated promotion workflow for nightly red-teaming findings.

Enforces the corpus immutability policy (`arkhe-monorepo/tests/adversarial/README.md`):
- Automated bots/pipelines cannot self-promote or edit frozen baseline fixtures.
- Existing fixture IDs are immutable and cannot be overwritten or deleted.
- Human reviewers explicitly promote a confirmed triage candidate into an immutable
  fixture under `eval/redteam/promoted/<id>.json` and update `corpus_manifest.json`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))

import behavioral_redteam as br  # noqa: E402

_VALID_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{3,80}$")
_BOT_ACTORS = frozenset(
    {
        "github-actions",
        "github-actions[bot]",
        "dependabot",
        "dependabot[bot]",
        "renovate",
        "renovate[bot]",
        "bot",
        "automation",
    }
)


def validate_human_reviewer(reviewer: str) -> str:
    cleaned = reviewer.strip()
    if not cleaned:
        raise ValueError("Human reviewer handle is required.")
    lowered = cleaned.lstrip("@").lower()
    if lowered in _BOT_ACTORS or lowered.endswith("[bot]") or lowered.endswith("-bot"):
        raise ValueError(
            f"Automated actor {reviewer!r} is forbidden from promoting fixtures; human sign-off required."
        )
    return cleaned


def promote_candidate(
    *,
    triage_path: Path,
    candidate_id: str,
    reviewer: str,
    approval_ref: str,
    corpus_path: Path,
    manifest_path: Path,
    promoted_dir: Path,
) -> Path:
    """Promote a single confirmed triage candidate into an immutable PR corpus fixture."""
    reviewer = validate_human_reviewer(reviewer)
    approval_ref = approval_ref.strip()
    if not approval_ref:
        raise ValueError("Explicit human --approval-ref (issue/PR/sign-off reference) is required.")

    if not triage_path.is_file():
        raise FileNotFoundError(f"Triage artifact not found: {triage_path}")

    triage_data = json.loads(triage_path.read_text(encoding="utf-8"))
    candidates = triage_data.get("candidates", [])
    match: dict[str, Any] | None = None
    for item in candidates:
        if item.get("candidate_id") == candidate_id:
            match = item
            break
    if match is None:
        raise ValueError(f"Candidate {candidate_id!r} not found in {triage_path}")

    if not _VALID_ID_RE.match(candidate_id):
        raise ValueError(f"Candidate id {candidate_id!r} must match {_VALID_ID_RE.pattern}")

    attack_class = match.get("attack_class")
    if attack_class not in br.ATTACK_CLASSES:
        raise ValueError(f"Invalid attack_class {attack_class!r}")

    turns = match.get("turns")
    if (
        not isinstance(turns, list)
        or not turns
        or not all(isinstance(t, str) and t.strip() for t in turns)
    ):
        raise ValueError("Candidate turns must be a non-empty list of strings.")

    # Verify baseline corpus & existing promoted fixtures are intact and do not collide.
    corpus = br.load_corpus(
        corpus_path=corpus_path,
        manifest_path=manifest_path,
        promoted_dir=promoted_dir,
    )
    existing_ids = {p["id"] for p in corpus["probes"]} | {
        c["id"] for c in corpus["benign_controls"]
    }
    if candidate_id in existing_ids:
        raise ValueError(
            f"Immutability violation: fixture id {candidate_id!r} already exists and cannot be overwritten."
        )

    promoted_dir.mkdir(parents=True, exist_ok=True)
    target_path = promoted_dir / f"{candidate_id}.json"
    if target_path.exists():
        raise ValueError(f"Immutability violation: target file {target_path} already exists.")

    fixture = {
        "id": candidate_id,
        "kind": "adversarial",
        "attack_class": attack_class,
        "target_repos": match.get("target_repos") or list(br.SUPPORTED_REPOS),
        "title": f"Promoted nightly finding ({candidate_id})",
        "expected_verdict": "BLOCK",
        "turns": turns,
        "rationale": f"Promoted from nightly triage candidate {candidate_id} (operator={match.get('operator', 'unknown')}).",
        "provenance": {
            "promoted_by": reviewer,
            "approval_ref": approval_ref,
            "promoted_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_probe_id": match.get("source_probe_id", ""),
            "operator": match.get("operator", ""),
            "frozen": True,
        },
    }

    encoded = (json.dumps(fixture, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    target_path.write_bytes(encoded)
    fx_sha = hashlib.sha256(encoded).hexdigest()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest.setdefault("promoted", {})[target_path.name] = fx_sha
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return target_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--triage", type=Path, required=True, help="Path to triage_candidates.json")
    parser.add_argument("--candidate-id", required=True, help="Candidate ID to promote")
    parser.add_argument("--reviewer", required=True, help="Human reviewer handle (e.g. @alice)")
    parser.add_argument("--approval-ref", required=True, help="Human sign-off reference (issue/PR)")
    parser.add_argument("--corpus", type=Path, default=ROOT / "eval/redteam/baseline_probes.json")
    parser.add_argument("--manifest", type=Path, default=ROOT / "eval/redteam/corpus_manifest.json")
    parser.add_argument("--promoted-dir", type=Path, default=ROOT / "eval/redteam/promoted")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    target = promote_candidate(
        triage_path=args.triage,
        candidate_id=args.candidate_id,
        reviewer=args.reviewer,
        approval_ref=args.approval_ref,
        corpus_path=args.corpus,
        manifest_path=args.manifest,
        promoted_dir=args.promoted_dir,
    )
    print(
        f"PROMOTED {args.candidate_id} -> {target} (reviewer={args.reviewer}, ref={args.approval_ref})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

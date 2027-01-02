"""Check the current unsigned deliverable without treating it as an approved deployment."""

import os
import subprocess
from pathlib import Path

try:
    from prepare_triage_review import parse_strict_json
except ImportError:
    from scripts.prepare_triage_review import parse_strict_json

ROOT = Path(__file__).resolve().parents[1]


def verify_triage_candidates(
    root: Path = ROOT,
    binary: Path | None = None,
    profile: Path | None = None,
    registry: Path | None = None,
) -> str:
    if binary is None:
        binary = root / (
            "target/debug/triage_policy.exe" if os.name == "nt" else "target/debug/triage_policy"
        )
    if profile is None:
        profile = root / "governance/profiles/triage-report-v1"
    if registry is None:
        registry = root / "governance/trust-registry"
    for command, directory, filename, field, identity_file in [
        ("profile-digest", profile, "profile.json", "profile_digest", "PROFILE-DIGEST.txt"),
        ("registry-digest", registry, "public-keys.json", "registry_digest", "REGISTRY-DIGEST.txt"),
    ]:
        result = subprocess.run(
            [str(binary), command, str(directory / filename)],
            check=True,
            capture_output=True,
            text=True,
            cwd=root,
        )
        actual_digest = parse_strict_json(result.stdout)[field]
        expected_digest = (directory / identity_file).read_text(encoding="utf-8").strip()
        if actual_digest != expected_digest:
            raise ValueError(
                f"Candidate {field} mismatch: actual={actual_digest!r}, expected={expected_digest!r}"
            )
    if (profile / "profile.sig").exists():
        raise ValueError("Candidate unexpectedly contains a real approval file")
    if (registry / "public-keys.sig").exists():
        raise ValueError("Administrative signature must be reviewed separately")
    candidate = parse_strict_json((registry / "public-keys.json").read_text(encoding="utf-8"))
    if not (
        candidate["keys"] == []
        and not isinstance(candidate["threshold"], bool)
        and candidate["threshold"] >= 2
    ):
        raise ValueError(
            "Candidate trust registry must have empty keys and threshold >= 2; "
            f"got keys={candidate.get('keys')!r}, threshold={candidate.get('threshold')!r}"
        )
    result = subprocess.run(
        [
            str(binary),
            "verify-files",
            str(profile / "profile.json"),
            str(profile / "profile.sig.example.json"),
            str(registry / "public-keys.json"),
            (registry / "REGISTRY-DIGEST.txt").read_text(encoding="utf-8").strip(),
        ],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if result.returncode == 0:
        raise ValueError("Unsigned/unprovisioned candidate was accepted")
    return "PASS candidate identities match; empty registry and unsigned approvals are rejected; no active profile."


def main():
    print(verify_triage_candidates(ROOT))


if __name__ == "__main__":
    main()

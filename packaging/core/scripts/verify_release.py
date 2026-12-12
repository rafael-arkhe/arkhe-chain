#!/usr/bin/env python3
"""Verify a packaged Arkhe Verify release/buyer kit BEFORE executing it (P-04 & P-10).

1. Checks every file listed in SHA256SUMS (fails closed on mismatch or missing file).
2. Confirms zero `arkhe-secret/v1` / `seed_hex` files are present in the kit.
3. Optionally executes the 7 Gate 0 commands and asserts every expected overall
   verdict, key component, and process exit code (0 / 2 / 1).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
for _candidate in (_SCRIPT_DIR, _SCRIPT_DIR.parent / "sdk"):
    if (_candidate / "arkhe_l10n.py").is_file():
        _candidate_str = str(_candidate)
        if _candidate_str not in sys.path:
            sys.path.insert(0, _candidate_str)
        break
from arkhe_l10n import t


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_checksums(kit: Path) -> int:
    sums_file = kit / "SHA256SUMS"
    if not sums_file.is_file():
        print(t("release.missing_sums", path=sums_file), file=sys.stderr)
        return 0
    checked = 0
    for raw in sums_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise RuntimeError(t("release.malformed_sums_line", line=line))
        expected_hex, rel = parts
        target = (kit / rel).resolve()
        if not target.is_relative_to(kit.resolve()) or not target.is_file():
            raise RuntimeError(t("release.missing_or_escaped_file", rel=rel))
        actual_hex = sha256_file(target)
        if actual_hex != expected_hex:
            raise RuntimeError(
                t("release.checksum_mismatch", rel=rel, expected=expected_hex, actual=actual_hex)
            )
        checked += 1
    if checked == 0:
        raise RuntimeError(t("release.empty_sums"))
    return checked


def verify_no_secrets(kit: Path) -> None:
    for path in kit.rglob("*"):
        if not path.is_file() or path.suffix.lower() in {".exe", ".bin"}:
            continue
        if path.name.endswith(".secret") or ".secret." in path.name:
            raise RuntimeError(t("release.secret_filename", path=path))
        if path.suffix.lower() == ".json":
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and (data.get("schema") == "arkhe-secret/v1" or "seed_hex" in data):
                raise RuntimeError(t("release.secret_json", path=path))
        elif path.name not in {"AUDIT-1-PAGE.md", "verify_release.py", "arkhe_l10n.py"}:
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "arkhe-secret/v1" in text or '"seed_hex"' in text:
                raise RuntimeError(t("release.secret_material", path=path))


def verify_ed25519_signature(signed_file: Path, sig_file: Path, pub_file: Path) -> None:
    if not shutil.which("openssl"):
        raise RuntimeError(t("release.openssl_required"))
    for p, label_key in (
        (signed_file, "release.ed25519_label_signed_file"),
        (sig_file, "release.ed25519_label_signature"),
        (pub_file, "release.ed25519_label_public_key"),
    ):
        if not p.is_file():
            raise RuntimeError(t("release.ed25519_missing_file", label=t(label_key), path=p))
    proc = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            str(pub_file),
            "-rawin",
            "-in",
            str(signed_file),
            "-sigfile",
            str(sig_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            t("release.ed25519_failed", path=signed_file, detail=proc.stderr.strip() or proc.stdout.strip())
        )


def verify_sigstore_attestation(artifact: Path, bundle: Path, repo: str) -> None:
    if not shutil.which("gh"):
        raise RuntimeError(t("release.gh_required"))
    if not artifact.is_file():
        raise RuntimeError(t("release.sigstore_missing_artifact", path=artifact))
    if not bundle.is_file():
        raise RuntimeError(t("release.sigstore_missing_bundle", path=bundle))
    if not repo:
        raise RuntimeError(t("release.sigstore_repo_required"))
    proc = subprocess.run(
        ["gh", "attestation", "verify", str(artifact), "--bundle", str(bundle), "--repo", repo],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            t("release.sigstore_failed", path=artifact, detail=proc.stderr.strip() or proc.stdout.strip())
        )


def run_gate0_checks(kit: Path) -> None:
    ext = ".exe" if platform.system().lower() == "windows" else ""
    binary = kit / f"arkhe-provenance-mcp{ext}"
    if not binary.is_file():
        raise RuntimeError(t("release.binary_missing", path=binary))
    fx = kit / "fixtures"
    trust = str(fx / "trust.json")

    cases = [
        (
            "admission",
            [
                "verify", "--receipt", str(fx / "admission.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab",
                "--subject", str(fx / "subject.bin"), "--policy", str(fx / "policy.json"),
            ],
            0, "PASS", {"subject": "PASS", "policy": "PASS"},
        ),
        (
            "commit",
            [
                "verify", "--receipt", str(fx / "commit.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab", "--admission", str(fx / "admission.json"),
            ],
            0, "PASS", {"recompute": "PASS", "binding": "PASS"},
        ),
        (
            "anchor-pending",
            [
                "verify", "--receipt", str(fx / "anchor.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab", "--commit", str(fx / "commit.json"),
            ],
            2, "INCONCLUSIVE", {"anchor": "INCONCLUSIVE", "binding": "PASS"},
        ),
        (
            "artifact",
            [
                "verify", "--receipt", str(fx / "artifact.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab",
                "--artifact", str(fx / "artifact.bin"), "--model", str(fx / "model.json"),
                "--data", str(fx / "data.json"), "--pipeline", str(fx / "pipeline.json"),
            ],
            0, "PASS", {"merkle": "PASS", "artifact": "PASS", "model": "PASS", "data": "PASS", "pipeline": "PASS"},
        ),
        (
            "action-bare",
            [
                "verify", "--receipt", str(fx / "action.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab",
                "--plan", str(fx / "plan.json"), "--output", str(fx / "artifact.bin"),
                "--model", str(fx / "model.json"), "--artifact", str(fx / "artifact.bin"),
            ],
            2, "INCONCLUSIVE", {"llm_output": "INCONCLUSIVE", "produced": "PASS"},
        ),
        (
            "action-discharged",
            [
                "verify", "--receipt", str(fx / "action.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab",
                "--plan", str(fx / "plan.json"), "--output", str(fx / "artifact.bin"),
                "--model", str(fx / "model.json"), "--artifact", str(fx / "artifact.bin"),
                "--invariant", str(fx / "verdict.json"), "--expect-invariant", "invariant.valor-present",
            ],
            0, "PASS", {"llm_output": "PASS", "produced": "PASS"}, [],
        ),
        (
            "action-discharged-version-match",
            [
                "verify", "--receipt", str(fx / "action.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab",
                "--plan", str(fx / "plan.json"), "--output", str(fx / "artifact.bin"),
                "--model", str(fx / "model.json"), "--artifact", str(fx / "artifact.bin"),
                "--invariant", str(fx / "verdict.json"), "--expect-invariant", "invariant.valor-present",
                "--expect-invariant-version", "1.0.0",
            ],
            0, "PASS", {"llm_output": "PASS", "produced": "PASS"}, [],
        ),
        (
            "action-discharged-version-mismatch",
            [
                "verify", "--receipt", str(fx / "action.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab",
                "--plan", str(fx / "plan.json"), "--output", str(fx / "artifact.bin"),
                "--model", str(fx / "model.json"), "--artifact", str(fx / "artifact.bin"),
                "--invariant", str(fx / "verdict.json"), "--expect-invariant", "invariant.valor-present",
                "--expect-invariant-version", "9.9.9",
            ],
            1, "FAIL", {"llm_output": "FAIL", "produced": "PASS"}, ["1.0.0", "9.9.9"],
        ),
        (
            "verdict-alone",
            [
                "verify", "--receipt", str(fx / "verdict.json"), "--trust", trust,
                "--expect-purpose", "gate0-lab",
                "--output", str(fx / "artifact.bin"), "--action", str(fx / "action.json"),
            ],
            0, "PASS", {"held": "PASS", "binding": "PASS", "output": "PASS"}, [],
        ),
    ]

    for entry in cases:
        if len(entry) == 5:
            name, cli_args, expected_exit, expected_overall, expected_components = entry
            required_note_substrings: list[str] = []
        else:
            name, cli_args, expected_exit, expected_overall, expected_components, required_note_substrings = entry
        proc = subprocess.run([str(binary), *cli_args], capture_output=True, text=True, check=False)
        if proc.returncode != expected_exit:
            raise RuntimeError(
                t(
                    "release.gate0_exit_mismatch",
                    name=name,
                    expected=expected_exit,
                    actual=proc.returncode,
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                )
            )
        verdict = json.loads(proc.stdout)
        if verdict.get("overall") != expected_overall:
            raise RuntimeError(
                t(
                    "release.gate0_overall_mismatch",
                    name=name,
                    expected=expected_overall,
                    actual=verdict.get("overall"),
                )
            )
        for comp, want in expected_components.items():
            got = verdict.get("components", {}).get(comp)
            if got != want:
                raise RuntimeError(
                    t(
                        "release.gate0_component_mismatch",
                        name=name,
                        component=comp,
                        expected=want,
                        actual=got,
                    )
                )
        notes_blob = "\n".join(verdict.get("notes", []))
        for substr in required_note_substrings:
            if substr not in notes_blob:
                raise RuntimeError(
                    t(
                        "release.gate0_note_missing",
                        name=name,
                        substr=substr,
                        notes=verdict.get("notes"),
                    )
                )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify Arkhe Verify buyer kit integrity before running.")
    parser.add_argument("--kit", type=Path, required=True)
    parser.add_argument("--run-gate0", action="store_true")
    parser.add_argument("--ed25519-sig", type=Path)
    parser.add_argument("--ed25519-pub", type=Path)
    parser.add_argument("--signed-file", type=Path)
    parser.add_argument("--sigstore-bundle", type=Path)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("--repo", type=str, default="")
    args = parser.parse_args()

    kit = args.kit.resolve()
    if args.ed25519_sig or args.ed25519_pub:
        if not (args.ed25519_sig and args.ed25519_pub):
            raise RuntimeError(t("release.ed25519_pair_required"))
        target_file = args.signed_file.resolve() if args.signed_file else (kit / "SHA256SUMS")
        verify_ed25519_signature(target_file, args.ed25519_sig.resolve(), args.ed25519_pub.resolve())
    if args.sigstore_bundle or args.artifact:
        if not (args.sigstore_bundle and args.artifact):
            raise RuntimeError(t("release.sigstore_pair_required"))
        verify_sigstore_attestation(args.artifact.resolve(), args.sigstore_bundle.resolve(), args.repo)

    checked = verify_checksums(kit)
    verify_no_secrets(kit)
    if args.run_gate0:
        run_gate0_checks(kit)
    print(t("release.pass_summary", checked=checked, kit=kit, gate0=args.run_gate0))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

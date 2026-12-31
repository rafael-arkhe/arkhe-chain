"""End-to-end offline tests for automated evidence capture harnesses.

Covers:
1. `packaging/core/scripts/verify_release.py` -> exports `GATE0-REPORT-<auditor>.md`
   passing `packaging/core/scripts/verify_gate0_report.py` with 9/9 verdicts + draft M1 JSON.
2. `packaging/core/deploy/run_onprem_rehearsals.py` -> emits `arkhe-evidence-onprem-rehearsals/v1`
   passing `scripts/verify_release_evidence.py --bundle`.
3. `scripts/export_ledger_bundle.py` -> converts Salesforce, Windows, and Podman outputs
   into verified ledger bundles.
"""

from __future__ import annotations

import ast
import base64
import hashlib
import importlib.util
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "ops" / "multicloud" / "scripts"))

import export_ledger_bundle as exporter  # noqa: E402
import strict_io  # noqa: E402
import verify_release_evidence as ev  # noqa: E402

COMMIT_SHA = "cebf25e00ac253fb63615bc8073fb97ac382f1a7"
VALID_WORKLOAD_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0"
VALID_TRUSTED_BASE_MANIFEST_SHA256 = (
    "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012"
)
LINUX_ARCHIVE = "arkhe-verify-gate0-x86_64-unknown-linux-gnu.zip"
LINUX_SHA256 = "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812"
TEST_ED25519_SEED = bytes(range(1, 33))


def _ed25519_point_compress(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    z_inv = pow(z, -1, ev._ED25519_P)
    x_aff = (x * z_inv) % ev._ED25519_P
    y_aff = (y * z_inv) % ev._ED25519_P
    return (y_aff | ((x_aff & 1) << 255)).to_bytes(32, "little")


def _ed25519_sign_digest(seed: bytes, payload_sha256: str) -> tuple[str, str]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pubkey = _ed25519_point_compress(ev._ed25519_scalar_mult(a, ev._ED25519_B))
    message = payload_sha256.encode("ascii")
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ev._ED25519_L
    r_bytes = _ed25519_point_compress(ev._ed25519_scalar_mult(r, ev._ED25519_B))
    k = (
        int.from_bytes(hashlib.sha512(r_bytes + pubkey + message).digest(), "little")
        % ev._ED25519_L
    )
    s = (r + k * a) % ev._ED25519_L
    return pubkey.hex(), (r_bytes + s.to_bytes(32, "little")).hex()


def _write_cosign_dsse(path: Path, name: str, digest: str) -> None:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": name, "digest": {"sha256": digest}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {},
    }
    cosign = {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {"certificate": {"rawBytes": ""}},
        "dsseEnvelope": {
            "payloadType": "application/vnd.in-toto+json",
            "payload": base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii"),
            "signatures": [],
        },
    }
    path.write_text(json.dumps(cosign), encoding="utf-8")


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _create_mock_gate0_kit(kit_dir: Path) -> None:
    kit_dir.mkdir(parents=True, exist_ok=True)
    fx = kit_dir / "fixtures"
    fx.mkdir(parents=True, exist_ok=True)

    for fname in (
        "trust.json",
        "admission.json",
        "commit.json",
        "anchor.json",
        "artifact.json",
        "action.json",
        "verdict.json",
        "policy.json",
        "model.json",
        "data.json",
        "pipeline.json",
        "plan.json",
    ):
        (fx / fname).write_text('{"fixture": true}\n', encoding="utf-8")
    (fx / "subject.bin").write_bytes(b"subject")
    (fx / "artifact.bin").write_bytes(b"artifact")

    # Mock arkhe-provenance-mcp binary returning exact expected Gate 0 verdicts
    mock_bin = kit_dir / "arkhe-provenance-mcp"
    mock_bin.write_text(
        """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
receipt = args[args.index("--receipt") + 1]
name = receipt.rsplit("/", 1)[-1]
if name == "admission.json":
    print(json.dumps({"overall": "PASS", "components": {"subject": "PASS", "policy": "PASS"}, "notes": []}))
    sys.exit(0)
if name == "commit.json":
    print(json.dumps({"overall": "PASS", "components": {"recompute": "PASS", "binding": "PASS"}, "notes": []}))
    sys.exit(0)
if name == "anchor.json":
    print(json.dumps({"overall": "INCONCLUSIVE", "components": {"anchor": "INCONCLUSIVE", "binding": "PASS"}, "notes": []}))
    sys.exit(2)
if name == "artifact.json":
    print(json.dumps({"overall": "PASS", "components": {"merkle": "PASS", "artifact": "PASS", "model": "PASS", "data": "PASS", "pipeline": "PASS"}, "notes": []}))
    sys.exit(0)
if name == "verdict.json":
    print(json.dumps({"overall": "PASS", "components": {"held": "PASS", "binding": "PASS", "output": "PASS"}, "notes": []}))
    sys.exit(0)
if name == "action.json":
    if "--invariant" not in args:
        print(json.dumps({"overall": "INCONCLUSIVE", "components": {"llm_output": "INCONCLUSIVE", "produced": "PASS"}, "notes": []}))
        sys.exit(2)
    if "--expect-invariant-version" in args:
        ver = args[args.index("--expect-invariant-version") + 1]
        if ver == "9.9.9":
            print(json.dumps({"overall": "FAIL", "components": {"llm_output": "FAIL", "produced": "PASS"}, "notes": ["version mismatch: 1.0.0 vs 9.9.9"]}))
            sys.exit(1)
    print(json.dumps({"overall": "PASS", "components": {"llm_output": "PASS", "produced": "PASS"}, "notes": []}))
    sys.exit(0)
sys.exit(99)
""",
        encoding="utf-8",
    )
    mock_bin.chmod(mock_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    sums = []
    for p in sorted(kit_dir.rglob("*")):
        if p.is_file() and p.name != "SHA256SUMS":
            rel = p.relative_to(kit_dir).as_posix()
            sums.append(f"{_sha256_file(p)}  {rel}")
    (kit_dir / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")


class EvidenceHarnessesTests(unittest.TestCase):
    def test_verify_release_exports_gate0_report_passing_canonical_verifier_9_of_9(self) -> None:
        vr = _load_module("_test_verify_release", ROOT / "packaging/core/scripts/verify_release.py")
        vg0 = _load_module(
            "_test_verify_gate0", ROOT / "packaging/core/scripts/verify_gate0_report.py"
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kit = root / "kit"
            out_dir = root / "out"
            _create_mock_gate0_kit(kit)

            prev_db = os.environ.pop("DATABASE_URL", None)
            try:
                rc = vr.main(
                    [
                        "--kit",
                        str(kit),
                        "--run-gate0",
                        "--export-report-dir",
                        str(out_dir),
                        "--auditor",
                        "Acme Security Labs (@ext-auditor)",
                        "--archive-name",
                        LINUX_ARCHIVE,
                        "--archive-sha256",
                        LINUX_SHA256,
                        "--os-arch",
                        "Ubuntu 24.04 x86_64",
                        "--sigstore-verified",
                    ]
                )
            finally:
                if prev_db is not None:
                    os.environ["DATABASE_URL"] = prev_db

            self.assertEqual(rc, 0)
            report_md = out_dir / "GATE0-REPORT-acme-security-labs-ext-auditor.md"
            m1_draft = out_dir / "m1-audit-acme-security-labs-ext-auditor.json"
            self.assertTrue(report_md.is_file())
            self.assertTrue(m1_draft.is_file())

            # Validate generated Markdown report with canonical Gate 0 verifier
            res = vg0.validate_gate0_report(
                report_md,
                results_md_path=ROOT / "docs/evidence/2026-11-25-phase-b-alpha-release/RESULTS.md",
                require_sigstore=True,
            )
            self.assertTrue(res["eligible_to_close_m1"], msg=res["errors"])
            self.assertEqual(res["verdicts_checked"], 9)
            self.assertEqual(res["verdicts_passed"], 9)

            # Attach prereg_manifest_ref and external signature to exported M1 draft and verify
            draft_obj = json.loads(m1_draft.read_text(encoding="utf-8"))
            self.assertEqual(draft_obj["schema"], ev.SCHEMA_M1)
            self.assertEqual(draft_obj["verdicts_passed"], 9)
            draft_obj["prereg_manifest_ref"] = {
                "manifest_path": "docs/preregistration/m1-gate0-prereg.v1.json",
                "manifest_sha256": LINUX_SHA256,
                "signed_at_utc": "2026-01-01T00:00:00Z",
                "signature_scheme": "ed25519-detached-v1",
            }
            draft_obj["trusted_base_manifest"] = {
                "schema": ev.TRUSTED_BASE_MANIFEST_SCHEMA,
                "gate_id": ev.GATE_ID_M1,
                "source_hash": LINUX_SHA256,
                "binary_hash": LINUX_SHA256,
                "proof_hash": LINUX_SHA256,
                "compiler_version": "rustc 1.100.1",
                "trusted_keys": [
                    {
                        "key_id": "acme-audit-key-01",
                        "algorithm": "ed25519",
                        "public_key_sha256": LINUX_SHA256,
                    }
                ],
                "tau_classification": "DERIVADO",
            }
            payload_sha = ev.compute_canonical_payload_sha256(draft_obj)
            pubkey_hex, sig_hex = _ed25519_sign_digest(TEST_ED25519_SEED, payload_sha)
            draft_obj["signature"] = {
                "schema": ev.SIGNATURE_SCHEMA,
                "signature_scheme": "ed25519-detached-v1",
                "payload_sha256": payload_sha,
                "signer_identity": "auditor@acme.org",
                "signed_at_utc": "2026-12-13T12:00:00Z",
                "git_commit": draft_obj["commit_sha"],
                "workload_id": VALID_WORKLOAD_ID,
                "trusted_base_manifest_sha256": VALID_TRUSTED_BASE_MANIFEST_SHA256,
                "public_key_id": "acme-audit-key-01",
                "signature_hex": sig_hex,
            }
            ev_res = ev.verify_evidence_bundle(
                draft_obj, trusted_pubkeys={"acme-audit-key-01": pubkey_hex}
            )
            self.assertTrue(ev_res["ok"], msg=ev_res["errors"])

    def test_verify_release_rejects_author_self_audit_and_database_url(self) -> None:
        vr = _load_module(
            "_test_verify_release_neg", ROOT / "packaging/core/scripts/verify_release.py"
        )
        with tempfile.TemporaryDirectory() as td:
            kit = Path(td) / "kit"
            out_dir = Path(td) / "out"
            _create_mock_gate0_kit(kit)

            with self.assertRaises(RuntimeError):
                vr.main(
                    [
                        "--kit",
                        str(kit),
                        "--run-gate0",
                        "--export-report-dir",
                        str(out_dir),
                        "--auditor",
                        "rafael-arkhe",
                        "--archive-name",
                        LINUX_ARCHIVE,
                        "--archive-sha256",
                        LINUX_SHA256,
                    ]
                )

    def test_onprem_rehearsal_harness_emits_verified_bundle(self) -> None:
        harness = _load_module(
            "_test_onprem_harness", ROOT / "packaging/core/deploy/run_onprem_rehearsals.py"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "ci_pg.json").write_text(
                json.dumps(
                    {
                        "passed": True,
                        "zero_skips": True,
                        "ci_run_id": "12345678",
                        "executed_at_utc": "2026-12-13T08:00:00Z",
                    }
                ),
                encoding="utf-8",
            )
            (root / "kms.json").write_text(
                json.dumps(
                    {
                        "passed": True,
                        "receipt_overall": "PASS",
                        "zero_private_seeds": True,
                        "trust_root_purpose": "acme-prod-kms-v1",
                        "executed_at_utc": "2026-12-13T08:15:00Z",
                    }
                ),
                encoding="utf-8",
            )
            (root / "rot.json").write_text(
                json.dumps(
                    {
                        "passed": True,
                        "postgres_password_rotated": True,
                        "caller_token_rotated": True,
                        "health_verified": True,
                        "executed_at_utc": "2026-12-13T08:30:00Z",
                    }
                ),
                encoding="utf-8",
            )
            (root / "prom.json").write_text(
                json.dumps(
                    {
                        "passed": True,
                        "rules_loaded": True,
                        "test_alert_fired": True,
                        "executed_at_utc": "2026-12-13T08:45:00Z",
                    }
                ),
                encoding="utf-8",
            )
            (root / "pg_restore.json").write_text(
                json.dumps(
                    {
                        "schema": "arkhe-pg-restore-rehearsal/v1",
                        "executed_at_utc": "20261213T090000Z",
                        "project": "acme-prod",
                        "dump_bytes": 4096,
                        "source_rows": 512,
                        "restored_rows": 512,
                        "duration_seconds": 85,
                        "ok": True,
                    }
                ),
                encoding="utf-8",
            )
            (root / "reconcile.json").write_text(
                json.dumps({"ok": True, "exit_code": 0, "executed_at_utc": "2026-12-13T09:15:00Z"}),
                encoding="utf-8",
            )
            (root / "sig.json").write_text(
                json.dumps(
                    {
                        "schema": ev.SIGNATURE_SCHEMA,
                        "signature_scheme": "ed25519-detached-v1",
                        "signer_identity": "ops-lead@acme.org",
                        "signed_at_utc": "2026-12-13T09:20:00Z",
                        "git_commit": COMMIT_SHA,
                        "workload_id": VALID_WORKLOAD_ID,
                        "trusted_base_manifest_sha256": VALID_TRUSTED_BASE_MANIFEST_SHA256,
                        "public_key_id": "acme-ops-kms-01",
                        "signature_hex": "cd" * 64,
                    }
                ),
                encoding="utf-8",
            )
            out_bundle = root / "onprem-rehearsals.json"

            rc = harness.main(
                [
                    "--commit-sha",
                    COMMIT_SHA,
                    "--host-id",
                    "acme-prod-host-01",
                    "--operator",
                    "ops-lead@acme.org",
                    "--ci-postgres-json",
                    str(root / "ci_pg.json"),
                    "--kms-custody-json",
                    str(root / "kms.json"),
                    "--secret-rotation-json",
                    str(root / "rot.json"),
                    "--prometheus-alert-json",
                    str(root / "prom.json"),
                    "--pg-restore-json",
                    str(root / "pg_restore.json"),
                    "--reconcile-json",
                    str(root / "reconcile.json"),
                    "--signature-json",
                    str(root / "sig.json"),
                    "--out",
                    str(out_bundle),
                ]
            )
            self.assertEqual(rc, 0)
            written_bundle = json.loads(out_bundle.read_text(encoding="utf-8"))
            pubkey_hex, sig_hex = _ed25519_sign_digest(
                TEST_ED25519_SEED, written_bundle["signature"]["payload_sha256"]
            )
            written_bundle["signature"]["signature_hex"] = sig_hex
            out_bundle.write_text(json.dumps(written_bundle), encoding="utf-8")
            res = ev.verify_evidence_file(
                out_bundle, trusted_pubkeys={"acme-ops-kms-01": pubkey_hex}
            )
            self.assertTrue(res["ok"], msg=res["errors"])

    def test_onprem_rehearsal_harness_rejects_duplicate_keys_and_non_finite_json(self) -> None:
        """Contrato AACA/F0.1: rejeita chaves duplicadas (literais/NFC) e NaN/Infinity em todas as fronteiras JSON."""
        harness = _load_module(
            "_test_onprem_harness_strict", ROOT / "packaging/core/deploy/run_onprem_rehearsals.py"
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            valid_ci_pg = {
                "passed": True,
                "zero_skips": True,
                "ci_run_id": "12345678",
                "executed_at_utc": "2026-12-13T08:00:00Z",
            }
            valid_kms = {
                "passed": True,
                "receipt_overall": "PASS",
                "zero_private_seeds": True,
                "trust_root_purpose": "acme-prod-kms-v1",
                "executed_at_utc": "2026-12-13T08:15:00Z",
            }
            valid_rot = {
                "passed": True,
                "postgres_password_rotated": True,
                "caller_token_rotated": True,
                "health_verified": True,
                "executed_at_utc": "2026-12-13T08:30:00Z",
            }
            valid_prom = {
                "passed": True,
                "rules_loaded": True,
                "test_alert_fired": True,
                "executed_at_utc": "2026-12-13T08:45:00Z",
            }
            valid_pg = {
                "schema": "arkhe-pg-restore-rehearsal/v1",
                "executed_at_utc": "20261213T090000Z",
                "project": "acme-prod",
                "dump_bytes": 4096,
                "source_rows": 512,
                "restored_rows": 512,
                "duration_seconds": 85,
                "ok": True,
            }
            valid_rec = {"ok": True, "exit_code": 0, "executed_at_utc": "2026-12-13T09:15:00Z"}
            valid_sig = {
                "schema": ev.SIGNATURE_SCHEMA,
                "signature_scheme": "ed25519-detached-v1",
                "signer_identity": "ops-lead@acme.org",
                "signed_at_utc": "2026-12-13T09:20:00Z",
                "git_commit": COMMIT_SHA,
                "workload_id": VALID_WORKLOAD_ID,
                "trusted_base_manifest_sha256": VALID_TRUSTED_BASE_MANIFEST_SHA256,
                "public_key_id": "acme-ops-kms-01",
                "signature_hex": "cd" * 64,
            }

            def _write_base_files() -> dict[str, Path]:
                files = {
                    "ci_pg": root / "ci_pg.json",
                    "kms": root / "kms.json",
                    "rot": root / "rot.json",
                    "prom": root / "prom.json",
                    "pg": root / "pg_restore.json",
                    "rec": root / "reconcile.json",
                    "sig": root / "sig.json",
                }
                files["ci_pg"].write_text(json.dumps(valid_ci_pg), encoding="utf-8")
                files["kms"].write_text(json.dumps(valid_kms), encoding="utf-8")
                files["rot"].write_text(json.dumps(valid_rot), encoding="utf-8")
                files["prom"].write_text(json.dumps(valid_prom), encoding="utf-8")
                files["pg"].write_text(json.dumps(valid_pg), encoding="utf-8")
                files["rec"].write_text(json.dumps(valid_rec), encoding="utf-8")
                files["sig"].write_text(json.dumps(valid_sig), encoding="utf-8")
                return files

            def _base_argv(
                files: dict[str, Path],
                out_path: Path,
                *,
                use_reconcile_cmd: list[str] | None = None,
            ) -> list[str]:
                argv = [
                    "--commit-sha",
                    COMMIT_SHA,
                    "--host-id",
                    "acme-prod-host-01",
                    "--operator",
                    "ops-lead@acme.org",
                    "--ci-postgres-json",
                    str(files["ci_pg"]),
                    "--kms-custody-json",
                    str(files["kms"]),
                    "--secret-rotation-json",
                    str(files["rot"]),
                    "--prometheus-alert-json",
                    str(files["prom"]),
                    "--pg-restore-json",
                    str(files["pg"]),
                    "--signature-json",
                    str(files["sig"]),
                    "--out",
                    str(out_path),
                ]
                if use_reconcile_cmd is not None:
                    argv.extend(["--run-reconcile-cmd", *use_reconcile_cmd])
                else:
                    argv.extend(["--reconcile-json", str(files["rec"])])
                return argv

            # 1. Evidência (_load_json_evidence): chave duplicada literal ("passed": false seguido de "passed": true)
            files = _write_base_files()
            files["ci_pg"].write_text(
                '{"passed": false, "passed": true, "zero_skips": true, "ci_run_id": "12345678", '
                '"executed_at_utc": "2026-12-13T08:00:00Z"}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_dup:
                harness.main(_base_argv(files, root / "out-dup.json"))
            self.assertIsInstance(ctx_dup.exception.__cause__, strict_io.StrictDuplicateKeyError)

            # 2. Evidência (_load_json_evidence): chave duplicada equivalente em Unicode NFC
            files = _write_base_files()
            files["ci_pg"].write_text(
                '{"passed": true, "zero_skips": true, "caf\\u00e9": 1, "cafe\\u0301": 2, '
                '"executed_at_utc": "2026-12-13T08:00:00Z"}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_nfc:
                harness.main(_base_argv(files, root / "out-nfc.json"))
            self.assertIsInstance(ctx_nfc.exception.__cause__, strict_io.StrictDuplicateKeyError)

            # 3. Evidência (_load_json_evidence): constantes não finitas (NaN / Infinity / -Infinity)
            for constant in ("NaN", "Infinity", "-Infinity"):
                files = _write_base_files()
                files["ci_pg"].write_text(
                    '{"passed": true, "zero_skips": true, "latency_ms": '
                    + constant
                    + ', "executed_at_utc": "2026-12-13T08:00:00Z"}',
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError) as ctx_nf:
                    harness.main(_base_argv(files, root / f"out-nf-{constant}.json"))
                self.assertIsInstance(
                    ctx_nf.exception.__cause__, strict_io.StrictNonFiniteNumberError
                )

            # 4. Saída de comando (_run_command_capture_json): chave duplicada literal, NFC e NaN/Infinity
            cmd_cases = [
                (
                    '{"ok": false, "ok": true, "exit_code": 0, "executed_at_utc": "2026-12-13T09:15:00Z"}',
                    strict_io.StrictDuplicateKeyError,
                ),
                (
                    '{"ok": true, "exit_code": 0, "caf\\u00e9": 1, "cafe\\u0301": 2, "executed_at_utc": "2026-12-13T09:15:00Z"}',
                    strict_io.StrictDuplicateKeyError,
                ),
                (
                    '{"ok": true, "exit_code": 0, "drift": NaN, "executed_at_utc": "2026-12-13T09:15:00Z"}',
                    strict_io.StrictNonFiniteNumberError,
                ),
                (
                    '{"ok": true, "exit_code": 0, "drift": Infinity, "executed_at_utc": "2026-12-13T09:15:00Z"}',
                    strict_io.StrictNonFiniteNumberError,
                ),
            ]
            for idx, (payload_json, expected_cause) in enumerate(cmd_cases):
                files = _write_base_files()
                emit_script = root / f"emit_reconcile_{idx}.py"
                emit_script.write_text(f"print({payload_json!r})\n", encoding="utf-8")
                cmd = [sys.executable, str(emit_script)]
                with self.assertRaises(ValueError) as ctx_cmd:
                    harness.main(
                        _base_argv(files, root / f"out-cmd-{idx}.json", use_reconcile_cmd=cmd)
                    )
                self.assertIsInstance(ctx_cmd.exception.__cause__, expected_cause)

            # 5. Leitura de --signature-json: chave duplicada literal, NFC e NaN/Infinity
            sig_cases = [
                (
                    json.dumps(valid_sig).replace(
                        '"public_key_id": "acme-ops-kms-01"',
                        '"public_key_id": "spoofed-key", "public_key_id": "acme-ops-kms-01"',
                        1,
                    ),
                    strict_io.StrictDuplicateKeyError,
                ),
                (
                    json.dumps(valid_sig)[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}',
                    strict_io.StrictDuplicateKeyError,
                ),
                (
                    json.dumps(valid_sig)[:-1] + ', "score": NaN}',
                    strict_io.StrictNonFiniteNumberError,
                ),
                (
                    json.dumps(valid_sig)[:-1] + ', "score": Infinity}',
                    strict_io.StrictNonFiniteNumberError,
                ),
            ]
            for idx, (sig_raw, expected_cause) in enumerate(sig_cases):
                files = _write_base_files()
                files["sig"].write_text(sig_raw, encoding="utf-8")
                with self.assertRaises(ValueError) as ctx_sig:
                    harness.main(_base_argv(files, root / f"out-sig-{idx}.json"))
                self.assertIsInstance(ctx_sig.exception.__cause__, expected_cause)

            # 6. Serialização canônica (compute_canonical_payload_sha256): rejeita NaN/Infinity (allow_nan=False)
            for non_finite in (float("nan"), float("inf"), float("-inf")):
                with self.assertRaises(ValueError):
                    harness.compute_canonical_payload_sha256(
                        {"schema": harness.SCHEMA_ONPREM, "metric": non_finite}
                    )

            # 7. Serialização final em main(): rejeita NaN no bundle (allow_nan=False em json.dumps)
            files = _write_base_files()
            nan_sig_bundle = {
                "schema": harness.SCHEMA_ONPREM,
                "authority": False,
                "signature": {"score": float("nan")},
            }
            with mock.patch.object(
                harness, "build_onprem_rehearsals_bundle", return_value=nan_sig_bundle
            ):
                with self.assertRaises(ValueError):
                    harness.main(_base_argv(files, root / "out-nan-dump.json"))

    def test_export_ledger_bundle_for_salesforce_windows_and_podman(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Salesforce
            sf_val = root / "validation.json"
            sf_val.write_text(
                json.dumps(
                    {
                        "sandbox_org_id": "00D000000000062EAA",
                        "check_only": True,
                        "assessment": {
                            "is_sandbox": True,
                            "salesforce_compilation_verified": True,
                            "passed": True,
                            "synthetic": False,
                            "test_level": "RunLocalTests",
                            "apex_coverage_percent": 88.2,
                        },
                    }
                ),
                encoding="utf-8",
            )
            sf_out = root / "ledger-sf.json"
            sf_cosign = root / "ledger-sf.json.sigstore.json"
            sf_preview = exporter.export_salesforce_bundle(
                validation_json_path=sf_val,
                commit_sha=COMMIT_SHA,
                workload_id=VALID_WORKLOAD_ID,
                trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                ci_run_id="99887766",
                signer_identity="github-actions@arkhe-chain",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                cosign_bundle_path=sf_cosign.name,
                executed_at_utc="2026-12-13T09:00:00Z",
            )
            _write_cosign_dsse(sf_cosign, sf_out.name, sf_preview["signature"]["payload_sha256"])
            rc_sf = exporter.main(
                [
                    "salesforce",
                    "--validation-json",
                    str(sf_val),
                    "--commit-sha",
                    COMMIT_SHA,
                    "--workload-id",
                    VALID_WORKLOAD_ID,
                    "--trusted-base-manifest-sha256",
                    VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    "--ci-run-id",
                    "99887766",
                    "--signer-identity",
                    "github-actions@arkhe-chain",
                    "--certificate-identity",
                    "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                    "--cosign-bundle-path",
                    sf_cosign.name,
                    "--executed-at-utc",
                    "2026-12-13T09:00:00Z",
                    "--out",
                    str(sf_out),
                ]
            )
            self.assertEqual(rc_sf, 0)
            self.assertTrue(ev.verify_evidence_file(sf_out)["ok"])

            # 2. Windows
            sums = root / "SHA256SUMS.json"
            sums.write_text('{"files": []}\n', encoding="utf-8")
            win_out = root / "ledger-win.json"
            win_cosign = root / "ledger-win.json.sigstore.json"
            win_preview = exporter.export_windows_bundle(
                sha256sums_path=sums,
                release_tag="intra-v0.2.0",
                version="0.2.0",
                channel="stable",
                signing_provider="azure-trusted-signing",
                commit_sha=COMMIT_SHA,
                workload_id=VALID_WORKLOAD_ID,
                trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                ci_run_id="99887767",
                signer_identity="github-actions@arkhe-chain",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/windows-release.yml@refs/tags/intra-v0.2.0",
                cosign_bundle_path=win_cosign.name,
                executed_at_utc="2026-12-13T09:05:00Z",
            )
            _write_cosign_dsse(win_cosign, win_out.name, win_preview["signature"]["payload_sha256"])
            rc_win = exporter.main(
                [
                    "windows",
                    "--sha256sums",
                    str(sums),
                    "--release-tag",
                    "intra-v0.2.0",
                    "--version",
                    "0.2.0",
                    "--channel",
                    "stable",
                    "--signing-provider",
                    "azure-trusted-signing",
                    "--commit-sha",
                    COMMIT_SHA,
                    "--workload-id",
                    VALID_WORKLOAD_ID,
                    "--trusted-base-manifest-sha256",
                    VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    "--ci-run-id",
                    "99887767",
                    "--signer-identity",
                    "github-actions@arkhe-chain",
                    "--certificate-identity",
                    "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/windows-release.yml@refs/tags/intra-v0.2.0",
                    "--cosign-bundle-path",
                    win_cosign.name,
                    "--executed-at-utc",
                    "2026-12-13T09:05:00Z",
                    "--out",
                    str(win_out),
                ]
            )
            self.assertEqual(rc_win, 0)
            self.assertTrue(ev.verify_evidence_file(win_out)["ok"])

            # 3. Podman 22-vector
            pod_rep = root / "podman-report.json"
            pod_rep.write_text(
                json.dumps(
                    {
                        "engine": "podman",
                        "rootless": True,
                        "runtime_verified": True,
                        "synthetic": False,
                        "vectors": [{"id": f"v-{i}", "status": "PASS"} for i in range(22)],
                        "seccomp": {"actual_sha256": ev.PODMAN_PINNED_SECCOMP_SHA256},
                        "teardown": {"clean": True},
                        "target_sandbox_ood_evidence": {
                            "sandbox_backend": "podman-rootless",
                            "ood_fault_scenarios_passed": 6,
                            "autonomous_recovery_verified": True,
                            "fallback_disabled": True,
                            "evidence_sha256": "75b5f3bf13bce601aacc851d4966eef6739d48c03ddffbed68babd62776ae812",
                        },
                    }
                ),
                encoding="utf-8",
            )
            pod_out = root / "ledger-podman.json"
            pod_cosign = root / "ledger-podman.json.sigstore.json"
            pod_preview = exporter.export_podman_bundle(
                report_json_path=pod_rep,
                commit_sha=COMMIT_SHA,
                workload_id=VALID_WORKLOAD_ID,
                trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                host_os_arch="Ubuntu 24.04 x86_64",
                signer_identity="ops@acme.org",
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/acme/qual/.github/workflows/podman.yml@refs/heads/main",
                cosign_bundle_path=pod_cosign.name,
                executed_at_utc="2026-12-13T09:10:00Z",
            )
            _write_cosign_dsse(pod_cosign, pod_out.name, pod_preview["signature"]["payload_sha256"])
            rc_pod = exporter.main(
                [
                    "podman",
                    "--report-json",
                    str(pod_rep),
                    "--host-os-arch",
                    "Ubuntu 24.04 x86_64",
                    "--commit-sha",
                    COMMIT_SHA,
                    "--workload-id",
                    VALID_WORKLOAD_ID,
                    "--trusted-base-manifest-sha256",
                    VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    "--signer-identity",
                    "ops@acme.org",
                    "--certificate-identity",
                    "https://github.com/acme/qual/.github/workflows/podman.yml@refs/heads/main",
                    "--cosign-bundle-path",
                    pod_cosign.name,
                    "--executed-at-utc",
                    "2026-12-13T09:10:00Z",
                    "--out",
                    str(pod_out),
                ]
            )
            self.assertEqual(rc_pod, 0)
            self.assertTrue(ev.verify_evidence_file(pod_out)["ok"])

            # Synthetic Salesforce must fail closed
            sf_syn = root / "validation-syn.json"
            sf_syn.write_text(
                json.dumps(
                    {
                        "sandbox_org_id": "00D000000000062EAA",
                        "is_sandbox": True,
                        "salesforce_compilation_verified": True,
                        "passed": True,
                        "synthetic": True,
                        "apex_coverage_percent": 90.0,
                    }
                ),
                encoding="utf-8",
            )
            rc_syn = exporter.main(
                [
                    "salesforce",
                    "--validation-json",
                    str(sf_syn),
                    "--commit-sha",
                    COMMIT_SHA,
                    "--workload-id",
                    VALID_WORKLOAD_ID,
                    "--trusted-base-manifest-sha256",
                    VALID_TRUSTED_BASE_MANIFEST_SHA256,
                    "--ci-run-id",
                    "99887766",
                    "--signer-identity",
                    "github-actions@arkhe-chain",
                    "--certificate-identity",
                    "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                    "--out",
                    str(root / "ledger-sf-syn.json"),
                ]
            )
            self.assertEqual(rc_syn, 1)

    def test_export_ledger_bundle_rejects_non_strict_json_and_non_finite_dump(self) -> None:
        """Contrato AACA/F0.1: rejeita key shadowing, colisão NFC, NaN/Infinity/1e309 e dump não-finito."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            sf_cases = {
                "key_shadowing": (
                    '{"sandbox_org_id": "00D000000000062EAA", "is_sandbox": true, '
                    '"salesforce_compilation_verified": true, "passed": true, '
                    '"synthetic": true, "synthetic": false, "apex_coverage_percent": 88.2}'
                ),
                "nfc_collision": (
                    '{"sandbox_org_id": "00D000000000062EAA", "is_sandbox": true, '
                    '"salesforce_compilation_verified": true, "passed": true, '
                    '"synthetic": false, "apex_coverage_percent": 88.2, '
                    '"caf\\u00e9": 1, "cafe\\u0301": 2}'
                ),
                "nan": (
                    '{"sandbox_org_id": "00D000000000062EAA", "is_sandbox": true, '
                    '"salesforce_compilation_verified": true, "passed": true, '
                    '"synthetic": false, "apex_coverage_percent": 88.2, "latency_ms": NaN}'
                ),
                "infinity": (
                    '{"sandbox_org_id": "00D000000000062EAA", "is_sandbox": true, '
                    '"salesforce_compilation_verified": true, "passed": true, '
                    '"synthetic": false, "apex_coverage_percent": 88.2, "latency_ms": Infinity}'
                ),
                "neg_infinity": (
                    '{"sandbox_org_id": "00D000000000062EAA", "is_sandbox": true, '
                    '"salesforce_compilation_verified": true, "passed": true, '
                    '"synthetic": false, "apex_coverage_percent": 88.2, "latency_ms": -Infinity}'
                ),
                "float_overflow": (
                    '{"sandbox_org_id": "00D000000000062EAA", "is_sandbox": true, '
                    '"salesforce_compilation_verified": true, "passed": true, '
                    '"synthetic": false, "apex_coverage_percent": 88.2, "latency_ms": 1e309}'
                ),
                "neg_float_overflow": (
                    '{"sandbox_org_id": "00D000000000062EAA", "is_sandbox": true, '
                    '"salesforce_compilation_verified": true, "passed": true, '
                    '"synthetic": false, "apex_coverage_percent": 88.2, "latency_ms": -1e309}'
                ),
                "non_object_root": "[]",
            }
            for label, raw_json in sf_cases.items():
                sf_path = root / f"sf-{label}.json"
                sf_path.write_text(raw_json, encoding="utf-8")
                sf_out = root / f"ledger-sf-{label}.json"
                with self.subTest(kind="salesforce", case=label):
                    with self.assertRaises(ValueError):
                        exporter.export_salesforce_bundle(
                            validation_json_path=sf_path,
                            commit_sha=COMMIT_SHA,
                            workload_id=VALID_WORKLOAD_ID,
                            trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                            ci_run_id="99887766",
                            signer_identity="github-actions@arkhe-chain",
                            oidc_issuer="https://token.actions.githubusercontent.com",
                            certificate_identity="https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                            executed_at_utc="2026-12-13T09:00:00Z",
                        )
                    rc = exporter.main(
                        [
                            "salesforce",
                            "--validation-json",
                            str(sf_path),
                            "--commit-sha",
                            COMMIT_SHA,
                            "--workload-id",
                            VALID_WORKLOAD_ID,
                            "--trusted-base-manifest-sha256",
                            VALID_TRUSTED_BASE_MANIFEST_SHA256,
                            "--ci-run-id",
                            "99887766",
                            "--signer-identity",
                            "github-actions@arkhe-chain",
                            "--certificate-identity",
                            "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                            "--executed-at-utc",
                            "2026-12-13T09:00:00Z",
                            "--out",
                            str(sf_out),
                        ]
                    )
                    self.assertEqual(rc, 1)
                    self.assertFalse(sf_out.exists())

            pod_vectors = json.dumps([{"id": f"v-{i}", "status": "PASS"} for i in range(22)])
            pod_base = (
                f'"engine": "podman", "rootless": true, "synthetic": false, '
                f'"vectors": {pod_vectors}, '
                f'"seccomp": {{"actual_sha256": "{ev.PODMAN_PINNED_SECCOMP_SHA256}"}}, '
                f'"teardown": {{"clean": true}}'
            )
            pod_cases = {
                "key_shadowing": (
                    f'{{"runtime_verified": false, "runtime_verified": true, {pod_base}}}'
                ),
                "nfc_collision": (
                    f'{{"runtime_verified": true, {pod_base}, "caf\\u00e9": 1, "cafe\\u0301": 2}}'
                ),
                "nan": f'{{"runtime_verified": true, {pod_base}, "metric": NaN}}',
                "infinity": f'{{"runtime_verified": true, {pod_base}, "metric": Infinity}}',
                "neg_infinity": f'{{"runtime_verified": true, {pod_base}, "metric": -Infinity}}',
                "float_overflow": f'{{"runtime_verified": true, {pod_base}, "metric": 1e309}}',
                "neg_float_overflow": f'{{"runtime_verified": true, {pod_base}, "metric": -1e309}}',
                "non_object_root": "[]",
            }
            for label, raw_json in pod_cases.items():
                pod_path = root / f"pod-{label}.json"
                pod_path.write_text(raw_json, encoding="utf-8")
                pod_out = root / f"ledger-pod-{label}.json"
                with self.subTest(kind="podman", case=label):
                    with self.assertRaises(ValueError):
                        exporter.export_podman_bundle(
                            report_json_path=pod_path,
                            commit_sha=COMMIT_SHA,
                            workload_id=VALID_WORKLOAD_ID,
                            trusted_base_manifest_sha256=VALID_TRUSTED_BASE_MANIFEST_SHA256,
                            host_os_arch="Ubuntu 24.04 x86_64",
                            signer_identity="ops@acme.org",
                            oidc_issuer="https://token.actions.githubusercontent.com",
                            certificate_identity="https://github.com/acme/qual/.github/workflows/podman.yml@refs/heads/main",
                            executed_at_utc="2026-12-13T09:10:00Z",
                        )
                    rc = exporter.main(
                        [
                            "podman",
                            "--report-json",
                            str(pod_path),
                            "--host-os-arch",
                            "Ubuntu 24.04 x86_64",
                            "--commit-sha",
                            COMMIT_SHA,
                            "--workload-id",
                            VALID_WORKLOAD_ID,
                            "--trusted-base-manifest-sha256",
                            VALID_TRUSTED_BASE_MANIFEST_SHA256,
                            "--signer-identity",
                            "ops@acme.org",
                            "--certificate-identity",
                            "https://github.com/acme/qual/.github/workflows/podman.yml@refs/heads/main",
                            "--executed-at-utc",
                            "2026-12-13T09:10:00Z",
                            "--out",
                            str(pod_out),
                        ]
                    )
                    self.assertEqual(rc, 1)
                    self.assertFalse(pod_out.exists())

            # Serialização final em exporter.main(): rejeita float não-finito (allow_nan=False)
            sf_dummy = root / "sf-valid-dummy.json"
            sf_dummy.write_text('{"sandbox_org_id": "00D000000000062EAA"}', encoding="utf-8")
            for non_finite in (float("nan"), float("inf"), float("-inf")):
                out_nf = root / f"ledger-dump-{non_finite}.json"
                bad_bundle = {
                    "schema": ev.SCHEMA_SALESFORCE,
                    "apex_coverage_percent": non_finite,
                }
                with (
                    self.subTest(kind="dump_allow_nan_false", value=non_finite),
                    mock.patch.object(
                        exporter, "export_salesforce_bundle", return_value=bad_bundle
                    ),
                    mock.patch.object(
                        ev,
                        "verify_evidence_bundle",
                        return_value={"ok": True, "payload_sha256": "0" * 64},
                    ),
                    self.assertRaises(ValueError),
                ):
                    exporter.main(
                        [
                            "salesforce",
                            "--validation-json",
                            str(sf_dummy),
                            "--commit-sha",
                            COMMIT_SHA,
                            "--workload-id",
                            VALID_WORKLOAD_ID,
                            "--trusted-base-manifest-sha256",
                            VALID_TRUSTED_BASE_MANIFEST_SHA256,
                            "--ci-run-id",
                            "99887766",
                            "--signer-identity",
                            "github-actions@arkhe-chain",
                            "--certificate-identity",
                            "https://github.com/rafael-arkhe/arkhe-chain/.github/workflows/salesforce-crm-bridge.yml@refs/heads/main",
                            "--out",
                            str(out_nf),
                        ]
                    )
                self.assertFalse(out_nf.exists())

    def test_export_ledger_bundle_ast_forbids_bare_json_loads_and_unsafe_dumps(self) -> None:
        """Guarda AST AACA/F0.1: bloqueia json.loads/load diretos e json.dumps/dump sem allow_nan=False."""
        target = ROOT / "scripts/export_ledger_bundle.py"
        tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
        json_aliases = {"json"}
        violations: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json" and alias.asname:
                        json_aliases.add(alias.asname)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    if alias.name in {"loads", "load", "dumps", "dump", "*"}:
                        violations.append(
                            f"{target.name}:{node.lineno}: from json import {alias.name}"
                        )

        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            owner = node.func.value
            if not (isinstance(owner, ast.Name) and owner.id in json_aliases):
                continue
            if node.func.attr in {"loads", "load"}:
                violations.append(f"{target.name}:{node.lineno}: {owner.id}.{node.func.attr}(")
            elif node.func.attr in {"dumps", "dump"}:
                has_allow_nan_false = any(
                    kw.arg == "allow_nan"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    for kw in node.keywords
                )
                if not has_allow_nan_false:
                    violations.append(
                        f"{target.name}:{node.lineno}: {owner.id}.{node.func.attr}() sem allow_nan=False"
                    )

        self.assertEqual(
            violations,
            [],
            f"Violações de disciplina JSON estrita AACA/F0.1 em {target.name}: {violations}",
        )

    def test_export_ledger_bundle_rejects_duplicate_keys_nfc_and_non_finite_json(self) -> None:
        """Rejeita key shadowing, colisão NFC e números não-finitos em export_ledger_bundle."""
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            sf_common_kwargs = {
                "commit_sha": COMMIT_SHA,
                "workload_id": VALID_WORKLOAD_ID,
                "trusted_base_manifest_sha256": VALID_TRUSTED_BASE_MANIFEST_SHA256,
                "ci_run_id": "99887766",
                "signer_identity": "github-actions@arkhe-chain",
                "oidc_issuer": "https://token.actions.githubusercontent.com",
                "certificate_identity": (
                    "https://github.com/rafael-arkhe/arkhe-chain/"
                    ".github/workflows/salesforce-crm-bridge.yml@refs/heads/main"
                ),
                "cosign_bundle_path": "ledger-sf.json.sigstore.json",
                "executed_at_utc": "2026-12-13T09:00:00Z",
            }
            sf_base = (
                '{"sandbox_org_id": "00D000000000062EAA", '
                '"is_sandbox": true, '
                '"salesforce_compilation_verified": true, '
                '"passed": true, '
                '"synthetic": false, '
                '"check_only": true, '
                '"apex_coverage_percent": 88.2}'
            )
            sf_malicious_cases = [
                (
                    "sf_dup_passed",
                    sf_base.replace('"passed": true', '"passed": false, "passed": true', 1),
                ),
                (
                    "sf_dup_synthetic",
                    sf_base.replace(
                        '"synthetic": false', '"synthetic": true, "synthetic": false', 1
                    ),
                ),
                (
                    "sf_dup_is_sandbox",
                    sf_base.replace(
                        '"is_sandbox": true', '"is_sandbox": false, "is_sandbox": true', 1
                    ),
                ),
                (
                    "sf_nfc_collision",
                    sf_base[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}',
                ),
                ("sf_nan", sf_base[:-1] + ', "extra_metric": NaN}'),
                ("sf_pos_inf", sf_base[:-1] + ', "extra_metric": Infinity}'),
                ("sf_neg_inf", sf_base[:-1] + ', "extra_metric": -Infinity}'),
                ("sf_overflow_1e309", sf_base[:-1] + ', "extra_metric": 1e309}'),
            ]
            for label, raw_json in sf_malicious_cases:
                with self.subTest(case=label):
                    sf_path = root / f"{label}.json"
                    sf_path.write_text(raw_json, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        exporter.export_salesforce_bundle(
                            validation_json_path=sf_path,
                            **sf_common_kwargs,
                        )
                    out_path = root / f"out-{label}.json"
                    err_buf = io.StringIO()
                    with contextlib.redirect_stderr(err_buf):
                        rc = exporter.main(
                            [
                                "salesforce",
                                "--validation-json",
                                str(sf_path),
                                "--commit-sha",
                                COMMIT_SHA,
                                "--workload-id",
                                VALID_WORKLOAD_ID,
                                "--trusted-base-manifest-sha256",
                                VALID_TRUSTED_BASE_MANIFEST_SHA256,
                                "--ci-run-id",
                                "99887766",
                                "--signer-identity",
                                "github-actions@arkhe-chain",
                                "--certificate-identity",
                                sf_common_kwargs["certificate_identity"],
                                "--cosign-bundle-path",
                                "ledger-sf.json.sigstore.json",
                                "--executed-at-utc",
                                "2026-12-13T09:00:00Z",
                                "--out",
                                str(out_path),
                            ]
                        )
                    self.assertEqual(rc, 1)
                    self.assertFalse(out_path.exists())
                    self.assertIn("FAIL_CLOSED", err_buf.getvalue())

            pod_common_kwargs = {
                "commit_sha": COMMIT_SHA,
                "workload_id": VALID_WORKLOAD_ID,
                "trusted_base_manifest_sha256": VALID_TRUSTED_BASE_MANIFEST_SHA256,
                "host_os_arch": "Ubuntu 24.04 x86_64",
                "signer_identity": "ops@acme.org",
                "oidc_issuer": "https://token.actions.githubusercontent.com",
                "certificate_identity": (
                    "https://github.com/acme/qual/.github/workflows/podman.yml@refs/heads/main"
                ),
                "cosign_bundle_path": "ledger-podman.json.sigstore.json",
                "executed_at_utc": "2026-12-13T09:10:00Z",
            }
            pod_base = json.dumps(
                {
                    "engine": "podman",
                    "rootless": True,
                    "runtime_verified": True,
                    "synthetic": False,
                    "cleanup_confirmed": True,
                    "vectors_total": 22,
                    "vectors_passed": 22,
                    "seccomp_profile_sha256": ev.PODMAN_PINNED_SECCOMP_SHA256,
                }
            )
            pod_malicious_cases = [
                (
                    "pod_dup_runtime_verified",
                    pod_base.replace(
                        '"runtime_verified": true',
                        '"runtime_verified": false, "runtime_verified": true',
                        1,
                    ),
                ),
                (
                    "pod_dup_synthetic",
                    pod_base.replace(
                        '"synthetic": false',
                        '"synthetic": true, "synthetic": false',
                        1,
                    ),
                ),
                (
                    "pod_dup_cleanup_confirmed",
                    pod_base.replace(
                        '"cleanup_confirmed": true',
                        '"cleanup_confirmed": false, "cleanup_confirmed": true',
                        1,
                    ),
                ),
                (
                    "pod_nfc_collision",
                    pod_base[:-1] + ', "caf\\u00e9": 1, "cafe\\u0301": 2}',
                ),
                ("pod_nan", pod_base[:-1] + ', "extra_metric": NaN}'),
                ("pod_pos_inf", pod_base[:-1] + ', "extra_metric": Infinity}'),
                ("pod_neg_inf", pod_base[:-1] + ', "extra_metric": -Infinity}'),
                ("pod_overflow_1e309", pod_base[:-1] + ', "extra_metric": 1e309}'),
            ]
            for label, raw_json in pod_malicious_cases:
                with self.subTest(case=label):
                    pod_path = root / f"{label}.json"
                    pod_path.write_text(raw_json, encoding="utf-8")
                    with self.assertRaises(ValueError):
                        exporter.export_podman_bundle(
                            report_json_path=pod_path,
                            **pod_common_kwargs,
                        )
                    out_path = root / f"out-{label}.json"
                    err_buf = io.StringIO()
                    with contextlib.redirect_stderr(err_buf):
                        rc = exporter.main(
                            [
                                "podman",
                                "--report-json",
                                str(pod_path),
                                "--host-os-arch",
                                "Ubuntu 24.04 x86_64",
                                "--commit-sha",
                                COMMIT_SHA,
                                "--workload-id",
                                VALID_WORKLOAD_ID,
                                "--trusted-base-manifest-sha256",
                                VALID_TRUSTED_BASE_MANIFEST_SHA256,
                                "--signer-identity",
                                "ops@acme.org",
                                "--certificate-identity",
                                pod_common_kwargs["certificate_identity"],
                                "--cosign-bundle-path",
                                "ledger-podman.json.sigstore.json",
                                "--executed-at-utc",
                                "2026-12-13T09:10:00Z",
                                "--out",
                                str(out_path),
                            ]
                        )
                    self.assertEqual(rc, 1)
                    self.assertFalse(out_path.exists())
                    self.assertIn("FAIL_CLOSED", err_buf.getvalue())

            # Serialização final em main(): deve rejeitar NaN/Infinity com allow_nan=False
            sf_valid = root / "sf-valid-for-dump.json"
            sf_valid.write_text(sf_base, encoding="utf-8")
            for idx, non_finite in enumerate((float("nan"), float("inf"), float("-inf"))):
                with self.subTest(non_finite_dump=non_finite):
                    out_nan = root / f"out-nan-{idx}.json"
                    nan_bundle = {
                        "schema": ev.SCHEMA_SALESFORCE,
                        "authority": False,
                        "apex_coverage_percent": non_finite,
                    }
                    with (
                        mock.patch.object(
                            exporter, "export_salesforce_bundle", return_value=nan_bundle
                        ),
                        mock.patch.object(
                            ev,
                            "verify_evidence_bundle",
                            return_value={"ok": True, "payload_sha256": "0" * 64, "errors": []},
                        ),
                    ):
                        with self.assertRaises(ValueError):
                            exporter.main(
                                [
                                    "salesforce",
                                    "--validation-json",
                                    str(sf_valid),
                                    "--commit-sha",
                                    COMMIT_SHA,
                                    "--workload-id",
                                    VALID_WORKLOAD_ID,
                                    "--trusted-base-manifest-sha256",
                                    VALID_TRUSTED_BASE_MANIFEST_SHA256,
                                    "--ci-run-id",
                                    "99887766",
                                    "--signer-identity",
                                    "github-actions@arkhe-chain",
                                    "--certificate-identity",
                                    sf_common_kwargs["certificate_identity"],
                                    "--out",
                                    str(out_nan),
                                ]
                            )
                    self.assertFalse(out_nan.exists())


class SourceManifestMetadataTests(unittest.TestCase):
    """Testes stdlib-only para `scripts/source_manifest.py --emit-metadata` (`SS-I18`)."""

    def test_emit_metadata_writes_manifest_signature_metadata_json_and_stdout(self) -> None:
        import contextlib
        import io

        import source_manifest as sm

        with tempfile.TemporaryDirectory() as td:
            workspace = Path(td) / "workspace"
            workspace.mkdir(parents=True)
            doc = workspace / "README.md"
            doc.write_text("# Documento canônico\n", encoding="utf-8")
            meta_file = Path(td) / "metadata.json"

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                sm.main(
                    [
                        "--root",
                        str(workspace),
                        "--write",
                        "--emit-metadata",
                        str(meta_file),
                    ]
                )
            self.assertTrue(meta_file.is_file())
            payload = json.loads(meta_file.read_text(encoding="utf-8"))
            self.assertEqual(
                set(payload.keys()),
                {"manifest_digest_sha256", "signature_label", "algorithm", "claimed_pqc"},
            )
            self.assertEqual(payload["signature_label"], "CLASSICAL_ED25519")
            self.assertEqual(payload["algorithm"], "ed25519")
            self.assertIs(payload["claimed_pqc"], False)
            self.assertEqual(
                payload["manifest_digest_sha256"],
                sm.digest(workspace / "MANIFEST.sha256"),
            )

            # Emissão direta em stdout (sem caminho explícito)
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                sm.main(["--root", str(workspace), "--emit-metadata"])
            stdout_payload = json.loads(stdout_buf.getvalue())
            self.assertEqual(stdout_payload, payload)

    def test_emit_metadata_rejects_ed25519_mislabeled_as_pqc_fail_closed(self) -> None:
        import source_manifest as sm

        with tempfile.TemporaryDirectory() as td:
            workspace = Path(td) / "workspace"
            workspace.mkdir(parents=True)
            (workspace / "artifact.txt").write_text("conteudo\n", encoding="utf-8")
            sm.main(["--root", str(workspace), "--write"])

            with self.assertRaises(SystemExit) as ctx:
                sm.main(
                    [
                        "--root",
                        str(workspace),
                        "--emit-metadata",
                        "--signature-label",
                        "PQC_FIPS_204_ML_DSA",
                        "--algorithm",
                        "ed25519",
                    ]
                )
            self.assertIn("ed25519_mislabeled_as_pqc", str(ctx.exception))

    def test_prunes_ephemeral_caches_and_verifies_clean(self) -> None:
        test_source_manifest_prunes_ephemeral_caches_and_verifies_clean()

    def test_precommit_config_protects_all_softspace2_scoped_files(self) -> None:
        test_precommit_config_protects_all_softspace2_scoped_files()

    def test_softspace2_scoped_manifest_enforces_closed_set_fail_closed(self) -> None:
        """Teste adversarial (`SS-I18` / `SS-I19`): `--scope softspace2` impõe conjunto fechado."""
        import contextlib
        import io

        import source_manifest as sm

        expected_files = (
            "cognition/arkhe-runtime/arkhe_runtime/episodic_memory.py",
            "cognition/arkhe-runtime/arkhe_runtime/softspace2_governance.py",
            "cognition/arkhe-runtime/arkhe_runtime/softspace2_kv_lifecycle.py",
            "cognition/arkhe-runtime/arkhe_runtime/softspace2_phase0.py",
            "docs/contracts/SOFTSPACE2-CORE-CONTRACT.md",
            "evidence/arkhe-wormgraph/src/akg_mmr.rs",
            "formal/spec/Softspace2KvLifecycle.cfg",
            "formal/spec/Softspace2KvLifecycle.tla",
            "scripts/source_manifest.py",
            "scripts/verify_softspace2_contract.py",
        )
        self.assertEqual(sm.SOFTSPACE2_SCOPED_FILES, expected_files)
        self.assertEqual(len(sm.SOFTSPACE2_SCOPED_FILES), 10)
        self.assertNotIn("architecture-registry.toml", sm.SOFTSPACE2_SCOPED_FILES)
        self.assertEqual(
            sm.SOFTSPACE2_MANIFEST_REL_PATH, "docs/contracts/SOFTSPACE2-MANIFEST.sha256"
        )

        with tempfile.TemporaryDirectory() as td:
            workspace = Path(td) / "workspace"
            for rel_path in sm.SOFTSPACE2_SCOPED_FILES:
                target = workspace / rel_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(f"conteudo canonico: {rel_path}\n", encoding="utf-8")

            # Sem manifesto selado -> falha fechada
            with self.assertRaises(SystemExit) as missing_manifest_ctx:
                sm.main(["--root", str(workspace), "--scope", "softspace2", "--emit-metadata"])
            self.assertIn("FAIL manifest_file_not_found", str(missing_manifest_ctx.exception))

            # Escreve e verifica manifesto escopado emitindo metadados CLASSICAL_ED25519
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                sm.main(
                    [
                        "--root",
                        str(workspace),
                        "--scope",
                        "softspace2",
                        "--write",
                        "--emit-metadata",
                    ]
                )
            manifest_file = workspace / sm.SOFTSPACE2_MANIFEST_REL_PATH
            self.assertTrue(manifest_file.is_file())
            payload = json.loads(stdout_buf.getvalue())
            self.assertEqual(payload["signature_label"], "CLASSICAL_ED25519")
            self.assertEqual(payload["algorithm"], "ed25519")
            self.assertFalse(payload["claimed_pqc"])
            self.assertEqual(payload["manifest_digest_sha256"], sm.digest(manifest_file))

            original_manifest = manifest_file.read_text(encoding="utf-8")

            # 1. Adulteração em um arquivo canônico deve falhar fechado
            tampered_rel = "formal/spec/Softspace2KvLifecycle.cfg"
            tampered_path = workspace / tampered_rel
            original_content = tampered_path.read_text(encoding="utf-8")
            tampered_path.write_text("adulterado\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as tamper_ctx:
                sm.main(["--root", str(workspace), "--scope", "softspace2", "--emit-metadata"])
            self.assertIn("FAIL source identity: " + tampered_rel, str(tamper_ctx.exception))
            tampered_path.write_text(original_content, encoding="utf-8")

            # 2. Arquivo canônico ausente no manifesto deve falhar fechado
            lines = original_manifest.splitlines()
            manifest_file.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as missing_entry_ctx:
                sm.main(["--root", str(workspace), "--scope", "softspace2", "--emit-metadata"])
            self.assertIn("FAIL missing scoped manifest entries", str(missing_entry_ctx.exception))

            # 3. Arquivo extra não autorizado no manifesto deve falhar fechado
            extra_file = workspace / "docs/contracts/extra.txt"
            extra_file.write_text("extra\n", encoding="utf-8")
            manifest_file.write_text(
                original_manifest + f"{sm.digest(extra_file)}  docs/contracts/extra.txt\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit) as extra_entry_ctx:
                sm.main(["--root", str(workspace), "--scope", "softspace2", "--emit-metadata"])
            self.assertIn("FAIL unexpected scoped manifest entries", str(extra_entry_ctx.exception))

            # 4. Restaura manifesto original e confirma verificação limpa
            manifest_file.write_text(original_manifest, encoding="utf-8")
            verify_out = io.StringIO()
            verify_err = io.StringIO()
            with contextlib.redirect_stdout(verify_out), contextlib.redirect_stderr(verify_err):
                sm.main(["--root", str(workspace), "--scope", "softspace2", "--emit-metadata"])
            self.assertEqual(json.loads(verify_out.getvalue()), payload)


def test_source_manifest_prunes_ephemeral_caches_and_verifies_clean() -> None:
    """Teste consumidor (SS-I18 / OD-18): ignora caches efêmeros no manifesto e verifica limpo."""
    import contextlib
    import io
    import shutil

    import source_manifest as sm

    with tempfile.TemporaryDirectory() as td:
        workspace = Path(td) / "workspace"
        workspace.mkdir(parents=True)
        (workspace / "README.md").write_text("# Raiz canônica\n", encoding="utf-8")
        nested_pkg = workspace / "subpkg"
        nested_pkg.mkdir(parents=True)
        (nested_pkg / "module.py").write_text("VALUE = 1\n", encoding="utf-8")

        cache_dirs = [
            workspace / ".pytest_cache" / "v" / "cache",
            workspace / ".ruff_cache" / "0.17.6",
            workspace / ".mypy_cache" / "3.12",
            workspace / ".hypothesis" / "examples",
            workspace / "arkhe_demo.egg-info",
            nested_pkg / ".pytest_cache",
            nested_pkg / "nested_demo.egg-info",
        ]
        for cache_dir in cache_dirs:
            cache_dir.mkdir(parents=True, exist_ok=True)
            (cache_dir / "ephemeral.txt").write_text("cache efêmero\n", encoding="utf-8")

        assert sm.is_pruned_dir(".pytest_cache") is True
        assert sm.is_pruned_dir(".ruff_cache") is True
        assert sm.is_pruned_dir(".mypy_cache") is True
        assert sm.is_pruned_dir(".hypothesis") is True
        assert sm.is_pruned_dir("arkhe_demo.egg-info") is True
        assert sm.is_pruned_dir("subpkg") is False

        meta_file = Path(td) / "metadata.json"
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
            sm.main(
                [
                    "--root",
                    str(workspace),
                    "--write",
                    "--emit-metadata",
                    str(meta_file),
                ]
            )

        manifest_lines = (workspace / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        manifest_paths = [line.split("  ", 1)[1] for line in manifest_lines]
        assert manifest_paths == ["README.md", "subpkg/module.py"]
        for forbidden in (
            ".pytest_cache",
            ".ruff_cache",
            ".mypy_cache",
            ".hypothesis",
            ".egg-info",
        ):
            assert not any(forbidden in entry for entry in manifest_paths), manifest_paths

        payload = json.loads(meta_file.read_text(encoding="utf-8"))
        assert payload["signature_label"] == "CLASSICAL_ED25519"
        assert payload["algorithm"] == "ed25519"
        assert payload["claimed_pqc"] is False

        # Simula um git clone limpo removendo os caches efêmeros e revalidando o manifesto.
        for top_cache in (
            workspace / ".pytest_cache",
            workspace / ".ruff_cache",
            workspace / ".mypy_cache",
            workspace / ".hypothesis",
            workspace / "arkhe_demo.egg-info",
            nested_pkg / ".pytest_cache",
            nested_pkg / "nested_demo.egg-info",
        ):
            shutil.rmtree(top_cache)

        verify_stdout = io.StringIO()
        verify_stderr = io.StringIO()
        with contextlib.redirect_stdout(verify_stdout), contextlib.redirect_stderr(verify_stderr):
            sm.main(["--root", str(workspace), "--emit-metadata"])
        verified_payload = json.loads(verify_stdout.getvalue())
        assert verified_payload == payload


def test_verify_softspace2_contract_emits_deterministic_m7_bundle() -> None:
    """Teste consumidor obrigatório (`SS-I19`): invoca `verify_softspace2_contract.py --json`
    e alimenta o resultado diretamente em `M7GovernanceGate.evaluate_claim()`.
    """
    import subprocess

    script_path = ROOT / "scripts" / "verify_softspace2_contract.py"
    assert script_path.is_file(), "scripts/verify_softspace2_contract.py ausente"

    env = dict(os.environ)
    runtime_dir = str(ROOT / "cognition" / "arkhe-runtime")
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{runtime_dir}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else runtime_dir
    )

    cmd = [sys.executable, str(script_path), "--json"]
    run_one = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, check=False)
    assert run_one.returncode == 0, f"stderr={run_one.stderr!r}\nstdout={run_one.stdout!r}"

    run_two = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, check=False)
    assert run_two.returncode == 0, f"stderr={run_two.stderr!r}\nstdout={run_two.stdout!r}"

    # Saída JSON deve ser 100% determinística byte a byte entre execuções consecutivas.
    assert run_one.stdout == run_two.stdout

    bundle = json.loads(run_one.stdout)
    assert bundle["schema_version"] == "arkhe.softspace2.contract-verification.v1"
    assert bundle["invariant"] == "SS-I19"
    assert isinstance(bundle["bundle_sha256"], str) and len(bundle["bundle_sha256"]) == 64

    # 1. Phase 0 (25/25 ODs FROZEN)
    phase0 = bundle["phase0"]
    assert phase0["contract_status"] == "FROZEN"
    assert phase0["promotion_allowed"] is True
    assert phase0["closed_count"] == 25
    assert phase0["total_decisions"] == 25
    assert phase0["open_count"] == 0
    assert phase0["missing_count"] == 0
    assert len(phase0["freeze_manifest_sha256"]) == 64

    # 2. Source manifest (SS-I18 CLASSICAL_ED25519)
    sm_block = bundle["source_manifest"]
    meta = sm_block["metadata"]
    assert meta["signature_label"] == "CLASSICAL_ED25519"
    assert meta["algorithm"] == "ed25519"
    assert meta["claimed_pqc"] is False
    assert len(meta["manifest_digest_sha256"]) == 64
    assert sm_block["signature_label_valid"] is True

    # 3. Digests SHA-256 dos artefatos formais TLA+/TLC e Kani
    formal = bundle["formal_artifacts"]
    expected_formal_files = (
        "formal/spec/Softspace2KvLifecycle.tla",
        "formal/spec/Softspace2KvLifecycle.cfg",
        "evidence/arkhe-wormgraph/src/akg_mmr.rs",
    )
    for rel_path in expected_formal_files:
        assert rel_path in formal["files"], f"digest ausente para {rel_path}"
        digest_hex = formal["files"][rel_path]["sha256"]
        assert digest_hex == _sha256_file(ROOT / rel_path)
    assert formal["tla_invariants_present"] is True
    assert formal["kani_harness_present"] is True
    assert len(formal["formal_proof_bundle_sha256"]) == 64

    # 4. Resultado da suíte test_softspace2_*.py
    suite = bundle["test_suite"]
    assert suite["passed"] is True
    assert suite["returncode"] == 0
    assert suite["failed_count"] == 0
    assert suite["errors_count"] == 0
    assert suite["passed_count"] >= 24
    assert len(suite["files"]) >= 4

    # 5. Alimentação direta no M7GovernanceGate.evaluate_claim()
    m7_block = bundle["m7_governance"]
    assert m7_block["claimed_state"] in {"TESTED", "VERIFIED"}
    assert m7_block["effective_state"] in {"TESTED", "VERIFIED"}
    assert m7_block["independent_reproduction_eligible"] is False

    had_arkhe_runtime = any(
        mod == "arkhe_runtime" or mod.startswith("arkhe_runtime.") for mod in sys.modules
    )
    inserted_path = False
    if runtime_dir not in sys.path:
        sys.path.insert(0, runtime_dir)
        inserted_path = True
    try:
        import unicodedata

        from arkhe_runtime.experiment_contract import (
            ArtifactKind,
            ExperimentContractError,
            sha256_jcs_canonical,
        )
        from arkhe_runtime.independent_assurance import AssuranceGateStatus
        from arkhe_runtime.softspace2_governance import (
            EvidenceArtifact,
            EvidenceState,
            M7GovernanceGate,
        )

        # F0-I03: bundle_sha256 deve coincidir exatamente com UTF-8 -> NFC -> RFC 8785 JCS
        bundle_without_sha = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
        assert bundle["bundle_sha256"] == sha256_jcs_canonical(bundle_without_sha)

        # F0-I03: helpers canônicos do verificador SS-I19 impõem NFC, rejeitam NaN/Inf e colisão NFC
        vsc = _load_module("_test_verify_softspace2_contract", script_path)
        nfc_word = unicodedata.normalize("NFC", "Decisão")
        nfd_word = unicodedata.normalize("NFD", "Decisão")
        assert nfc_word != nfd_word
        assert vsc._canonical_sha256({"label": nfc_word}) == vsc._canonical_sha256(
            {"label": nfd_word}
        )
        assert vsc._canonical_sha256({"label": nfd_word}) == sha256_jcs_canonical(
            {"label": nfc_word}
        )
        for bad_value in (float("nan"), float("inf"), float("-inf")):
            try:
                vsc._canonical_sha256({"metric": bad_value})
            except (ExperimentContractError, ValueError):
                pass
            else:
                raise AssertionError(f"Esperada rejeição fail-closed para {bad_value!r}")
        nfc_key = unicodedata.normalize("NFC", "café")
        nfd_key = unicodedata.normalize("NFD", "café")
        try:
            vsc._canonical_sha256({nfc_key: 1, nfd_key: 2})
        except (ExperimentContractError, ValueError):
            pass
        else:
            raise AssertionError("Esperada rejeição fail-closed para colisão de chaves NFC")

        artifacts = {
            EvidenceState(stage_name): EvidenceArtifact(
                artifact_id=art["artifact_id"],
                stage=EvidenceState(art["stage"]),
                reproducible_command=art["reproducible_command"],
                artifact_sha256=art["artifact_sha256"],
                artifact_kind=ArtifactKind(art["artifact_kind"]),
                external_verifier_id=art.get("external_verifier_id"),
                assurance_status=(
                    AssuranceGateStatus(art["assurance_status"])
                    if art.get("assurance_status") is not None
                    else None
                ),
            )
            for stage_name, art in m7_block["artifacts"].items()
        }

        claimed = EvidenceState(m7_block["claimed_state"])
        gate = M7GovernanceGate()
        decision = gate.evaluate_claim(claimed, artifacts=artifacts)
        assert decision.allowed is True
        assert decision.demoted is False
        assert decision.effective_state is claimed
        assert decision.receipt_digest == m7_block["gate_decision"]["receipt_digest"]

        # Fail-closed: tentativa local de alegar INDEPENDENTLY_REPRODUCED deve ser rebaixada.
        overclaim_gate = M7GovernanceGate()
        overclaim = overclaim_gate.evaluate_claim(
            EvidenceState.INDEPENDENTLY_REPRODUCED,
            artifacts=artifacts,
        )
        assert overclaim.allowed is False
        assert overclaim.demoted is True
        assert overclaim.effective_state is claimed
    finally:
        if inserted_path:
            try:
                sys.path.remove(runtime_dir)
            except ValueError:
                pass
        if not had_arkhe_runtime:
            for mod_name in [
                key
                for key in list(sys.modules.keys())
                if key == "arkhe_runtime" or key.startswith("arkhe_runtime.")
            ]:
                sys.modules.pop(mod_name, None)

    # Caso negativo fail-closed: --strict com --independent-run-json inválido deve falhar.
    with tempfile.TemporaryDirectory() as td:
        bad_run = Path(td) / "bad_independent_run.json"
        bad_run.write_text(
            json.dumps(
                {
                    "external_verifier_id": "ci-independent",
                    "tlc_passed": True,
                    "kani_passed": False,
                    "assurance_status": "VERIFIED_IN_PROTOCOL_SCOPE",
                    "run_digest_sha256": "aa" * 32,
                }
            ),
            encoding="utf-8",
        )
        bad_proc = subprocess.run(
            [
                sys.executable,
                str(script_path),
                "--json",
                "--strict",
                "--independent-run-json",
                str(bad_run),
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_proc.returncode != 0


def test_verify_softspace2_contract_fails_closed_on_tampered_manifest() -> None:
    """Teste adversarial fail-closed (`SS-I18` / `SS-I19`): adulteração sob `manifest_root`
    deve impedir promoção de `m7_governance` para `TESTED`/`VERIFIED` em `--json` e `--strict`.
    """
    import subprocess

    import source_manifest as sm

    script_path = ROOT / "scripts" / "verify_softspace2_contract.py"
    assert script_path.is_file(), "scripts/verify_softspace2_contract.py ausente"

    env = dict(os.environ)
    runtime_dir = str(ROOT / "cognition" / "arkhe-runtime")
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{runtime_dir}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else runtime_dir
    )

    with tempfile.TemporaryDirectory() as td:
        manifest_root = Path(td) / "workspace"
        manifest_root.mkdir(parents=True)
        tracked_file = manifest_root / "tracked.txt"
        tracked_file.write_text("conteudo original\n", encoding="utf-8")

        # Gera MANIFEST.sha256 válido inicialmente e adultera o arquivo rastreado em seguida.
        sm.main(["--root", str(manifest_root), "--write"])
        tracked_file.write_text("conteudo adulterado\n", encoding="utf-8")

        # Confirma que source_manifest.py falha fechado com EXIT=1 no workspace adulterado.
        sm_proc = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts" / "source_manifest.py"),
                "--root",
                str(manifest_root),
                "--emit-metadata",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert sm_proc.returncode == 1

        for extra_flags in (["--json"], ["--json", "--strict"]):
            proc = subprocess.run(
                [
                    sys.executable,
                    str(script_path),
                    *extra_flags,
                    "--manifest-root",
                    str(manifest_root),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode != 0, (
                f"flags={extra_flags} deveria falhar fechado; stdout={proc.stdout!r}"
            )
            bundle = json.loads(proc.stdout)
            sm_block = bundle["source_manifest"]
            assert sm_block["manifest_identity_verified"] is False
            assert sm_block["cli_returncode"] != 0

            m7_block = bundle["m7_governance"]
            assert m7_block["claimed_state"] == "SPECIFIED"
            assert m7_block["effective_state"] == "SPECIFIED"
            assert m7_block["effective_state"] not in {"TESTED", "VERIFIED"}
            assert m7_block["allowed"] is False
            assert m7_block["demoted"] is True
            assert m7_block["artifacts"] == {}
            assert "source_manifest_identity_failed" in m7_block["gate_decision"]["reasons"]


def test_verify_softspace2_contract_registry_section_tamper_vs_unrelated_edit() -> None:
    """Teste adversarial fail-closed (`SS-I18` / `SS-I19`): adulterar seções Softspace² em
    `architecture-registry.toml` deve falhar fechado (`SPECIFIED` / `EXIT=1`), enquanto editar
    uma seção não relacionada (`[single_harness]`) não deve derrubar o gate Softspace².
    """
    import shutil

    script_path = ROOT / "scripts" / "verify_softspace2_contract.py"
    vsc = _load_module("_test_verify_softspace2_contract_registry", script_path)
    assert "architecture-registry.toml" not in vsc.SOFTSPACE2_SCOPED_FILES
    assert len(vsc.SOFTSPACE2_SCOPED_FILES) == 10

    registry_src = (ROOT / "architecture-registry.toml").read_text(encoding="utf-8")
    contract_src = ROOT / "docs" / "contracts" / "SOFTSPACE2-CORE-CONTRACT.md"
    contract_sha256 = _sha256_file(contract_src)

    # Verifica que o repositório real passa na validação estrutural das seções Softspace².
    live_result = vsc._verify_architecture_registry_softspace2_sections(ROOT)
    assert live_result["verified"] is True, live_result
    assert live_result["reserved_modules_valid"] is True
    assert live_result["normative_contract_valid"] is True
    assert live_result["declared_contract_sha256"] == contract_sha256
    assert live_result["actual_contract_sha256"] == contract_sha256
    assert live_result["reasons"] == []

    # Helpers sintéticos válidos para isolar o efeito do gate de registro no M7GovernanceGate.
    vsc._ensure_repo_import_paths(ROOT)
    valid_phase0 = vsc._collect_phase0(ROOT, contract_src)
    valid_formal = vsc._collect_formal_artifacts(ROOT)
    valid_test_suite = {
        "command": "pytest -q cognition/arkhe-runtime/tests/test_softspace2_*.py",
        "files": ["cognition/arkhe-runtime/tests/test_softspace2_phase0_freeze.py"],
        "returncode": 0,
        "passed": True,
        "passed_count": 28,
        "failed_count": 0,
        "skipped_count": 0,
        "errors_count": 0,
    }
    base_sm_section = {
        "command": "python3 scripts/source_manifest.py --scope softspace2 --emit-metadata",
        "manifest_root": ".",
        "manifest_path": "docs/contracts/SOFTSPACE2-MANIFEST.sha256",
        "manifest_identity_verified": True,
        "cli_returncode": 0,
        "cli_error": None,
        "metadata": {
            "algorithm": "ed25519",
            "claimed_pqc": False,
            "manifest_digest_sha256": "aa" * 32,
            "signature_label": "CLASSICAL_ED25519",
        },
        "signature_label_valid": True,
        "is_pqc": False,
        "label_reasons": [],
    }

    with tempfile.TemporaryDirectory() as td:
        tmp_repo = Path(td) / "repo"
        (tmp_repo / "docs" / "contracts").mkdir(parents=True)
        shutil.copy2(contract_src, tmp_repo / "docs" / "contracts" / "SOFTSPACE2-CORE-CONTRACT.md")

        # 1. Editar seção não relacionada ([single_harness]) NÃO derruba o gate Softspace².
        unrelated_registry = registry_src.replace(
            '[single_harness]\nowner_repo = "rafael-arkhe/arkhe-chain"',
            '[single_harness]\n# comentario de outro dominio / loop\nowner_repo = "rafael-arkhe/arkhe-chain"',
            1,
        )
        assert unrelated_registry != registry_src
        (tmp_repo / "architecture-registry.toml").write_text(unrelated_registry, encoding="utf-8")

        unrelated_check = vsc._verify_architecture_registry_softspace2_sections(tmp_repo)
        assert unrelated_check["verified"] is True, unrelated_check
        assert unrelated_check["reasons"] == []

        sm_ok = {**base_sm_section, "architecture_registry": unrelated_check}
        m7_ok, _ = vsc._build_m7_governance(
            phase0=valid_phase0,
            source_manifest_section=sm_ok,
            formal_artifacts=valid_formal,
            test_suite=valid_test_suite,
            independent_run_path=None,
        )
        assert m7_ok["effective_state"] == "VERIFIED"
        assert m7_ok["allowed"] is True
        assert m7_ok["demoted"] is False
        bundle_ok = {
            "phase0": valid_phase0,
            "source_manifest": sm_ok,
            "formal_artifacts": valid_formal,
            "test_suite": valid_test_suite,
            "m7_governance": m7_ok,
        }
        assert vsc._evaluate_exit_code(bundle_ok, strict=True, independent_run_requested=False) == 0

        # 2. Adulterar [normative_contracts.SOFTSPACE2-CORE-CONTRACT].sha256 deve falhar fechado.
        tampered_normative = registry_src.replace(
            f'sha256 = "{contract_sha256}"',
            f'sha256 = "{"0" * 64}"',
            1,
        )
        assert tampered_normative != registry_src
        (tmp_repo / "architecture-registry.toml").write_text(tampered_normative, encoding="utf-8")

        normative_check = vsc._verify_architecture_registry_softspace2_sections(tmp_repo)
        assert normative_check["verified"] is False
        assert normative_check["normative_contract_valid"] is False
        assert any("sha256" in r for r in normative_check["reasons"]), normative_check["reasons"]

        sm_bad_normative = {**base_sm_section, "architecture_registry": normative_check}
        m7_bad_normative, _ = vsc._build_m7_governance(
            phase0=valid_phase0,
            source_manifest_section=sm_bad_normative,
            formal_artifacts=valid_formal,
            test_suite=valid_test_suite,
            independent_run_path=None,
        )
        assert m7_bad_normative["claimed_state"] == "SPECIFIED"
        assert m7_bad_normative["effective_state"] == "SPECIFIED"
        assert m7_bad_normative["allowed"] is False
        assert m7_bad_normative["demoted"] is True
        assert (
            "architecture_registry_softspace2_validation_failed"
            in m7_bad_normative["gate_decision"]["reasons"]
        )
        bundle_bad_normative = {
            "phase0": valid_phase0,
            "source_manifest": sm_bad_normative,
            "formal_artifacts": valid_formal,
            "test_suite": valid_test_suite,
            "m7_governance": m7_bad_normative,
        }
        assert (
            vsc._evaluate_exit_code(
                bundle_bad_normative, strict=True, independent_run_requested=False
            )
            == 1
        )

        # 3. Adulterar [reserved_python_modules.softspace2_core_contract] deve falhar fechado.
        tampered_modules = registry_src.replace('    "softspace2_governance.py",\n', "", 1)
        assert tampered_modules != registry_src
        (tmp_repo / "architecture-registry.toml").write_text(tampered_modules, encoding="utf-8")

        modules_check = vsc._verify_architecture_registry_softspace2_sections(tmp_repo)
        assert modules_check["verified"] is False
        assert modules_check["reserved_modules_valid"] is False
        assert any("softspace2_governance.py" in r for r in modules_check["reasons"]), (
            modules_check["reasons"]
        )

        sm_bad_modules = {**base_sm_section, "architecture_registry": modules_check}
        m7_bad_modules, _ = vsc._build_m7_governance(
            phase0=valid_phase0,
            source_manifest_section=sm_bad_modules,
            formal_artifacts=valid_formal,
            test_suite=valid_test_suite,
            independent_run_path=None,
        )
        assert m7_bad_modules["claimed_state"] == "SPECIFIED"
        assert m7_bad_modules["effective_state"] == "SPECIFIED"
        assert m7_bad_modules["allowed"] is False
        assert m7_bad_modules["demoted"] is True
        bundle_bad_modules = {
            "phase0": valid_phase0,
            "source_manifest": sm_bad_modules,
            "formal_artifacts": valid_formal,
            "test_suite": valid_test_suite,
            "m7_governance": m7_bad_modules,
        }
        assert (
            vsc._evaluate_exit_code(
                bundle_bad_modules, strict=True, independent_run_requested=False
            )
            == 1
        )


def test_verify_softspace2_contract_enforces_minimal_tcb_prerequisites_fail_closed() -> None:
    """Teste consumidor/integração (`SS-I19` Rank 2): garante que o verificador exige
    estritamente o TCB mínimo (`cryptography`, sem `numpy`), falha fechado quando
    `cryptography` está ausente e confirma que a suíte `test_softspace2_*.py` não
    importa `numpy` nem `orchestrator`.
    """
    import ast
    import subprocess
    from unittest import mock

    script_path = ROOT / "scripts" / "verify_softspace2_contract.py"
    vsc = _load_module("_test_verify_softspace2_contract_minimal_tcb_prereq", script_path)

    # 1. Contrato explícito de TCB mínimo (`cryptography`, sem `numpy`) e schema preservado.
    assert hasattr(vsc, "REQUIRED_PYTHON_PREREQUISITES")
    assert vsc.REQUIRED_PYTHON_PREREQUISITES == ("cryptography",)
    assert "numpy" not in vsc.REQUIRED_PYTHON_PREREQUISITES
    assert vsc.__doc__ is not None and "cryptography" in vsc.__doc__
    suite_schema = vsc.CONTRACT_OUTPUT_SCHEMA["sections"]["test_suite"]
    for field in ("required_prerequisites", "missing_prerequisites", "prerequisite_error"):
        assert field in suite_schema, f"campo {field!r} ausente em CONTRACT_OUTPUT_SCHEMA"

    # 2. Preserva o teste de continuidade/retração e confirma ausência de imports de
    # `numpy` ou `orchestrator` em toda a suíte `test_softspace2_*.py`.
    tests_dir = ROOT / "cognition" / "arkhe-runtime" / "tests"
    softspace2_test_files = sorted(tests_dir.glob("test_softspace2_*.py"))
    assert softspace2_test_files, f"nenhum test_softspace2_*.py encontrado em {tests_dir}"

    continuity_test = (tests_dir / "test_softspace2_persistence_continuity.py").read_text(
        encoding="utf-8"
    )
    assert (
        "def test_belief_state_retraction_tombstone_blocks_stale_premise_and_preserves_mmr("
        in continuity_test
    )

    forbidden_imports: list[str] = []
    for test_file in softspace2_test_files:
        tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    parts = alias.name.split(".")
                    if "numpy" in parts or "orchestrator" in parts:
                        forbidden_imports.append(f"{test_file.name}:{node.lineno}:{alias.name}")
            elif isinstance(node, ast.ImportFrom):
                module_parts = (node.module or "").split(".")
                imported_names = [alias.name for alias in node.names]
                if (
                    "numpy" in module_parts
                    or "orchestrator" in module_parts
                    or "numpy" in imported_names
                    or "orchestrator" in imported_names
                ):
                    forbidden_imports.append(
                        f"{test_file.name}:{node.lineno}:{node.module}:{','.join(imported_names)}"
                    )
    assert not forbidden_imports, (
        f"suíte test_softspace2_*.py não deve importar numpy ou orchestrator: {forbidden_imports}"
    )

    # 3. Verificação unitária fail-closed quando `cryptography` está ausente.
    orig_find_spec = vsc.importlib.util.find_spec

    def _find_spec_without_cryptography(name: str, package: str | None = None):
        if name == "cryptography" or name.startswith("cryptography."):
            return None
        return orig_find_spec(name, package)

    with mock.patch.object(
        vsc.importlib.util, "find_spec", side_effect=_find_spec_without_cryptography
    ):
        prereqs = vsc._check_python_prerequisites()
        assert prereqs["satisfied"] is False
        assert prereqs["missing"] == ["cryptography"]
        assert prereqs["error"] is not None and "cryptography" in prereqs["error"]

        suite_missing = vsc._collect_test_suite(ROOT)
        assert suite_missing["passed"] is False
        assert suite_missing["returncode"] == 2
        assert suite_missing["required_prerequisites"] == ["cryptography"]
        assert suite_missing["missing_prerequisites"] == ["cryptography"]
        assert suite_missing["prerequisite_error"] is not None
        assert "cryptography" in suite_missing["prerequisite_error"]

    # Mesmo que `passed` seja forjado como True, `missing_prerequisites` não vazio falha fechado.
    vsc._ensure_repo_import_paths(ROOT)
    contract_src = ROOT / "docs" / "contracts" / "SOFTSPACE2-CORE-CONTRACT.md"
    valid_phase0 = vsc._collect_phase0(ROOT, contract_src)
    valid_formal = vsc._collect_formal_artifacts(ROOT)
    valid_arch = vsc._verify_architecture_registry_softspace2_sections(ROOT)
    valid_sm = {
        "command": "python3 scripts/source_manifest.py --scope softspace2 --emit-metadata",
        "manifest_root": ".",
        "manifest_path": "docs/contracts/SOFTSPACE2-MANIFEST.sha256",
        "manifest_identity_verified": True,
        "cli_returncode": 0,
        "cli_error": None,
        "metadata": {
            "algorithm": "ed25519",
            "claimed_pqc": False,
            "manifest_digest_sha256": "aa" * 32,
            "signature_label": "CLASSICAL_ED25519",
        },
        "signature_label_valid": True,
        "is_pqc": False,
        "label_reasons": [],
        "architecture_registry": valid_arch,
    }
    forged_suite = {
        "command": "pytest -q cognition/arkhe-runtime/tests/test_softspace2_*.py",
        "files": ["cognition/arkhe-runtime/tests/test_softspace2_persistence_continuity.py"],
        "returncode": 0,
        "passed": True,
        "passed_count": 38,
        "failed_count": 0,
        "skipped_count": 0,
        "errors_count": 0,
        "required_prerequisites": ["cryptography"],
        "missing_prerequisites": ["cryptography"],
        "prerequisite_error": "Pré-requisito Python obrigatório ausente para SS-I19: cryptography.",
    }
    m7_blocked, _ = vsc._build_m7_governance(
        phase0=valid_phase0,
        source_manifest_section=valid_sm,
        formal_artifacts=valid_formal,
        test_suite=forged_suite,
        independent_run_path=None,
    )
    assert m7_blocked["effective_state"] != "VERIFIED"
    assert m7_blocked["effective_state"] not in {"TESTED", "VERIFIED", "INDEPENDENTLY_REPRODUCED"}
    forged_bundle = {
        "phase0": valid_phase0,
        "source_manifest": valid_sm,
        "formal_artifacts": valid_formal,
        "test_suite": forged_suite,
        "m7_governance": m7_blocked,
    }
    assert vsc._evaluate_exit_code(forged_bundle, strict=True, independent_run_requested=False) == 1

    # 4. Integração CLI em subprocesso: `--json --strict` sem `cryptography` falha fechado (EXIT=1),
    # emite JSON determinístico com `missing_prerequisites == ["cryptography"]` e diagnóstico em stderr.
    env = dict(os.environ)
    runtime_dir = str(ROOT / "cognition" / "arkhe-runtime")
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{runtime_dir}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else runtime_dir
    )
    blocker_code = (
        "import importlib.util, runpy, sys\n"
        "_orig_find_spec = importlib.util.find_spec\n"
        "def _block_cryptography(name, package=None):\n"
        "    if name == 'cryptography' or name.startswith('cryptography.'):\n"
        "        return None\n"
        "    return _orig_find_spec(name, package)\n"
        "importlib.util.find_spec = _block_cryptography\n"
        "target = sys.argv[1]\n"
        "sys.argv = [target, '--json', '--strict']\n"
        "runpy.run_path(target, run_name='__main__')\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", blocker_code, str(script_path)],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1, f"stderr={proc.stderr!r}\nstdout={proc.stdout!r}"
    assert "cryptography" in proc.stderr
    bundle = json.loads(proc.stdout)
    assert bundle["source_manifest"]["manifest_identity_verified"] is True
    assert bundle["test_suite"]["passed"] is False
    assert bundle["test_suite"]["required_prerequisites"] == ["cryptography"]
    assert bundle["test_suite"]["missing_prerequisites"] == ["cryptography"]
    assert bundle["test_suite"]["prerequisite_error"] is not None
    assert "cryptography" in bundle["test_suite"]["prerequisite_error"]
    assert bundle["m7_governance"]["effective_state"] != "VERIFIED"
    assert bundle["m7_governance"]["effective_state"] not in {
        "TESTED",
        "VERIFIED",
        "INDEPENDENTLY_REPRODUCED",
    }


def test_precommit_config_protects_all_softspace2_scoped_files() -> None:
    """Teste consumidor obrigatório (`SS-I18` / `SS-I19`): verifica que `.pre-commit-config.yaml`
    declara o hook local `softspace2-manifest-sync` e que a regex `files:` cobre 100% dos 10
    arquivos de `SOFTSPACE2_SCOPED_FILES` e `SOFTSPACE2_MANIFEST_REL_PATH`.
    """
    import re

    import source_manifest as sm

    precommit_path = ROOT / ".pre-commit-config.yaml"
    assert precommit_path.is_file(), f".pre-commit-config.yaml ausente: {precommit_path}"

    hook_fields: dict[str, str] | None = None
    hook_indent: int | None = None
    for raw_line in precommit_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if hook_fields is None:
            if stripped == "- id: softspace2-manifest-sync":
                hook_fields = {"id": "softspace2-manifest-sync"}
                hook_indent = indent
            continue
        assert hook_indent is not None
        if indent <= hook_indent:
            break
        key, sep, raw_value = stripped.partition(":")
        if not sep:
            continue
        value = raw_value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        hook_fields[key.strip()] = value

    assert hook_fields is not None, (
        "Hook local `softspace2-manifest-sync` ausente em `.pre-commit-config.yaml`."
    )
    expected_entry = "python3 scripts/source_manifest.py --scope softspace2 --emit-metadata"
    assert hook_fields.get("entry") == expected_entry, (
        f"Entry inesperada no hook `softspace2-manifest-sync`: {hook_fields!r}"
    )
    assert hook_fields.get("language") == "system", (
        f"Hook `softspace2-manifest-sync` deve definir `language: system`: {hook_fields!r}"
    )
    assert hook_fields.get("pass_filenames") == "false", (
        f"Hook `softspace2-manifest-sync` deve definir `pass_filenames: false`: {hook_fields!r}"
    )
    assert "manual" not in hook_fields.get("stages", ""), (
        "Hook `softspace2-manifest-sync` não pode ficar restrito a `stages: [manual]`."
    )

    files_regex = hook_fields.get("files")
    assert files_regex, (
        "Atributo `files:` ausente no hook `softspace2-manifest-sync` em `.pre-commit-config.yaml`."
    )
    compiled = re.compile(files_regex)

    watched_paths = (*sm.SOFTSPACE2_SCOPED_FILES, sm.SOFTSPACE2_MANIFEST_REL_PATH)
    assert len(sm.SOFTSPACE2_SCOPED_FILES) == 10
    uncovered = sorted(path for path in watched_paths if compiled.search(path) is None)
    assert uncovered == [], (
        "O filtro `files:` do hook `softspace2-manifest-sync` em `.pre-commit-config.yaml` "
        f"não cobre todos os caminhos protegidos do escopo Softspace²: {uncovered}"
    )

    for unrelated in ("architecture-registry.toml", "README.md", "scripts/check_architecture.py"):
        assert compiled.search(unrelated) is None, (
            f"O filtro `files:` do hook `softspace2-manifest-sync` não deve casar com `{unrelated}`."
        )


if __name__ == "__main__":
    unittest.main()

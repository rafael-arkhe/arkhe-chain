"""Testes positivos e negativos fail-closed para o repro-bundle da Task #200 (RTX 3090)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BUNDLE_DIR = REPO_ROOT / "docs" / "evidence" / "2026-12-26-ocioso-rtx3090-run-01" / "repro-bundle"
VERIFIER_PATH = BUNDLE_DIR / "verify_bundle.py"

COMMIT_HEX_RE = re.compile(r"^[0-9a-f]{7,40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_CODE_REF_KEYS = frozenset(
    {
        "schema",
        "authority",
        "repository",
        "battery_pr",
        "battery_commit",
        "evidence_pr",
        "evidence_commit",
        "files",
    }
)

spec = importlib.util.spec_from_file_location("verify_bundle", VERIFIER_PATH)
assert spec and spec.loader
vb = importlib.util.module_from_spec(spec)
sys.modules["verify_bundle"] = vb
spec.loader.exec_module(vb)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"chave JSON duplicada em code-ref.json: {key}")
        obj[key] = value
    return obj


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"constante JSON nao finita em code-ref.json: {token}")


def parse_strict_json(raw: str) -> Any:
    """Parsing JSON estrito (F0.1): rejeita chaves duplicadas e NaN/Infinity."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=_reject_non_finite_constant,
    )


def _git_commit_exists(repo_root: Path, commit: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "-e", f"{commit}^{{commit}}"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def _sha256_git_blob(repo_root: Path, commit: str, rel_path: str) -> str:
    """Calcula SHA-256 em streaming O(1) de memoria para um blob historico no Git."""
    exists = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "-e", f"{commit}:{rel_path}"],
        capture_output=True,
        check=False,
    )
    if exists.returncode != 0:
        raise ValueError(f"blob historico ausente em {commit}:{rel_path}")

    proc = subprocess.Popen(
        ["git", "-C", str(repo_root), "show", f"{commit}:{rel_path}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None
    digest = hashlib.sha256()
    try:
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                break
            digest.update(chunk)
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace").strip()
        returncode = proc.wait()
    finally:
        proc.stdout.close()
        proc.stderr.close()

    if returncode != 0:
        raise ValueError(f"falha ao ler blob historico {commit}:{rel_path}: {stderr_out}")
    return digest.hexdigest()


def verify_code_ref_against_git(
    bundle_dir: Path,
    repo_root: Path = REPO_ROOT,
) -> dict[str, object]:
    """Valida code-ref.json (estrutura fechada F0.1 + blobs historicos em battery_commit)."""
    code_ref_path = bundle_dir / "code-ref.json"
    if not code_ref_path.is_file():
        raise ValueError("code-ref.json ausente")

    data = parse_strict_json(code_ref_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("code-ref.json deve ser um objeto JSON")
    if set(data.keys()) != EXPECTED_CODE_REF_KEYS:
        raise ValueError("estrutura fechada invalida em code-ref.json")
    if data.get("schema") != "arkhe-repro-code-ref/v1":
        raise ValueError("schema invalido em code-ref.json")
    if data.get("authority") is not False:
        raise ValueError("code-ref.json deve declarar authority=false")

    battery_commit = data.get("battery_commit")
    if not isinstance(battery_commit, str) or not COMMIT_HEX_RE.match(battery_commit):
        raise ValueError(f"battery_commit invalido em code-ref.json: {battery_commit!r}")

    files = data.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("campo files ausente ou vazio em code-ref.json")

    for rel, expected_sha in files.items():
        if (
            not isinstance(rel, str)
            or not rel
            or rel.startswith("/")
            or "\\" in rel
            or ".." in rel.split("/")
        ):
            raise ValueError(f"caminho relativo invalido em code-ref.json: {rel!r}")
        if not isinstance(expected_sha, str) or not SHA256_HEX_RE.match(expected_sha):
            raise ValueError(f"SHA-256 invalido em code-ref.json para {rel}: {expected_sha!r}")

    git_verified = _git_commit_exists(repo_root, battery_commit)
    if git_verified:
        for rel, expected_sha in files.items():
            actual_sha = _sha256_git_blob(repo_root, battery_commit, rel)
            if actual_sha != expected_sha:
                raise ValueError(
                    f"codigo divergiu de code-ref.json em {rel} no commit {battery_commit}: "
                    f"esperado {expected_sha}, obtido {actual_sha}"
                )

    return {
        "battery_commit": battery_commit,
        "files_checked": len(files),
        "git_verified": git_verified,
    }


def copy_bundle(tmp: str) -> Path:
    dst = Path(tmp) / "repro-bundle"
    shutil.copytree(BUNDLE_DIR, dst)
    return dst


class TestOciosoReproBundle(unittest.TestCase):
    def test_real_bundle_passes_integrity_and_code_ref(self) -> None:
        res = vb.verify_bundle(BUNDLE_DIR, check_repo_files=False)
        self.assertEqual(res["status"], "PASS")
        self.assertGreaterEqual(int(res["manifest_files_checked"]), 11)
        self.assertEqual(
            res["payload_sha256"],
            "4dc62a8c0029ddfed1fb5b514c5c85031c3d069e920addb078a080d9e5876825",
        )
        code_ref = verify_code_ref_against_git(BUNDLE_DIR, REPO_ROOT)
        self.assertEqual(code_ref["battery_commit"], "b6b9a4655")
        self.assertEqual(code_ref["files_checked"], 4)

    def test_negative_detects_code_ref_mismatch_against_battery_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            cr_path = dst / "code-ref.json"
            original_raw = cr_path.read_text(encoding="utf-8")

            with self.subTest("hash adulterado frente ao blob em battery_commit"):
                data = parse_strict_json(original_raw)
                commit = data["battery_commit"]
                if not _git_commit_exists(REPO_ROOT, commit):
                    head_sha = subprocess.check_output(
                        ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
                        text=True,
                    ).strip()
                    data["battery_commit"] = head_sha
                data["files"]["ops/gpu/build_ocioso_agi_battery.py"] = "0" * 64
                cr_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError) as ctx:
                    verify_code_ref_against_git(dst, REPO_ROOT)
                self.assertIn("codigo divergiu de code-ref.json", str(ctx.exception))

            with self.subTest("chave JSON duplicada rejeitada (F0.1)"):
                dup_raw = (
                    '{"schema":"arkhe-repro-code-ref/v1","schema":"arkhe-repro-code-ref/v1"}\n'
                )
                cr_path.write_text(dup_raw, encoding="utf-8")
                with self.assertRaises(ValueError) as ctx:
                    verify_code_ref_against_git(dst, REPO_ROOT)
                self.assertIn("chave JSON duplicada", str(ctx.exception))

            with self.subTest("constante JSON nao finita rejeitada (F0.1)"):
                nan_raw = original_raw.replace('"battery_pr": 2460', '"battery_pr": NaN')
                cr_path.write_text(nan_raw, encoding="utf-8")
                with self.assertRaises(ValueError) as ctx:
                    verify_code_ref_against_git(dst, REPO_ROOT)
                self.assertIn("constante JSON nao finita", str(ctx.exception))

            with self.subTest("formato SHA-256 invalido rejeitado"):
                data = parse_strict_json(original_raw)
                data["files"]["ops/gpu/build_ocioso_agi_battery.py"] = "not-a-sha256"
                cr_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError) as ctx:
                    verify_code_ref_against_git(dst, REPO_ROOT)
                self.assertIn("SHA-256 invalido", str(ctx.exception))

    def test_negative_detects_tampered_original_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            mp = dst / "original" / "metrics.json"
            data = json.loads(mp.read_text(encoding="utf-8"))
            data["elapsed_seconds"] = 0.001
            mp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                vb.verify_bundle(dst, check_repo_files=False)
            self.assertIn("divergencia SHA-256", str(ctx.exception))

    def test_negative_detects_payload_sha256_mismatch_even_if_manifest_updated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            mp = dst / "original" / "metrics.json"
            data = json.loads(mp.read_text(encoding="utf-8"))
            data["elapsed_seconds"] = 0.001
            mp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
            # Re-hash manifest to simulate attacker rewriting MANIFEST.sha256
            lines = ["# MANIFEST"]
            for p in sorted(dst.rglob("*")):
                if p.is_file() and p.name != "MANIFEST.sha256":
                    lines.append(
                        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(dst).as_posix()}"
                    )
            (dst / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                vb.verify_bundle(dst, check_repo_files=False)
            self.assertIn("payload_sha256 divergente", str(ctx.exception))

    def test_negative_detects_secret_leak(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            lp = dst / "runs" / "task-200-combined.log"
            lp.write_text(
                lp.read_text(encoding="utf-8") + "\nleak=oc_fake_secret_999999\n", encoding="utf-8"
            )
            lines = ["# MANIFEST"]
            for p in sorted(dst.rglob("*")):
                if p.is_file() and p.name != "MANIFEST.sha256":
                    lines.append(
                        f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(dst).as_posix()}"
                    )
            (dst / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                vb.verify_bundle(dst, check_repo_files=False)
            self.assertIn("segredo detectado", str(ctx.exception))

    def test_negative_rejects_missing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dst = copy_bundle(tmp)
            (dst / "MANIFEST.sha256").unlink()
            with self.assertRaises(ValueError):
                vb.verify_bundle(dst, check_repo_files=False)


if __name__ == "__main__":
    unittest.main()

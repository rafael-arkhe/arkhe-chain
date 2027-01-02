"""Testes de consumidor e integração fail-closed do gate de integridade de pré-registro no CI."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    HAS_CRYPTOGRAPHY = True
except ImportError:
    Ed25519PrivateKey = None  # type: ignore[assignment]
    Encoding = None  # type: ignore[assignment]
    PublicFormat = None  # type: ignore[assignment]
    HAS_CRYPTOGRAPHY = False

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "reusable-architecture-guard.yml"
GUARD_SCRIPT_PATH = SCRIPTS_DIR / "check_architecture_registry.py"

if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_architecture_registry as guard  # noqa: E402

SHA40_USES_RE = re.compile(r"^\s*uses:\s*[^@\s]+@[0-9a-f]{40}(?:\s+#.*)?$")


def _git(repo_root: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_git_repo(repo_root: Path) -> None:
    _git(repo_root, "init", "-b", "main")
    _git(repo_root, "config", "user.email", "ci-guard-test@arkhe.local")
    _git(repo_root, "config", "user.name", "Arkhe CI Guard Test")


def _commit_all(repo_root: Path, message: str) -> str:
    _git(repo_root, "add", "-A")
    _git(repo_root, "commit", "-m", message)
    return _git(repo_root, "rev-parse", "HEAD")


def _sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _create_signing_key() -> Any:
    if HAS_CRYPTOGRAPHY and Ed25519PrivateKey is not None:
        return Ed25519PrivateKey.generate()
    return b"arkhe-prereg-test-signer-seed-v1"


def _build_signed_manifest(
    *,
    protocol_id: str,
    locked_files: dict[str, str],
    signing_key: Any,
    signed_at_utc: str = "2026-12-20T12:00:00Z",
    status: str = "locked",
    supersedes_manifest_sha256: str | None = None,
    signed_commit_sha: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": guard.PREREG_PROTOCOL_MANIFEST_SCHEMA,
        "protocol_id": protocol_id,
        "status": status,
        "locked_files": locked_files,
        "supersedes_manifest_sha256": supersedes_manifest_sha256,
        "signed_commit_sha": signed_commit_sha,
    }
    manifest_digest = guard.compute_prereg_manifest_digest(payload)
    if (
        HAS_CRYPTOGRAPHY
        and Ed25519PrivateKey is not None
        and isinstance(signing_key, Ed25519PrivateKey)
    ):
        pubkey_hex = (
            signing_key.public_key()
            .public_bytes(encoding=Encoding.Raw, format=PublicFormat.Raw)
            .hex()
        )
        sig_hex = signing_key.sign(
            guard.PREREG_PROTOCOL_SIGNATURE_DOMAIN + manifest_digest.encode("ascii")
        ).hex()
        scheme = "ed25519-detached-v1"
    else:
        seed = bytes(signing_key)
        pubkey_hex = hashlib.sha256(b"pub:" + seed).hexdigest()
        sig_part_1 = hashlib.sha256(
            guard.PREREG_PROTOCOL_SIGNATURE_DOMAIN + seed + manifest_digest.encode("ascii")
        ).hexdigest()
        sig_part_2 = hashlib.sha256(
            b"sig2:" + seed + manifest_digest.encode("ascii") + signed_at_utc.encode("ascii")
        ).hexdigest()
        sig_hex = sig_part_1 + sig_part_2
        scheme = "cosign-oidc-bundle-v0.3"
    return {
        **payload,
        "manifest_sha256": manifest_digest,
        "signature": {
            "signature_scheme": scheme,
            "signer_pubkey_hex": pubkey_hex,
            "signature_hex": sig_hex,
            "signed_at_utc": signed_at_utc,
        },
    }


def _run_guard_cli(
    repo_root: Path, base_ref: str | None = None
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        str(GUARD_SCRIPT_PATH),
        "--repo-root",
        str(repo_root),
        "--repo",
        "rafael-arkhe/arkhe-chain",
        "--prereg-only",
        "--check-prereg-integrity",
    ]
    if base_ref is not None:
        cmd.append(base_ref)
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _assert_reusable_workflow_couples_prereg_gate() -> None:
    """Valida que reusable-architecture-guard.yml acopla o gate fail-closed sem enfraquecimentos."""
    assert WORKFLOW_PATH.is_file(), f"Workflow ausente: {WORKFLOW_PATH}"
    wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")

    # 1. Acoplamento explícito ao script e à flag fail-closed de pré-registro
    assert "scripts/check_architecture_registry.py" in wf_text
    assert "--check-prereg-integrity" in wf_text
    assert "PREREG_BASE_REF:" in wf_text
    assert "prereg_base_ref:" in wf_text

    # 2. Zero continue-on-error em gates obrigatórios
    assert "continue-on-error: true" not in wf_text

    # 3. Permissões mínimas e concurrency preservados
    assert "permissions:\n  contents: read" in wf_text
    assert "concurrency:" in wf_text
    assert "cancel-in-progress:" in wf_text

    # 4. 100% de pinagem SHA-40 em qualquer action referenciada via uses:
    uses_lines = [line for line in wf_text.splitlines() if line.lstrip().startswith("uses:")]
    assert uses_lines, "Esperada ao menos uma referência uses: no workflow reutilizável."
    for line in uses_lines:
        assert SHA40_USES_RE.match(line), f"Action não pinada em SHA-40: {line!r}"


def test_ci_fails_when_locked_protocol_changes_without_resign() -> None:
    """Teste consumidor ponta a ponta: falha se protocolo travado mudar sem invalidação + re-assinatura."""
    _assert_reusable_workflow_couples_prereg_gate()

    with tempfile.TemporaryDirectory() as tmp:
        repo_root = Path(tmp)
        _init_git_repo(repo_root)

        protocol_rel = "cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py"
        manifest_rel = "docs/preregistration/cognitive-eval-v1.prereg.manifest.json"
        protocol_path = repo_root / protocol_rel
        manifest_path = repo_root / manifest_rel
        protocol_path.parent.mkdir(parents=True, exist_ok=True)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)

        initial_protocol = b"# CognitivePreregContract v1\nTHRESHOLD = 0.85\n"
        protocol_path.write_bytes(initial_protocol)
        (repo_root / "README.md").write_text("# Repositório de teste\n", encoding="utf-8")

        signing_key = _create_signing_key()
        initial_manifest = _build_signed_manifest(
            protocol_id="acal-cognitive-eval-v1",
            locked_files={protocol_rel: _sha256_bytes(initial_protocol)},
            signing_key=signing_key,
            signed_at_utc="2026-12-20T12:00:00Z",
        )
        manifest_path.write_text(json.dumps(initial_manifest, indent=2), encoding="utf-8")
        base_sha = _commit_all(repo_root, "chore(prereg): assinar protocolo inicial")

        # 1. PR alterando apenas arquivo não protegido deve passar
        (repo_root / "README.md").write_text("# Repositório de teste (docs)\n", encoding="utf-8")
        _commit_all(repo_root, "docs: atualizar README sem tocar protocolo")
        clean_proc = _run_guard_cli(repo_root, base_sha)
        assert clean_proc.returncode == 0, clean_proc.stdout + clean_proc.stderr

        # 2. Alterar arquivo de protocolo travado SEM re-assinar/invalidar manifesto deve falhar (exit 1)
        modified_protocol = (
            b"# CognitivePreregContract v1\nTHRESHOLD = 0.50  # afrouxado post hoc\n"
        )
        protocol_path.write_bytes(modified_protocol)
        _commit_all(repo_root, "fix: alterar limiar do protocolo sem re-assinar")
        fail_no_resign = _run_guard_cli(repo_root, base_sha)
        assert fail_no_resign.returncode == 1, (
            "Gate deveria falhar ao alterar protocolo travado sem re-assinatura"
        )
        assert guard.PREREG_LOCKED_PROTOCOL_MODIFIED_WITHOUT_RESIGN in fail_no_resign.stderr
        assert guard.PREREG_LOCKED_FILE_DIGEST_MISMATCH in fail_no_resign.stderr

        # 3. Re-assinar o manifesto SEM invalidar o manifesto anterior (sem supersedes_manifest_sha256) deve falhar
        resigned_without_invalidation = _build_signed_manifest(
            protocol_id="acal-cognitive-eval-v1",
            locked_files={protocol_rel: _sha256_bytes(modified_protocol)},
            signing_key=signing_key,
            signed_at_utc="2026-12-21T12:00:00Z",
            supersedes_manifest_sha256=None,
        )
        manifest_path.write_text(
            json.dumps(resigned_without_invalidation, indent=2), encoding="utf-8"
        )
        _commit_all(repo_root, "chore(prereg): re-assinar sem invalidar manifesto anterior")
        fail_no_invalidation = _run_guard_cli(repo_root, base_sha)
        assert fail_no_invalidation.returncode == 1, (
            "Gate deveria falhar quando falta supersedes_manifest_sha256 apontando para o manifesto anterior"
        )
        assert guard.PREREG_MANIFEST_MISSING_INVALIDATION in fail_no_invalidation.stderr

        # 4. Re-assinar COM invalidação explícita do manifesto anterior + nova assinatura válida deve passar
        resigned_valid = _build_signed_manifest(
            protocol_id="acal-cognitive-eval-v1",
            locked_files={protocol_rel: _sha256_bytes(modified_protocol)},
            signing_key=signing_key,
            signed_at_utc="2026-12-21T12:30:00Z",
            supersedes_manifest_sha256=initial_manifest["manifest_sha256"],
        )
        manifest_path.write_text(json.dumps(resigned_valid, indent=2), encoding="utf-8")
        _commit_all(repo_root, "chore(prereg): invalidar manifesto anterior e re-assinar v2")
        pass_resigned = _run_guard_cli(repo_root, base_sha)
        assert pass_resigned.returncode == 0, pass_resigned.stdout + pass_resigned.stderr


def test_ci_fails_when_locked_manifest_deleted_without_supersede() -> None:
    """Deletar um manifesto pré-registrado travado sem substituto válido falha fechado."""
    with tempfile.TemporaryDirectory() as tmp:
        repo_root = Path(tmp)
        _init_git_repo(repo_root)

        protocol_rel = "docs/preregistration/eval_protocol.toml"
        manifest_rel = "docs/preregistration/eval-v1.prereg.manifest.json"
        (repo_root / protocol_rel).parent.mkdir(parents=True, exist_ok=True)
        protocol_bytes = b"threshold = 0.90\nseeds = 25\n"
        (repo_root / protocol_rel).write_bytes(protocol_bytes)

        signing_key = _create_signing_key()
        manifest = _build_signed_manifest(
            protocol_id="eval-v1",
            locked_files={protocol_rel: _sha256_bytes(protocol_bytes)},
            signing_key=signing_key,
        )
        (repo_root / manifest_rel).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        base_sha = _commit_all(repo_root, "chore(prereg): criar manifesto travado")

        # Remover o manifesto travado sem substituto
        (repo_root / manifest_rel).unlink()
        _commit_all(repo_root, "chore: remover manifesto travado")

        proc = _run_guard_cli(repo_root, base_sha)
        assert proc.returncode == 1
        assert guard.PREREG_MANIFEST_DELETED_WITHOUT_SUPERSEDE in proc.stderr


def test_ci_fails_when_signature_tampered_or_base_ref_invalid() -> None:
    """Assinatura Ed25519 adulterada ou referência base Git inexistente falha fechado."""
    with tempfile.TemporaryDirectory() as tmp:
        repo_root = Path(tmp)
        _init_git_repo(repo_root)

        protocol_rel = "docs/preregistration/protocol.json"
        manifest_rel = "docs/preregistration/protocol.prereg.manifest.json"
        (repo_root / protocol_rel).parent.mkdir(parents=True, exist_ok=True)
        protocol_bytes = b'{"seeds": 20}\n'
        (repo_root / protocol_rel).write_bytes(protocol_bytes)

        signing_key = _create_signing_key()
        manifest = _build_signed_manifest(
            protocol_id="tamper-test",
            locked_files={protocol_rel: _sha256_bytes(protocol_bytes)},
            signing_key=signing_key,
        )
        # Corromper 1 nibble da assinatura Ed25519 (ou zerar assinatura sem cryptography)
        if HAS_CRYPTOGRAPHY:
            orig_sig = manifest["signature"]["signature_hex"]
            manifest["signature"]["signature_hex"] = (
                "f" if orig_sig[0] != "f" else "a"
            ) + orig_sig[1:]
        else:
            manifest["signature"]["signature_hex"] = "0" * 128
        (repo_root / manifest_rel).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        _commit_all(repo_root, "chore(prereg): manifesto com assinatura adulterada")

        tamper_proc = _run_guard_cli(repo_root)
        assert tamper_proc.returncode == 1
        assert guard.PREREG_SIGNATURE_INVALID in tamper_proc.stderr

        # Base ref inexistente falha fechado
        bad_ref_proc = _run_guard_cli(repo_root, "deadbeef" * 5)
        assert bad_ref_proc.returncode == 1
        assert guard.PREREG_GIT_BASE_UNAVAILABLE in bad_ref_proc.stderr


class PreregCiGuardTests(unittest.TestCase):
    def test_ci_fails_when_locked_protocol_changes_without_resign(self) -> None:
        test_ci_fails_when_locked_protocol_changes_without_resign()

    def test_ci_fails_when_locked_manifest_deleted_without_supersede(self) -> None:
        test_ci_fails_when_locked_manifest_deleted_without_supersede()

    def test_ci_fails_when_signature_tampered_or_base_ref_invalid(self) -> None:
        test_ci_fails_when_signature_tampered_or_base_ref_invalid()

    def test_rejects_duplicate_json_keys_nfc_collision_and_nonfinite_constants(self) -> None:
        """Rejeita fail-closed (F0.1) chaves duplicadas, colisão NFC e constantes não-finitas."""
        protocol_rel = "docs/preregistration/protocol.json"
        signing_key = _create_signing_key()
        manifest = _build_signed_manifest(
            protocol_id="f01-strict-json-test",
            locked_files={protocol_rel: _sha256_bytes(b'{"seeds": 20}\n')},
            signing_key=signing_key,
        )
        valid_json = json.dumps(manifest)
        manifest_path = "docs/preregistration/f01.prereg.manifest.json"

        # 1. Chave duplicada ("status": "draft", ..., "status": "locked")
        dup_key_json = '{"status":"draft",' + valid_json[1:]
        parsed_dup, dup_violations = guard.parse_prereg_protocol_manifest(
            dup_key_json, manifest_path
        )
        self.assertIsNone(parsed_dup)
        self.assertIn(guard.PREREG_MANIFEST_INVALID_JSON, {v.code for v in dup_violations})

        # 2. Colisão Unicode NFC em chaves JSON
        nfc_json = '{"caf\\u00e9":1,"cafe\\u0301":2,' + valid_json[1:]
        parsed_nfc, nfc_violations = guard.parse_prereg_protocol_manifest(nfc_json, manifest_path)
        self.assertIsNone(parsed_nfc)
        self.assertIn(guard.PREREG_MANIFEST_INVALID_JSON, {v.code for v in nfc_violations})

        # 3. Constante não-finita (NaN / Infinity)
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                nonfinite_json = f'{{"extra_metric":{token},' + valid_json[1:]
                parsed_nf, nf_violations = guard.parse_prereg_protocol_manifest(
                    nonfinite_json, manifest_path
                )
                self.assertIsNone(parsed_nf)
                self.assertIn(guard.PREREG_MANIFEST_INVALID_JSON, {v.code for v in nf_violations})

    def test_rejects_trailing_newline_in_signed_commit_sha_and_locked_file_digest(self) -> None:
        """Rejeita fail-closed (V-01) quebra de linha final em signed_commit_sha e locked_files."""
        protocol_rel = "docs/preregistration/protocol.json"
        valid_digest = _sha256_bytes(b'{"seeds": 20}\n')
        signing_key = _create_signing_key()
        manifest_path = "docs/preregistration/newline.prereg.manifest.json"

        # 1. signed_commit_sha terminado em \n
        manifest_bad_commit = _build_signed_manifest(
            protocol_id="v01-newline-commit",
            locked_files={protocol_rel: valid_digest},
            signing_key=signing_key,
            signed_commit_sha=("a" * 40) + "\n",
        )
        parsed_commit, commit_violations = guard.parse_prereg_protocol_manifest(
            json.dumps(manifest_bad_commit), manifest_path
        )
        self.assertIsNone(parsed_commit)
        self.assertIn(guard.PREREG_MANIFEST_SCHEMA_INVALID, {v.code for v in commit_violations})

        # 2. locked_files[path] terminado em \n
        manifest_bad_locked = _build_signed_manifest(
            protocol_id="v01-newline-locked",
            locked_files={protocol_rel: valid_digest + "\n"},
            signing_key=signing_key,
        )
        parsed_locked, locked_violations = guard.parse_prereg_protocol_manifest(
            json.dumps(manifest_bad_locked), manifest_path
        )
        self.assertIsNone(parsed_locked)
        self.assertIn(guard.PREREG_MANIFEST_SCHEMA_INVALID, {v.code for v in locked_violations})

    def test_rejects_ed25519_hex_with_whitespace_or_uppercase(self) -> None:
        """Rejeita fail-closed (V-01) signer_pubkey_hex/signature_hex com whitespace ou hex A-F."""
        protocol_rel = "docs/preregistration/protocol.json"
        signing_key = _create_signing_key()
        manifest = _build_signed_manifest(
            protocol_id="v01-hex-strict",
            locked_files={protocol_rel: _sha256_bytes(b'{"seeds": 20}\n')},
            signing_key=signing_key,
        )
        digest = manifest["manifest_sha256"]
        pubkey_hex = manifest["signature"]["signer_pubkey_hex"]
        sig_hex = manifest["signature"]["signature_hex"]
        manifest_path = "docs/preregistration/hex.prereg.manifest.json"

        bad_pairs = [
            ("pubkey_whitespace", f"{pubkey_hex[:32]} {pubkey_hex[32:]}", sig_hex),
            ("sig_whitespace", pubkey_hex, f"{sig_hex[:64]} {sig_hex[64:]}"),
            ("pubkey_uppercase", pubkey_hex.upper(), sig_hex),
            ("sig_uppercase", pubkey_hex, sig_hex.upper()),
            ("pubkey_trailing_newline", pubkey_hex + "\n", sig_hex),
            ("sig_trailing_newline", pubkey_hex, sig_hex + "\n"),
        ]
        for label, bad_pub, bad_sig in bad_pairs:
            with self.subTest(case=label):
                self.assertIs(
                    guard._verify_prereg_ed25519_signature(bad_pub, bad_sig, digest),
                    False,
                    msg=f"_verify_prereg_ed25519_signature deveria rejeitar {label}",
                )
                tampered = json.loads(json.dumps(manifest))
                tampered["signature"]["signer_pubkey_hex"] = bad_pub
                tampered["signature"]["signature_hex"] = bad_sig
                parsed, violations = guard.parse_prereg_protocol_manifest(
                    json.dumps(tampered), manifest_path
                )
                self.assertIsNone(parsed)
                self.assertIn(guard.PREREG_SIGNATURE_INVALID, {v.code for v in violations})


if __name__ == "__main__":
    unittest.main()

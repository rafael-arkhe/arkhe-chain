"""Suíte de testes consumidores (fail-first e fail-closed) do verificador O-05.

Valida:
1. Execução real em subprocesso isolado com ``PYTHONPATH`` limpo (sem ``cognition`` nem
   ``arkhe-runtime``) comprovando que o verificador standalone valida um bundle assinado
   e que nenhum módulo de modelo/runtime é importado (``sys.modules`` inspecionado);
2. Reprodução determinística de digest RFC 8785 (JCS), checksums de artefatos em disco
   e veredictos;
3. Comportamento *fail-closed* (``VERIFICATION_FAILED`` e exit code != 0 na CLI) para:
   - payload adulterado;
   - artefato adulterado em disco;
   - assinatura inválida;
   - chave pública errada ou ausente;
   - violação ``V-02`` (``verifier_id == producer_id`` ou vazio);
   - campos extras em qualquer nível do esquema fechado;
   - ``NaN`` / ``Infinity`` / ``-Infinity`` e chaves JSON duplicadas;
   - veredicto adulterado e caminho de artefato inseguro (path traversal);
4. Ausência total de nós ``assert`` em código produtivo (compatibilidade integral com
   ``python3 -O``).
"""

from __future__ import annotations

import ast
import base64
import copy
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from usf_mvp.external_reproduction_o05 import (
    ALLOWED_REPORT_KEYS,
    FORBIDDEN_RUNTIME_MODULE_PREFIXES,
    O05_REPORT_SCHEMA_VERSION,
    ExternalReproductionError,
    O05FailureCode,
    PublishedArtifactRecord,
    VerdictOutcome,
    VerificationStatus,
    build_signed_reproduction_bundle,
    canonical_jcs_digest,
    is_strict_lower_hex,
    is_strict_sha256_digest,
    strict_json_loads,
    verify_reproduction_bundle,
)

VERIFIER_SCRIPT = Path(__file__).resolve().parent.parent / "external_reproduction_o05.py"


def _generate_ed25519_keypair() -> tuple[bytes, bytes, str]:
    """Gera par Ed25519 para testes: (private_raw_32b, public_raw_32b, public_pem)."""
    private_key = Ed25519PrivateKey.generate()
    private_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key = private_key.public_key()
    public_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private_raw, public_raw, public_pem


def _make_signed_fixture(
    tmp_path: Path,
    *,
    producer_id: str = "produtor-arkhe-alpha",
) -> tuple[dict[str, Any], bytes, str, Path]:
    """Cria diretório de artefatos reais + bundle JSON assinado em Ed25519."""
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    artifact_a_path = artifacts_dir / "metrics" / "eval_summary.json"
    artifact_a_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_a_bytes = b'{"accuracy":0.97,"seed":42}\n'
    artifact_a_path.write_bytes(artifact_a_bytes)

    artifact_b_path = artifacts_dir / "traces" / "receipt.bin"
    artifact_b_path.parent.mkdir(parents=True, exist_ok=True)
    artifact_b_bytes = b"ARKHE-RECEIPT-V1:deterministic-trace-001"
    artifact_b_path.write_bytes(artifact_b_bytes)

    artifacts = (
        PublishedArtifactRecord(
            artifact_id="art-eval-summary",
            relative_path="metrics/eval_summary.json",
            sha256=hashlib.sha256(artifact_a_bytes).hexdigest(),
            size_bytes=len(artifact_a_bytes),
        ),
        PublishedArtifactRecord(
            artifact_id="art-receipt-bin",
            relative_path="traces/receipt.bin",
            sha256=hashlib.sha256(artifact_b_bytes).hexdigest(),
            size_bytes=len(artifact_b_bytes),
        ),
    )

    private_raw, public_raw, public_pem = _generate_ed25519_keypair()
    bundle = build_signed_reproduction_bundle(
        bundle_id="bundle-o05-2026-001",
        producer_id=producer_id,
        created_at_utc="2026-12-28T12:00:00Z",
        artifacts=artifacts,
        verdicts=(
            ("claim-o05-eval", VerdictOutcome.PASS, ("art-eval-summary",)),
            (
                "claim-o05-trace",
                VerdictOutcome.PASS,
                ("art-eval-summary", "art-receipt-bin"),
            ),
        ),
        private_key_bytes=private_raw,
        producer_public_key_id="ed25519:produtor-alpha-k1",
    )
    return bundle, public_raw, public_pem, artifacts_dir


def _isolated_env() -> dict[str, str]:
    """Retorna ambiente limpo sem PYTHONPATH nem caminhos de cognition/arkhe-runtime."""
    clean_env: dict[str, str] = {}
    for key in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "SYSTEMROOT"):
        if key in os.environ:
            clean_env[key] = os.environ[key]
    clean_env["PYTHONPATH"] = ""
    clean_env["PYTHONDONTWRITEBYTECODE"] = "1"
    return clean_env


def test_standalone_isolated_subprocess_verifies_bundle_without_runtime_imports(
    tmp_path: Path,
) -> None:
    """Subprocesso isolado valida bundle assinado e comprova zero imports de modelo/runtime."""
    bundle, _public_raw, public_pem, artifacts_dir = _make_signed_fixture(tmp_path)
    bundle_path = tmp_path / "published_bundle.json"
    pubkey_path = tmp_path / "producer.pub.pem"
    bundle_path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
    pubkey_path.write_text(public_pem, encoding="utf-8")

    # 1. Execução CLI direta standalone com PYTHONPATH limpo e modo -O (sem assert)
    cli_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            str(VERIFIER_SCRIPT),
            "--bundle",
            str(bundle_path),
            "--public-key",
            str(pubkey_path),
            "--verifier-id",
            "verificador-externo-independente-01",
            "--artifacts-dir",
            str(artifacts_dir),
        ],
        cwd=str(tmp_path),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode == 0, (
        f"CLI falhou: stdout={cli_proc.stdout} stderr={cli_proc.stderr}"
    )
    cli_report = strict_json_loads(cli_proc.stdout)
    assert set(cli_report.keys()) == ALLOWED_REPORT_KEYS
    assert cli_report["schema_version"] == O05_REPORT_SCHEMA_VERSION
    assert cli_report["status"] == VerificationStatus.VERIFIED.value
    assert cli_report["failure_code"] is None
    assert cli_report["producer_id"] == "produtor-arkhe-alpha"
    assert cli_report["verifier_id"] == "verificador-externo-independente-01"
    assert cli_report["verified_artifacts_count"] == 2
    assert cli_report["verified_verdicts_count"] == 2
    assert cli_report["disk_artifacts_checked"] is True
    assert cli_report["payload_jcs_digest"] == bundle["payload_jcs_digest"]

    # 2. Inspeção direta de sys.modules em subprocesso isolado sem usf_mvp nem arkhe_runtime
    probe_code = (
        "import importlib.util, json, sys\n"
        f"spec = importlib.util.spec_from_file_location('o05_standalone', {str(VERIFIER_SCRIPT)!r})\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "sys.modules['o05_standalone'] = mod\n"
        "spec.loader.exec_module(mod)\n"
        "report = mod.verify_reproduction_bundle_file(\n"
        f"    {str(bundle_path)!r},\n"
        f"    public_key_path_or_value={str(pubkey_path)!r},\n"
        "    verifier_id='verificador-externo-sysmodules',\n"
        f"    artifacts_dir={str(artifacts_dir)!r},\n"
        ")\n"
        "print(json.dumps({'status': report.status.value, 'modules': sorted(sys.modules.keys())}))\n"
    )
    probe_proc = subprocess.run(
        [sys.executable, "-O", "-c", probe_code],
        cwd=str(tmp_path),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert probe_proc.returncode == 0, f"Probe falhou: {probe_proc.stderr}"
    probe_out = json.loads(probe_proc.stdout)
    assert probe_out["status"] == VerificationStatus.VERIFIED.value

    loaded_modules = probe_out["modules"]
    forbidden_prefixes = (*FORBIDDEN_RUNTIME_MODULE_PREFIXES, "usf_mvp")
    leaked = [
        mod_name
        for mod_name in loaded_modules
        if any(
            mod_name == prefix or mod_name.startswith(f"{prefix}.") for prefix in forbidden_prefixes
        )
    ]
    assert leaked == [], f"Módulos de runtime/modelo importados indevidamente: {leaked}"


def test_deterministic_jcs_digest_and_verification_without_artifacts_dir(tmp_path: Path) -> None:
    """Verifica determinismo JCS (ordem de chaves) e verificação sem artifacts_dir."""
    assert canonical_jcs_digest({"z": 1, "a": [2, 3]}) == canonical_jcs_digest(
        {"a": [2, 3], "z": 1}
    )

    bundle, public_raw, _public_pem, _artifacts_dir = _make_signed_fixture(tmp_path)
    # Reordena chaves do JSON publicado e verifica com chave pública em hex
    reordered_raw = json.dumps(bundle, sort_keys=False)
    report = verify_reproduction_bundle(
        reordered_raw,
        public_key=public_raw.hex(),
        verifier_id="verificador-terceiro-02",
    )
    assert report.status == VerificationStatus.VERIFIED
    assert report.failure_code is None
    assert report.disk_artifacts_checked is False
    assert report.verified_artifacts_count == 2
    assert report.verified_verdicts_count == 2


def test_tampered_payload_fails_closed(tmp_path: Path) -> None:
    """Qualquer adulteração no payload após assinatura falha fechado."""
    bundle, _public_raw, public_pem, artifacts_dir = _make_signed_fixture(tmp_path)
    tampered = copy.deepcopy(bundle)
    tampered["payload"]["created_at_utc"] = "2026-12-28T12:00:01Z"

    report = verify_reproduction_bundle(
        tampered,
        public_key=public_pem,
        verifier_id="verificador-externo-03",
        artifacts_dir=artifacts_dir,
    )
    assert report.status == VerificationStatus.VERIFICATION_FAILED
    assert report.failure_code == O05FailureCode.PAYLOAD_DIGEST_MISMATCH.value

    # Também falha na assinatura mesmo se o atacante recalcular payload_jcs_digest
    tampered["payload_jcs_digest"] = canonical_jcs_digest(tampered["payload"])
    report_sig = verify_reproduction_bundle(
        tampered,
        public_key=public_pem,
        verifier_id="verificador-externo-03",
        artifacts_dir=artifacts_dir,
    )
    assert report_sig.status == VerificationStatus.VERIFICATION_FAILED
    assert report_sig.failure_code == O05FailureCode.SIGNATURE_INVALID.value


def test_tampered_artifact_on_disk_fails_closed_and_cli_nonzero(tmp_path: Path) -> None:
    """Adulteração de arquivo no diretório de artefatos falha fechado na API e na CLI."""
    bundle, _public_raw, public_pem, artifacts_dir = _make_signed_fixture(tmp_path)
    (artifacts_dir / "metrics" / "eval_summary.json").write_bytes(b'{"accuracy":0.10}\n')

    report = verify_reproduction_bundle(
        bundle,
        public_key=public_pem,
        verifier_id="verificador-externo-04",
        artifacts_dir=artifacts_dir,
    )
    assert report.status == VerificationStatus.VERIFICATION_FAILED
    assert report.failure_code == O05FailureCode.ARTIFACT_INTEGRITY_FAILURE.value

    bundle_path = tmp_path / "bundle.json"
    pubkey_path = tmp_path / "producer.pub"
    bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
    pubkey_path.write_text(public_pem, encoding="utf-8")

    cli_proc = subprocess.run(
        [
            sys.executable,
            str(VERIFIER_SCRIPT),
            "--bundle",
            str(bundle_path),
            "--public-key",
            str(pubkey_path),
            "--verifier-id",
            "verificador-externo-04",
            "--artifacts-dir",
            str(artifacts_dir),
        ],
        cwd=str(tmp_path),
        env=_isolated_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli_proc.returncode != 0
    cli_report = strict_json_loads(cli_proc.stdout)
    assert cli_report["status"] == VerificationStatus.VERIFICATION_FAILED.value
    assert cli_report["failure_code"] == O05FailureCode.ARTIFACT_INTEGRITY_FAILURE.value


def test_invalid_signature_fails_closed(tmp_path: Path) -> None:
    """Assinatura corrompida (bit flip) falha fechado com SIGNATURE_INVALID."""
    bundle, _public_raw, public_pem, _artifacts_dir = _make_signed_fixture(tmp_path)
    tampered = copy.deepcopy(bundle)
    sig_bytes = bytearray(base64.b64decode(tampered["signature_b64"]))
    sig_bytes[0] ^= 0xFF
    tampered["signature_b64"] = base64.b64encode(bytes(sig_bytes)).decode("ascii")

    report = verify_reproduction_bundle(
        tampered,
        public_key=public_pem,
        verifier_id="verificador-externo-05",
    )
    assert report.status == VerificationStatus.VERIFICATION_FAILED
    assert report.failure_code == O05FailureCode.SIGNATURE_INVALID.value


def test_wrong_or_missing_public_key_fails_closed(tmp_path: Path) -> None:
    """Chave pública trocada ou ausente/vazia falha fechado."""
    bundle, _public_raw, _public_pem, _artifacts_dir = _make_signed_fixture(tmp_path)
    _other_priv, _other_pub_raw, other_pub_pem = _generate_ed25519_keypair()

    report_wrong = verify_reproduction_bundle(
        bundle,
        public_key=other_pub_pem,
        verifier_id="verificador-externo-06",
    )
    assert report_wrong.status == VerificationStatus.VERIFICATION_FAILED
    assert report_wrong.failure_code == O05FailureCode.SIGNATURE_INVALID.value

    report_missing = verify_reproduction_bundle(
        bundle,
        public_key="   ",
        verifier_id="verificador-externo-06",
    )
    assert report_missing.status == VerificationStatus.VERIFICATION_FAILED
    assert report_missing.failure_code == O05FailureCode.PUBLIC_KEY_INVALID.value


def test_v02_producer_verifier_separation_fails_closed(tmp_path: Path) -> None:
    """Violação V-02 (verifier_id == producer_id ou vazio) falha fechado."""
    bundle, _public_raw, public_pem, _artifacts_dir = _make_signed_fixture(
        tmp_path, producer_id="produtor-arkhe-alpha"
    )

    report_same = verify_reproduction_bundle(
        bundle,
        public_key=public_pem,
        verifier_id="produtor-arkhe-alpha",
    )
    assert report_same.status == VerificationStatus.VERIFICATION_FAILED
    assert report_same.failure_code == O05FailureCode.V02_SEPARATION_VIOLATION.value

    report_empty = verify_reproduction_bundle(
        bundle,
        public_key=public_pem,
        verifier_id="   ",
    )
    assert report_empty.status == VerificationStatus.VERIFICATION_FAILED
    assert report_empty.failure_code == O05FailureCode.V02_SEPARATION_VIOLATION.value

    with pytest.raises(ExternalReproductionError) as exc_info:
        verify_reproduction_bundle(
            bundle,
            public_key=public_pem,
            verifier_id="produtor-arkhe-alpha",
            raise_on_failure=True,
        )
    assert exc_info.value.failure_code == O05FailureCode.V02_SEPARATION_VIOLATION


@pytest.mark.parametrize("target_level", ["bundle", "payload", "artifact", "verdict"])
def test_closed_schema_rejects_extra_fields_at_every_level(
    tmp_path: Path,
    target_level: str,
) -> None:
    """Esquema fechado (additionalProperties: false) rejeita campos extras em todos os níveis."""
    bundle, _public_raw, public_pem, _artifacts_dir = _make_signed_fixture(tmp_path)
    tampered = copy.deepcopy(bundle)
    if target_level == "bundle":
        tampered["campo_extra"] = True
    elif target_level == "payload":
        tampered["payload"]["campo_extra"] = "proibido"
    elif target_level == "artifact":
        tampered["payload"]["artifacts"][0]["campo_extra"] = 123
    else:
        tampered["payload"]["verdicts"][0]["campo_extra"] = "x"

    report = verify_reproduction_bundle(
        tampered,
        public_key=public_pem,
        verifier_id="verificador-externo-07",
    )
    assert report.status == VerificationStatus.VERIFICATION_FAILED
    assert report.failure_code == O05FailureCode.CLOSED_SCHEMA_VIOLATION.value


@pytest.mark.parametrize("bad_token", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_json_and_python_floats_fail_closed(tmp_path: Path, bad_token: str) -> None:
    """Rejeita NaN, Infinity e -Infinity tanto em JSON bruto quanto em dict Python."""
    bundle, _public_raw, public_pem, _artifacts_dir = _make_signed_fixture(tmp_path)

    raw_with_bad = json.dumps(bundle).replace(
        f'"size_bytes": {bundle["payload"]["artifacts"][0]["size_bytes"]}',
        f'"size_bytes": {bad_token}',
        1,
    )
    report_raw = verify_reproduction_bundle(
        raw_with_bad,
        public_key=public_pem,
        verifier_id="verificador-externo-08",
    )
    assert report_raw.status == VerificationStatus.VERIFICATION_FAILED
    assert report_raw.failure_code in {
        O05FailureCode.STRICT_JSON_ERROR.value,
        O05FailureCode.NON_FINITE_NUMBER.value,
    }

    in_memory = copy.deepcopy(bundle)
    in_memory["payload"]["artifacts"][0]["size_bytes"] = float(bad_token)
    report_mem = verify_reproduction_bundle(
        in_memory,
        public_key=public_pem,
        verifier_id="verificador-externo-08",
    )
    assert report_mem.status == VerificationStatus.VERIFICATION_FAILED
    assert report_mem.failure_code == O05FailureCode.NON_FINITE_NUMBER.value


def test_duplicate_json_keys_fail_closed(tmp_path: Path) -> None:
    """Chaves JSON duplicadas são rejeitadas em modo estrito."""
    _bundle, _public_raw, public_pem, _artifacts_dir = _make_signed_fixture(tmp_path)
    report = verify_reproduction_bundle(
        '{"schema_version": "a", "schema_version": "b"}',
        public_key=public_pem,
        verifier_id="verificador-externo-09",
    )
    assert report.status == VerificationStatus.VERIFICATION_FAILED
    assert report.failure_code == O05FailureCode.STRICT_JSON_ERROR.value


def test_unsafe_artifact_path_traversal_fails_closed(tmp_path: Path) -> None:
    """Caminho de artefato com traversal ('../') é bloqueado mesmo se assinado."""
    private_raw, _public_raw, public_pem = _generate_ed25519_keypair()
    artifacts = (
        PublishedArtifactRecord(
            artifact_id="art-escape",
            relative_path="../fora_do_sandbox.txt",
            sha256="a" * 64,
            size_bytes=10,
        ),
    )
    bundle = build_signed_reproduction_bundle(
        bundle_id="bundle-traversal",
        producer_id="produtor-arkhe-alpha",
        created_at_utc="2026-12-28T12:00:00Z",
        artifacts=artifacts,
        verdicts=(("claim-escape", VerdictOutcome.PASS, ("art-escape",)),),
        private_key_bytes=private_raw,
        producer_public_key_id="ed25519:produtor-alpha-k1",
    )
    report = verify_reproduction_bundle(
        bundle,
        public_key=public_pem,
        verifier_id="verificador-externo-10",
        artifacts_dir=tmp_path,
    )
    assert report.status == VerificationStatus.VERIFICATION_FAILED
    assert report.failure_code == O05FailureCode.ARTIFACT_PATH_UNSAFE.value


def test_zero_assert_nodes_in_production_module() -> None:
    """Código produtivo de external_reproduction_o05.py não pode conter nós ast.Assert."""
    source = VERIFIER_SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(VERIFIER_SCRIPT))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == [], (
        f"Encontrado(s) nó(s) assert em código de produção (proibido sob python3 -O): "
        f"linhas {[n.lineno for n in assert_nodes]}"
    )


def test_strict_digest_and_hex_reject_trailing_newline_and_uniform_placeholders(
    tmp_path: Path,
) -> None:
    """Rejeita fail-closed digests uniformes e newline final em payload, artefatos e veredictos O-05."""
    valid_hex = hashlib.sha256(b"o05-digest-anchor-test").hexdigest()
    valid_digest = f"sha256:{valid_hex}"
    assert is_strict_lower_hex(valid_hex, length=64) is True
    assert is_strict_lower_hex(f"{valid_hex}\n", length=64) is False
    assert is_strict_sha256_digest(valid_digest) is True
    assert is_strict_sha256_digest(f"{valid_digest}\n") is False
    assert is_strict_sha256_digest(f"sha256:{'0' * 64}") is False

    bundle, _public_raw, public_pem, _artifacts_dir = _make_signed_fixture(tmp_path)

    for bad_digest in (
        f"{bundle['payload_jcs_digest']}\n",
        f"sha256:{'0' * 64}",
        f"sha256:{'a' * 64}",
        f"sha256:{'f' * 64}",
    ):
        tampered_payload = copy.deepcopy(bundle)
        tampered_payload["payload_jcs_digest"] = bad_digest
        report_payload = verify_reproduction_bundle(
            tampered_payload,
            public_key=public_pem,
            verifier_id="verificador-externo-strict-01",
        )
        assert report_payload.status == VerificationStatus.VERIFICATION_FAILED
        assert report_payload.failure_code == O05FailureCode.PAYLOAD_DIGEST_MISMATCH.value
        assert "Formato inválido de payload_jcs_digest" in report_payload.reason

        tampered_verdict = copy.deepcopy(bundle)
        tampered_verdict["payload"]["verdicts"][0]["verdict_jcs_digest"] = bad_digest
        report_verdict = verify_reproduction_bundle(
            tampered_verdict,
            public_key=public_pem,
            verifier_id="verificador-externo-strict-01",
        )
        assert report_verdict.status == VerificationStatus.VERIFICATION_FAILED
        assert report_verdict.failure_code == O05FailureCode.VERDICT_REPRODUCTION_MISMATCH.value
        assert "Formato inválido de verdict_jcs_digest" in report_verdict.reason

    valid_art_hex = bundle["payload"]["artifacts"][0]["sha256"]
    for bad_hex in (f"{valid_art_hex}\n", valid_art_hex.upper()):
        tampered_art = copy.deepcopy(bundle)
        tampered_art["payload"]["artifacts"][0]["sha256"] = bad_hex
        report_art = verify_reproduction_bundle(
            tampered_art,
            public_key=public_pem,
            verifier_id="verificador-externo-strict-01",
        )
        assert report_art.status == VerificationStatus.VERIFICATION_FAILED
        assert report_art.failure_code == O05FailureCode.ARTIFACT_INTEGRITY_FAILURE.value

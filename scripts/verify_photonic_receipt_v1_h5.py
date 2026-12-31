#!/usr/bin/env python3
"""Wrapper fino de compatibilidade para o verificador canônico `photonic-h5-verifier`.

Toda a verificação criptográfica (AKG-CBOR-v1, BLAKE3, Ed25519, telemetria gNMI
de 100 ms, invariante PHOT-I12, cadeia Ring 6 e âncora V1/H5) reside
exclusivamente no binário Rust isolado de TCB em
`verification/crates/photonic-h5-verifier`.

Este módulo não implementa primitivas criptográficas nem reimplementa regras de
validação: apenas delega o payload ao binário canônico via CLI
(`--bundle`, `--trusted-pubkey-hex`, `--verdict-json`) e retorna o veredito
JSON fail-closed produzido por ele.
"""

from __future__ import annotations

import argparse
import copy
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from verify_federation_contract import loads_strict_json_object  # noqa: E402

BUNDLE_SCHEMA_V1 = "arkhe-photonic-h5-bundle/v1"
VERDICT_SCHEMA_V1 = "arkhe-photonic-h5-verification-verdict/v1"
MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS = 5_000_000_000
MAX_H5_BUNDLE_BYTES = 16 * 1024 * 1024
VERIFIER_TIMEOUT_SECS = 30.0
CARGO_BUILD_TIMEOUT_SECS = 180.0
REJECTION_FRESHNESS_EXPIRED = "FRESHNESS_EXPIRED"
REJECTION_INPUT_TOO_LARGE = "INPUT_TOO_LARGE"
REJECTION_VERIFIER_TIMEOUT = "VERIFIER_TIMEOUT"
REJECTION_VERIFIER_NONZERO_EXIT = "VERIFIER_NONZERO_EXIT"
REJECTION_INVALID_UTF8 = "INVALID_UTF8"
REJECTION_INPUT_IO_ERROR = "INPUT_IO_ERROR"

_REPO_ROOT = Path(__file__).resolve().parent.parent

# Vetor determinístico pré-assinado de `PhotonicH5BundleV1` usado apenas para o
# auto-teste do wrapper fino, sem qualquer lógica criptográfica em Python.
_SELF_TEST_FIXTURE: dict[str, Any] = {
    "act_digest_hex": "4b6d5e093766e4261b11ac018bb0acc9276c8cf8f72da141e793afa0f2202ad0",
    "bundle_digest_hex": "132ee42e8e12f0dd398db89ef47163998dd1ba2939fbb8aeb15ad81464f4f264",
    "descriptor": {
        "act_id": "act-activate-1tbps-link-001",
        "act_type": "ACTIVATE_OPTICAL_LINK",
        "chiplet_id": "chiplet-tfln-01",
        "data_class": "confidential",
        "freshness_ns": 9950000000,
        "ietf_profile": "Optical-Lane-Activation",
        "lane_id": "lane-1tbps-0",
        "nonce": "nonce-1tbps-selftest-0001",
        "package_id": "pkg-cpo-01",
        "policy_epoch": 12,
        "power_bound_mw": 280,
        "revocation_state": "ACTIVE",
        "route": "fabric-east:pod-a->pod-b",
        "tenant": "tenant-alpha",
        "thermal_bound_c": 72,
        "wavelength_nm": 1550,
    },
    "finality_receipt": {
        "act_id": "act-activate-1tbps-link-001",
        "handle_id": "hdl-single-use-000001",
        "issued_at_ns": 10000000000,
        "policy_epoch": 12,
        "route": "fabric-east:pod-a->pod-b",
        "route_commitment_hex": "3f10e3be03083112916897a22fec0ed6cde78ca14f6df83707ca3413958703fb",
        "safety_plane_epoch": 7,
        "switch_port": "ocs-port-04",
        "tenant": "tenant-alpha",
        "wavelength_id": "wl-1550-ch0",
    },
    "gnmi_evidence": {
        "baseline_ber_e12": 10,
        "cadence_ms": 100,
        "hardware_fingerprint_hex": "32b293e9b8c0fe0d8cc9c21534acdad8dbf7d435bf015bea84bc2977c110f768",
        "max_tfln_bias_drift_mv": 15,
        "measured_power_mw": 250,
        "measured_temp_c": 64,
        "observation_window_secs": 86400,
        "observed_at_now_ns": 10000000000,
        "pre_fec_ber_e12": 12,
        "sample_digest_hex": "8b66ab7bea108c9b676202201e122e336a82c86ad53cd37d8274f953bd864b0b",
        "sampled_at_ns": 9975000000,
        "stream_id": "gnmi-stream-cpo-01",
        "tfln_bias_drift_mv": 4,
    },
    "h5_root_hex": "421d5096ab2c18fb09d64fcaf2edab773659fc7f12bde7449dfd7b4990fa755e",
    "io_fingerprint": {
        "captured_at_ns": 10000000000,
        "egress_digest_hex": "069dbba12dcce1ae37e841a1b2a25d33e5c0b53f808afbdcc15aeb6fd7ad2810",
        "fingerprint_digest_hex": "8f55cdc8f2b033312ea9d15c28aa3c6519753f2ed2fbfd36409ba2816e50fad2",
        "receipt_digest_hex": "c043e1888b2b463bc917551aac3c64910b3df2bdbeea08a3c5dc4567294cc407",
        "route": "fabric-east:pod-a->pod-b",
        "switch_port": "ocs-port-04",
        "tap_id": "optical-tap-east-04",
        "tenant": "tenant-alpha",
        "wavelength_id": "wl-1550-ch0",
    },
    "mmr_leaf_index": 0,
    "mmr_root_hex": "8e8cc641dc7fa2d715892f51fadaea8eba2519a8cdf784b4dfeff2bcfd8295ea",
    "profile": "Optical-Lane-Activation",
    "public_key_hex": "5526f742941711b3bc530ba44ff6f6dab0f0ab71af832f41a7fe3b9fdaed9c60",
    "receipt_digest_hex": "c043e1888b2b463bc917551aac3c64910b3df2bdbeea08a3c5dc4567294cc407",
    "ring6_chain": {
        "bias_drift_status": "NOMINAL",
        "chain_digest_hex": "ba1df6bdb004bc6101f77d998f6f69779ba8920c10639acbc553670fd3719f67",
        "escalation_path": "L4 -> RING 6 (R1-R9)",
        "policy_epoch": 12,
        "prefec_ber_status": "NOMINAL",
        "reconciliation_route": "FS -> R6 -> H5 + L5 + V1",
        "safety_plane_epoch": 7,
        "verdict": "admitted",
    },
    "schema": BUNDLE_SCHEMA_V1,
    "signature_hex": "23f3c6b4950e115af27f2c6b11c27682fe4cbeb728040bc4956c15d565d3a160b653c63fa910e2cbbe1523b4fa0be15ebdb0019a44a6a9ddbc7b22c091983009",
    "v1_envelope": {
        "causal_parents_hex": [
            "8b66ab7bea108c9b676202201e122e336a82c86ad53cd37d8274f953bd864b0b",
            "c043e1888b2b463bc917551aac3c64910b3df2bdbeea08a3c5dc4567294cc407",
            "8f55cdc8f2b033312ea9d15c28aa3c6519753f2ed2fbfd36409ba2816e50fad2",
        ],
        "kind": "photonic.finality.v1_h5",
        "payload_digest_hex": "d29fadc252735046dc85b7c115c9998dfb707342f550a0a404acd9e9e156127d",
        "policy_digest_hex": "35010302daddff44ab25b87221f7e2e31b3987b90d0432c618f0c0dee5010c98",
        "record_hash_hex": "757034fcbb4f3d787124070330bcc35bfb3a6d4278c0428c5cdf0cd1c3a0936e",
        "subject_hex": "4b6d5e093766e4261b11ac018bb0acc9276c8cf8f72da141e793afa0f2202ad0",
    },
}


def resolve_verifier_binary() -> Path:
    """Localiza (ou compila) o binário canônico `photonic-h5-verifier`."""
    env_bin = os.environ.get("PHOTONIC_H5_VERIFIER_BIN", "").strip()
    if env_bin:
        candidate = Path(env_bin)
        if candidate.is_file():
            return candidate

    for rel in ("target/release/photonic-h5-verifier", "target/debug/photonic-h5-verifier"):
        candidate = _REPO_ROOT / rel
        if candidate.is_file():
            return candidate

    try:
        build = subprocess.run(
            ["cargo", "build", "-p", "photonic-h5-verifier", "--locked"],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=CARGO_BUILD_TIMEOUT_SECS,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"FAIL_CLOSED [{REJECTION_VERIFIER_TIMEOUT}]: tempo limite de "
            f"{CARGO_BUILD_TIMEOUT_SECS}s excedido ao compilar photonic-h5-verifier"
        ) from exc
    if build.returncode != 0:
        raise RuntimeError(
            "FAIL_CLOSED: falha ao compilar o verificador canônico photonic-h5-verifier: "
            f"{build.stderr.strip()}"
        )
    candidate = _REPO_ROOT / "target/debug/photonic-h5-verifier"
    if not candidate.is_file():
        raise RuntimeError(
            f"FAIL_CLOSED: binário photonic-h5-verifier não encontrado em {candidate}"
        )
    return candidate


class InputTooLargeError(ValueError):
    """Erro fail-closed emitido quando a entrada excede `MAX_H5_BUNDLE_BYTES`."""


def _read_bounded_text(
    stream: Any,
    max_bytes: int = MAX_H5_BUNDLE_BYTES,
    *,
    source: str = "entrada",
) -> str:
    """Lê texto UTF-8 com limite estrito de bytes em O(min(N, MAX)) tempo e espaço."""
    if hasattr(stream, "buffer"):
        raw_bytes = stream.buffer.read(max_bytes + 1)
        if len(raw_bytes) > max_bytes:
            raise InputTooLargeError(
                f"FAIL_CLOSED [{REJECTION_INPUT_TOO_LARGE}]: {source} excede o limite de "
                f"{max_bytes} bytes"
            )
        return raw_bytes.decode("utf-8")

    chunk = stream.read(max_bytes + 1)
    if isinstance(chunk, bytes):
        if len(chunk) > max_bytes:
            raise InputTooLargeError(
                f"FAIL_CLOSED [{REJECTION_INPUT_TOO_LARGE}]: {source} excede o limite de "
                f"{max_bytes} bytes"
            )
        return chunk.decode("utf-8")

    text = str(chunk)
    if len(text.encode("utf-8")) > max_bytes:
        raise InputTooLargeError(
            f"FAIL_CLOSED [{REJECTION_INPUT_TOO_LARGE}]: {source} excede o limite de "
            f"{max_bytes} bytes"
        )
    return text


def _read_bounded_stdin_bytes(
    stream: Any,
    max_bytes: int = MAX_H5_BUNDLE_BYTES,
) -> bytes:
    """Lê bytes de stdin com limite estrito em O(min(N, MAX)) tempo e espaço."""
    if hasattr(stream, "buffer"):
        raw_bytes = stream.buffer.read(max_bytes + 1)
    else:
        chunk = stream.read(max_bytes + 1)
        raw_bytes = chunk if isinstance(chunk, bytes) else str(chunk).encode("utf-8")
    if len(raw_bytes) > max_bytes:
        raise InputTooLargeError(
            f"FAIL_CLOSED [{REJECTION_INPUT_TOO_LARGE}]: stdin excede o limite de {max_bytes} bytes"
        )
    return raw_bytes


def _fail_closed_verdict(message: str, rejection_code: str) -> dict[str, Any]:
    return {
        "schema": VERDICT_SCHEMA_V1,
        "status": "FAIL_CLOSED",
        "bundle_schema": "",
        "checks_passed": [],
        "rejection_codes": [rejection_code],
        "errors": [message],
    }


def _invoke_verifier(
    *,
    bundle_source: str,
    stdin_bytes: bytes | None = None,
    trusted_pubkey_hex: str | None = None,
    trusted_pubkey_file: str | Path | None = None,
    max_freshness_window_ns: int | None = None,
    verdict_json_path: str | Path | None = None,
    timeout_secs: float = VERIFIER_TIMEOUT_SECS,
) -> tuple[dict[str, Any], str]:
    """Invoca o binário canônico `photonic-h5-verifier` e valida o veredito fail-closed."""
    try:
        verifier_bin = resolve_verifier_binary()
    except RuntimeError as exc:
        return _fail_closed_verdict(str(exc), "VERIFIER_UNAVAILABLE"), ""

    cmd = [str(verifier_bin), "--bundle", bundle_source, "--verdict-json"]
    if verdict_json_path is not None:
        out_path = str(verdict_json_path)
        if out_path.startswith("-"):
            out_path = f"./{out_path}"
        cmd.append(out_path)
    if trusted_pubkey_hex is not None:
        cmd.extend(["--trusted-pubkey-hex", trusted_pubkey_hex])
    if trusted_pubkey_file is not None:
        cmd.extend(["--trusted-pubkey-file", str(trusted_pubkey_file)])
    if max_freshness_window_ns is not None:
        cmd.extend(["--max-freshness-window-ns", str(max_freshness_window_ns)])

    run_kwargs: dict[str, Any] = {
        "capture_output": True,
        "check": False,
        "timeout": timeout_secs,
    }
    if stdin_bytes is not None:
        run_kwargs["input"] = stdin_bytes

    try:
        proc = subprocess.run(cmd, **run_kwargs)
    except subprocess.TimeoutExpired:
        return (
            _fail_closed_verdict(
                f"FAIL_CLOSED [{REJECTION_VERIFIER_TIMEOUT}]: tempo limite de {timeout_secs}s "
                "excedido ao executar photonic-h5-verifier",
                REJECTION_VERIFIER_TIMEOUT,
            ),
            "",
        )
    except OSError as exc:
        return (
            _fail_closed_verdict(
                f"FAIL_CLOSED: falha ao executar photonic-h5-verifier: {exc}",
                "VERIFIER_UNAVAILABLE",
            ),
            "",
        )

    stderr = proc.stderr.decode("utf-8", errors="replace").strip()
    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    if not stdout:
        return (
            _fail_closed_verdict(
                f"FAIL_CLOSED: photonic-h5-verifier não emitiu veredito JSON ({stderr})",
                "VERIFIER_EMPTY_OUTPUT",
            ),
            stderr,
        )
    try:
        verdict = loads_strict_json_object(
            stdout,
            context="veredito do photonic-h5-verifier",
        )
    except (ValueError, json.JSONDecodeError) as exc:
        return (
            _fail_closed_verdict(
                f"FAIL_CLOSED: saída JSON inválida do photonic-h5-verifier: {exc}",
                "VERIFIER_INVALID_OUTPUT",
            ),
            stderr,
        )
    if proc.returncode != 0 and verdict.get("status") != "FAIL_CLOSED":
        detail = f" ({stderr})" if stderr else ""
        return (
            _fail_closed_verdict(
                f"FAIL_CLOSED [{REJECTION_VERIFIER_NONZERO_EXIT}]: photonic-h5-verifier "
                f"encerrou com código {proc.returncode} apesar do status "
                f"{verdict.get('status')!r}{detail}",
                REJECTION_VERIFIER_NONZERO_EXIT,
            ),
            stderr,
        )
    return verdict, stderr


def verify_bundle_json_text(
    raw_text: str,
    *,
    trusted_pubkey_hex: str | None = None,
    trusted_pubkey_file: str | Path | None = None,
    max_freshness_window_ns: int | None = None,
    timeout_secs: float = VERIFIER_TIMEOUT_SECS,
) -> dict[str, Any]:
    """Delega o texto JSON bruto do bundle ao binário Rust `photonic-h5-verifier`."""
    raw_bytes = raw_text.encode("utf-8")
    if len(raw_bytes) > MAX_H5_BUNDLE_BYTES:
        return _fail_closed_verdict(
            f"FAIL_CLOSED [{REJECTION_INPUT_TOO_LARGE}]: bundle excede o limite máximo de "
            f"{MAX_H5_BUNDLE_BYTES} bytes",
            REJECTION_INPUT_TOO_LARGE,
        )

    verdict, _ = _invoke_verifier(
        bundle_source="-",
        stdin_bytes=raw_bytes,
        trusted_pubkey_hex=trusted_pubkey_hex,
        trusted_pubkey_file=trusted_pubkey_file,
        max_freshness_window_ns=max_freshness_window_ns,
        timeout_secs=timeout_secs,
    )
    return verdict


def verify_bundle_dict(
    bundle: dict[str, Any],
    *,
    trusted_pubkey_hex: str | None = None,
    trusted_pubkey_file: str | Path | None = None,
    max_freshness_window_ns: int | None = None,
) -> dict[str, Any]:
    """Serializa `bundle` e delega a verificação integral ao `photonic-h5-verifier`."""
    if not isinstance(bundle, dict):
        return _fail_closed_verdict(
            "FAIL_CLOSED: bundle deve ser um objeto JSON",
            "INVALID_BUNDLE_TYPE",
        )
    try:
        raw_text = json.dumps(
            bundle,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        return _fail_closed_verdict(
            f"FAIL_CLOSED: bundle não serializável em JSON estrito AACA/F0.1: {exc}",
            "INVALID_BUNDLE_TYPE",
        )
    return verify_bundle_json_text(
        raw_text,
        trusted_pubkey_hex=trusted_pubkey_hex,
        trusted_pubkey_file=trusted_pubkey_file,
        max_freshness_window_ns=max_freshness_window_ns,
    )


class TestVerifyPhotonicReceiptV1H5(unittest.TestCase):
    """Testes de fumaça do wrapper fino delegando ao `photonic-h5-verifier`."""

    def test_accepts_valid_h5_bundle(self) -> None:
        bundle = copy.deepcopy(_SELF_TEST_FIXTURE)
        verdict = verify_bundle_dict(bundle, trusted_pubkey_hex=bundle["public_key_hex"])
        self.assertEqual(verdict["status"], "PASS", verdict)
        self.assertEqual(verdict["schema"], VERDICT_SCHEMA_V1)
        self.assertEqual(verdict["act_digest_hex"], bundle["act_digest_hex"])
        self.assertEqual(verdict["h5_root_hex"], bundle["h5_root_hex"])

    def test_rejects_tampering_across_all_critical_fields(self) -> None:
        base = copy.deepcopy(_SELF_TEST_FIXTURE)
        trusted_pk = base["public_key_hex"]

        # Sem âncora externa obrigatória deve falhar fechado
        no_anchor = verify_bundle_dict(base)
        self.assertEqual(no_anchor["status"], "FAIL_CLOSED")
        self.assertIn("TRUSTED_PUBKEY_MISSING", no_anchor["rejection_codes"])

        # Chave confiável divergente deve falhar fechado
        wrong_pk = verify_bundle_dict(base, trusted_pubkey_hex="11" * 32)
        self.assertEqual(wrong_pk["status"], "FAIL_CLOSED")
        self.assertIn("UNTRUSTED_SIGNER_PUBKEY", wrong_pk["rejection_codes"])

        # Adulterações críticas
        mutations = [
            lambda b: b["descriptor"].__setitem__("wavelength_nm", 1551),
            lambda b: b["descriptor"].__setitem__("policy_epoch", 99),
            lambda b: b["descriptor"].__setitem__("nonce", "nonce-adulterado"),
            lambda b: b["finality_receipt"].__setitem__("route_commitment_hex", "f" * 64),
            lambda b: b["io_fingerprint"].__setitem__("route", "fabric-rogue:exfil"),
            lambda b: b["gnmi_evidence"].__setitem__(
                "sampled_at_ns", b["gnmi_evidence"]["observed_at_now_ns"] - 150_000_000
            ),
            lambda b: b.__setitem__(
                "signature_hex",
                ("a" if b["signature_hex"][0] != "a" else "b") + b["signature_hex"][1:],
            ),
        ]
        for mutate in mutations:
            tampered = copy.deepcopy(base)
            mutate(tampered)
            verdict = verify_bundle_dict(tampered, trusted_pubkey_hex=trusted_pk)
            self.assertEqual(verdict["status"], "FAIL_CLOSED", verdict)

        # Descritor antigo acima do teto canônico (freshness_ns = 1) deve falhar fechado
        stale = copy.deepcopy(base)
        stale["descriptor"]["freshness_ns"] = 1
        stale_verdict = verify_bundle_dict(stale, trusted_pubkey_hex=trusted_pk)
        self.assertEqual(stale_verdict["status"], "FAIL_CLOSED", stale_verdict)
        self.assertIn(REJECTION_FRESHNESS_EXPIRED, stale_verdict["rejection_codes"])

        # Janela acima do teto canônico deve falhar fechado
        oversized_window = verify_bundle_dict(
            base,
            trusted_pubkey_hex=trusted_pk,
            max_freshness_window_ns=MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS + 1,
        )
        self.assertEqual(oversized_window["status"], "FAIL_CLOSED", oversized_window)
        self.assertIn(REJECTION_FRESHNESS_EXPIRED, oversized_window["rejection_codes"])

        # Chave JSON duplicada deve falhar fechado
        compact = json.dumps(base, separators=(",", ":"), allow_nan=False)
        dup_json = '{"h5_root_hex":"' + ("c" * 64) + '",' + compact[1:]
        dup_verdict = verify_bundle_json_text(dup_json, trusted_pubkey_hex=trusted_pk)
        self.assertEqual(dup_verdict["status"], "FAIL_CLOSED", dup_verdict)

    def test_rejects_oversized_input_and_subprocess_timeout(self) -> None:
        trusted_pk = _SELF_TEST_FIXTURE["public_key_hex"]

        # 1. `_read_bounded_text` rejeita entrada com MAX_H5_BUNDLE_BYTES + 1 bytes
        oversized_stream = io.BytesIO(b"a" * (MAX_H5_BUNDLE_BYTES + 1))
        with self.assertRaises(InputTooLargeError):
            _read_bounded_text(oversized_stream, MAX_H5_BUNDLE_BYTES, source="teste")

        # 2. `verify_bundle_json_text` rejeita payload acima do limite sem invocar subprocesso
        oversized_verdict = verify_bundle_json_text(
            "a" * (MAX_H5_BUNDLE_BYTES + 1),
            trusted_pubkey_hex=trusted_pk,
        )
        self.assertEqual(oversized_verdict["status"], "FAIL_CLOSED", oversized_verdict)
        self.assertIn(REJECTION_INPUT_TOO_LARGE, oversized_verdict["rejection_codes"])

        # 3. `subprocess.TimeoutExpired` resulta em FAIL_CLOSED + VERIFIER_TIMEOUT
        compact = json.dumps(_SELF_TEST_FIXTURE, separators=(",", ":"), allow_nan=False)
        with mock.patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(
                cmd=["photonic-h5-verifier"],
                timeout=VERIFIER_TIMEOUT_SECS,
            ),
        ) as mock_run:
            timeout_verdict = verify_bundle_json_text(
                compact,
                trusted_pubkey_hex=trusted_pk,
            )
        self.assertEqual(timeout_verdict["status"], "FAIL_CLOSED", timeout_verdict)
        self.assertIn(REJECTION_VERIFIER_TIMEOUT, timeout_verdict["rejection_codes"])
        self.assertEqual(mock_run.call_args.kwargs.get("timeout"), VERIFIER_TIMEOUT_SECS)

    def test_cli_fails_closed_on_missing_file_invalid_utf8_and_nonzero_exit(self) -> None:
        trusted_pk = _SELF_TEST_FIXTURE["public_key_hex"]

        # 1. `proc.returncode != 0` mesmo com `status == "PASS"` em stdout deve falhar fechado.
        fake_proc = subprocess.CompletedProcess(
            args=["photonic-h5-verifier"],
            returncode=1,
            stdout=b'{"schema":"arkhe-photonic-h5-verification-verdict/v1","status":"PASS"}',
            stderr=b"erro simulado",
        )
        with mock.patch("subprocess.run", return_value=fake_proc):
            nonzero_verdict = verify_bundle_json_text(
                '{"schema":"v1"}', trusted_pubkey_hex=trusted_pk
            )
        self.assertEqual(nonzero_verdict["status"], "FAIL_CLOSED", nonzero_verdict)
        self.assertIn("VERIFIER_NONZERO_EXIT", nonzero_verdict["rejection_codes"])

        # 2. Arquivo inexistente no CLI deve retornar código 2 com veredito JSON FAIL_CLOSED.
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_file = Path(tmp_dir) / "ausente.json"
            buf_missing = io.StringIO()
            with redirect_stdout(buf_missing):
                rc_missing = main(
                    ["--bundle", str(missing_file), "--trusted-pubkey-hex", trusted_pk]
                )
        self.assertEqual(rc_missing, 2)
        verdict_missing = loads_strict_json_object(buf_missing.getvalue().strip())
        self.assertEqual(verdict_missing["schema"], VERDICT_SCHEMA_V1)
        self.assertEqual(verdict_missing["status"], "FAIL_CLOSED")

        # 3. Stdin com UTF-8 inválido no CLI deve retornar código 2 com veredito JSON FAIL_CLOSED.
        bad_stdin = io.TextIOWrapper(io.BytesIO(b"\xff\xfe\x00"), encoding="utf-8")
        buf_stdin = io.StringIO()
        with mock.patch.object(sys, "stdin", bad_stdin), redirect_stdout(buf_stdin):
            rc_stdin = main(["--bundle", "-", "--trusted-pubkey-hex", trusted_pk])
        self.assertEqual(rc_stdin, 2)
        verdict_stdin = loads_strict_json_object(buf_stdin.getvalue().strip())
        self.assertEqual(verdict_stdin["schema"], VERDICT_SCHEMA_V1)
        self.assertEqual(verdict_stdin["status"], "FAIL_CLOSED")


def _run_self_test() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestVerifyPhotonicReceiptV1H5)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Wrapper fino que delega a verificação de PhotonicH5BundleV1 ao "
            "binário canônico Rust photonic-h5-verifier."
        )
    )
    parser.add_argument(
        "bundle_pos",
        nargs="?",
        help="Caminho do arquivo JSON do bundle ou '-' para stdin.",
    )
    parser.add_argument(
        "--bundle",
        dest="bundle_flag",
        help="Caminho canônico do arquivo JSON do bundle ou '-' para stdin.",
    )
    parser.add_argument(
        "--trusted-pubkey-hex",
        help="Chave pública Ed25519 confiável (64 hex) obrigatória para ancoragem externa.",
    )
    parser.add_argument(
        "--trusted-pubkey-file",
        help="Arquivo contendo a chave pública Ed25519 confiável (64 hex).",
    )
    parser.add_argument(
        "--max-freshness-window-ns",
        type=int,
        default=None,
        help=(
            "Janela máxima opcional de idade do descritor em nanossegundos "
            f"(1..={MAX_DESCRIPTOR_FRESHNESS_WINDOW_NS})."
        ),
    )
    parser.add_argument(
        "--verdict-json",
        nargs="?",
        const="-",
        default="-",
        help="Destino do veredito JSON (padrão '-' para stdout).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa a suíte de auto-teste delegando ao photonic-h5-verifier.",
    )
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    bundle_source = args.bundle_flag or args.bundle_pos
    if not bundle_source:
        parser.error("Informe --bundle <arquivo|-> ou use --self-test.")

    verdict_json_path: str | None = None if args.verdict_json == "-" else args.verdict_json
    stderr = ""
    if bundle_source == "-":
        try:
            stdin_bytes = _read_bounded_stdin_bytes(sys.stdin, MAX_H5_BUNDLE_BYTES)
        except InputTooLargeError as exc:
            verdict = _fail_closed_verdict(str(exc), REJECTION_INPUT_TOO_LARGE)
        except UnicodeDecodeError as exc:
            verdict = _fail_closed_verdict(
                f"FAIL_CLOSED [{REJECTION_INVALID_UTF8}]: entrada via stdin não é UTF-8 válido: {exc}",
                REJECTION_INVALID_UTF8,
            )
        except OSError as exc:
            verdict = _fail_closed_verdict(
                f"FAIL_CLOSED [{REJECTION_INPUT_IO_ERROR}]: falha de I/O ao ler stdin: {exc}",
                REJECTION_INPUT_IO_ERROR,
            )
        else:
            verdict, stderr = _invoke_verifier(
                bundle_source="-",
                stdin_bytes=stdin_bytes,
                trusted_pubkey_hex=args.trusted_pubkey_hex,
                trusted_pubkey_file=args.trusted_pubkey_file,
                max_freshness_window_ns=args.max_freshness_window_ns,
                verdict_json_path=verdict_json_path,
            )
    else:
        verdict, stderr = _invoke_verifier(
            bundle_source=bundle_source,
            trusted_pubkey_hex=args.trusted_pubkey_hex,
            trusted_pubkey_file=args.trusted_pubkey_file,
            max_freshness_window_ns=args.max_freshness_window_ns,
            verdict_json_path=verdict_json_path,
        )

    rendered = json.dumps(verdict, ensure_ascii=False, sort_keys=True, allow_nan=False)
    if stderr:
        print(stderr, file=sys.stderr)
    if verdict_json_path is None:
        print(rendered)
    elif verdict.get("status") != "PASS" and not stderr:
        print(rendered, file=sys.stderr)
    return 0 if verdict.get("status") == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())

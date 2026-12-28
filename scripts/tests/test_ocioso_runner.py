"""Testes unitarios fail-closed para ops/gpu/ocioso_runner.py (sem chamadas reais de rede)."""
from __future__ import annotations

import hashlib
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER_PATH = REPO_ROOT / "ops" / "gpu" / "ocioso_runner.py"

spec = importlib.util.spec_from_file_location("ocioso_runner", RUNNER_PATH)
assert spec and spec.loader
ocioso = importlib.util.module_from_spec(spec)
sys.modules["ocioso_runner"] = ocioso
spec.loader.exec_module(ocioso)


class TestOciosoRunner(unittest.TestCase):
    def test_require_api_key_fails_closed(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ocioso.OciosoError):
                ocioso.require_api_key()

    def test_rejects_insecure_http_remote_url(self) -> None:
        with self.assertRaises(ocioso.OciosoError):
            ocioso.validate_base_url("http://example.com")
        self.assertEqual(ocioso.validate_base_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080")

    def test_submit_refuses_without_confirm_price(self) -> None:
        calls: list[tuple[str, str]] = []

        def fake_http(method: str, url: str, *, api_key=None, body=None, timeout=30):
            calls.append((method, url))
            return {"preco_h_cent": 39, "preco_gb_cent": 50, "total_max_cent": 100}

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                with mock.patch.object(ocioso, "http_json", side_effect=fake_http):
                    with self.assertRaises(ocioso.OciosoError) as ctx:
                        ocioso.cmd_submit(
                            ocioso.build_parser().parse_args(
                                [
                                    "submit",
                                    "--comando",
                                    "nvidia-smi",
                                    "--output-dir",
                                    tmp,
                                ]
                            )
                        )
            self.assertIn("--confirm-price", str(ctx.exception))
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0][1].endswith("/api/tarefas/orcamento"))
            self.assertTrue((Path(tmp) / "quote.json").is_file())
            self.assertTrue((Path(tmp) / "MANIFEST.sha256").is_file())

    def test_submit_refuses_when_budget_exceeded(self) -> None:
        calls: list[str] = []

        def fake_http(method: str, url: str, *, api_key=None, body=None, timeout=30):
            calls.append(url)
            return {"preco_h_cent": 200, "preco_gb_cent": 50, "total_max_cent": 500}

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                with mock.patch.object(ocioso, "http_json", side_effect=fake_http):
                    with self.assertRaises(ocioso.OciosoError) as ctx:
                        ocioso.cmd_submit(
                            ocioso.build_parser().parse_args(
                                [
                                    "submit",
                                    "--comando",
                                    "nvidia-smi",
                                    "--output-dir",
                                    tmp,
                                    "--confirm-price",
                                    "--max-total-cent",
                                    "250",
                                ]
                            )
                        )
            self.assertIn("excede --max-total-cent", str(ctx.exception))
            self.assertEqual(len(calls), 1)

    def test_submit_locks_prices_saves_log_and_redacts_token(self) -> None:
        recorded_bodies: list[tuple[str, dict | None]] = []

        def fake_http(method: str, url: str, *, api_key=None, body=None, timeout=30):
            recorded_bodies.append((url, body))
            if url.endswith("/api/tarefas/orcamento"):
                return {"preco_h_cent": 39, "preco_gb_cent": 50, "total_max_cent": 120}
            if method == "POST" and url.endswith("/api/tarefas"):
                return {"id": "t-42", "estado": "fila"}
            return {
                "id": "t-42",
                "estado": "concluida",
                "log": "ok token=oc_leak_should_be_hidden\n",
            }

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                with mock.patch.object(ocioso, "http_json", side_effect=fake_http):
                    rc = ocioso.main(
                        [
                            "submit",
                            "--comando",
                            "nvidia-smi",
                            "--output-dir",
                            tmp,
                            "--confirm-price",
                            "--max-total-cent",
                            "200",
                            "--poll",
                            "--poll-interval-seconds",
                            "0.1",
                        ]
                    )
            self.assertEqual(rc, 0)
            submit_body = recorded_bodies[1][1]
            assert submit_body is not None
            self.assertEqual(submit_body["preco_h_cent"], 39)
            self.assertEqual(submit_body["preco_gb_cent"], 50)
            log_text = (out / "task.log").read_text(encoding="utf-8")
            self.assertNotIn("oc_leak_should_be_hidden", log_text)
            self.assertIn("oc_[REDACTED]", log_text)
            manifest_lines = [
                ln.strip()
                for ln in (out / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.startswith("#")
            ]
            self.assertEqual(len(manifest_lines), 3)
            for line in manifest_lines:
                expected_hash, name = line.split("  ", 1)
                actual_hash = hashlib.sha256((out / name).read_bytes()).hexdigest()
                self.assertEqual(actual_hash, expected_hash)

    def test_gpus_filters_by_min_vram(self) -> None:
        fake_gpus = {
            "modelos": [
                {"modelo": "GTX 1070 Ti", "vram_gb": 8},
                {"modelo": "RTX 4090", "vram_gb": 24},
            ]
        }
        with mock.patch.object(ocioso, "http_json", return_value=fake_gpus):
            rc = ocioso.main(["gpus", "--min-vram-gb", "16"])
        self.assertEqual(rc, 0)

    def test_build_gpu_payload_and_submit_guards(self) -> None:
        args = ocioso.build_parser().parse_args(
            [
                "submit",
                "--modo",
                "gpu",
                "--modelo",
                "RTX 3090",
                "--vram-gb",
                "24",
                "--comando",
                "nvidia-smi",
                "--limite-min",
                "5",
                "--output-dir",
                "out",
                "--confirm-price",
                "--max-tempo-cent",
                "10",
            ]
        )
        payload = ocioso.build_task_payload(args)
        self.assertEqual(payload["modo"], "gpu")
        self.assertEqual(payload["modelo"], "RTX 3090")
        self.assertEqual(payload["vram_gb"], 24)

        def fake_no_saldo(method: str, url: str, *, api_key=None, body=None, timeout=30):
            return {
                "preco_h_cent": 112,
                "preco_gb_cent": 50,
                "tempo_maximo_cent": 10,
                "dados": {"maximo_cent": 51},
                "total_maximo_cent": 61,
                "saldo_ok": False,
            }

        with tempfile.TemporaryDirectory() as tmp:
            args.output_dir = tmp
            with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                with mock.patch.object(ocioso, "http_json", side_effect=fake_no_saldo):
                    with self.assertRaises(ocioso.OciosoError) as ctx:
                        ocioso.cmd_submit(args)
            self.assertIn("saldo_ok=false", str(ctx.exception))

        def fake_ok(method: str, url: str, *, api_key=None, body=None, timeout=30):
            if url.endswith("/api/tarefas/orcamento"):
                return {
                    "preco_h_cent": 112,
                    "preco_gb_cent": 50,
                    "tempo_maximo_cent": 10,
                    "dados": {"maximo_cent": 51},
                    "total_maximo_cent": 61,
                    "saldo_ok": True,
                }
            return {"id": "t-194", "estado": "concluida", "log": "ok\n"}

        with tempfile.TemporaryDirectory() as tmp:
            args.output_dir = tmp
            with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                with mock.patch.object(ocioso, "http_json", side_effect=fake_ok):
                    rc = ocioso.cmd_submit(args)
            self.assertEqual(rc, 0)
            self.assertTrue((Path(tmp) / "task.json").is_file())

    def test_http_json_rejects_nan_infinity_and_duplicate_keys_fail_closed(self) -> None:
        class _FakeResponse:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def __enter__(self) -> _FakeResponse:
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

            def read(self) -> bytes:
                return self._payload

        invalid_payloads = (
            (b'{"total_max_cent": NaN}', "nao finito"),
            (b'{"total_max_cent": Infinity}', "nao finito"),
            (b'{"total_max_cent": -Infinity}', "nao finito"),
            (b'{"total_max_cent": 100, "total_max_cent": 200}', "duplicada"),
            (b'{"dados": {"maximo_cent": 10, "maximo_cent": 20}}', "duplicada"),
        )
        for raw_bytes, expected_msg in invalid_payloads:
            with self.subTest(payload=raw_bytes.decode("utf-8")):
                with mock.patch.object(
                    ocioso.urllib.request,
                    "urlopen",
                    return_value=_FakeResponse(raw_bytes),
                ):
                    with self.assertRaises(ocioso.OciosoError) as ctx:
                        ocioso.http_json("GET", "https://ocioso.genesisinnovation.io/api/gpus")
                self.assertIn(expected_msg, str(ctx.exception))

    def test_f01_strict_json_rejects_overflow_nfc_and_surrogates_without_local_helpers(self) -> None:
        """Teste fail-first (AACA/F0.1): ocioso_runner delega ao helper compartilhado e rejeita os 5 vetores F0.1."""
        for removed_helper in ("_reject_non_finite_constant", "_reject_duplicate_keys"):
            self.assertFalse(
                hasattr(ocioso, removed_helper),
                f"helper JSON F0.1 duplicado ainda presente em ocioso_runner.py: {removed_helper}",
            )

        class _FakeResponse:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def __enter__(self) -> _FakeResponse:
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

            def read(self) -> bytes:
                return self._payload

        f01_vectors = (
            ("overflow_pos", '{"price_brl": 1e309}', "nao finito"),
            ("overflow_neg", '{"price_brl": -1e309}', "nao finito"),
            ("nfc_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}', "NFC"),
            ("surrogate_key", '{"\\ud800": 1}', "UTF-8"),
            ("surrogate_value", '{"status": "\\ud800"}', "UTF-8"),
        )
        for label, raw_payload, expected_fragment in f01_vectors:
            with self.subTest(entrypoint="parse_strict_json", vector=label):
                with self.assertRaises(ocioso.OciosoError) as ctx:
                    ocioso.parse_strict_json(raw_payload, context=f"test:{label}")
                self.assertIn(expected_fragment, str(ctx.exception))

            with self.subTest(entrypoint="http_json", vector=label):
                with mock.patch.object(
                    ocioso.urllib.request,
                    "urlopen",
                    return_value=_FakeResponse(raw_payload.encode("utf-8")),
                ):
                    with self.assertRaises(ocioso.OciosoError) as http_ctx:
                        ocioso.http_json("GET", "https://ocioso.genesisinnovation.io/api/gpus")
                self.assertIn(expected_fragment, str(http_ctx.exception))


if __name__ == "__main__":
    unittest.main()

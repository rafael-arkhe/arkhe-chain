"""Testes unitarios fail-closed para ops/gpu/ocioso_runner.py (sem chamadas reais de rede)."""

from __future__ import annotations

import argparse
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
        self.assertEqual(
            ocioso.validate_base_url("http://127.0.0.1:8080/"), "http://127.0.0.1:8080"
        )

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

    def test_parse_strict_json_and_http_json_reject_f01_overflow_nfc_and_surrogates(self) -> None:
        """Teste consumidor fail-first (F0.1): ocioso_runner permanece stdlib-only e rejeita vetores F0.1."""
        source = RUNNER_PATH.read_text(encoding="utf-8")
        self.assertNotIn("verify_federation_contract", source)

        valid = ocioso.parse_strict_json('{"caf\\u00e9": 1.25, "itens": [{"ok": true}]}')
        self.assertEqual(valid, {"café": 1.25, "itens": [{"ok": True}]})

        f01_vectors = (
            ('{"price_brl": 1e309}', "nao finito"),
            ('{"price_brl": -1e309}', "nao finito"),
            ('{"caf\\u00e9": 1, "cafe\\u0301": 2}', "NFC"),
            ('{"\\ud800": 1}', "UTF-8"),
            ('{"status": "\\ud800"}', "UTF-8"),
            ('{"items": [{"status": "\\ud800"}]}', "UTF-8"),
            ('{"status": "\ud800"}', "UTF-8"),
        )
        for raw, expected_msg in f01_vectors:
            with self.subTest(direct_payload=raw):
                with self.assertRaises(ocioso.OciosoError) as ctx:
                    ocioso.parse_strict_json(raw)
                self.assertIn(expected_msg, str(ctx.exception))

        with self.assertRaises(ocioso.OciosoError):
            ocioso.parse_strict_json(123)  # type: ignore[arg-type]

        class _FakeResponse:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def __enter__(self) -> _FakeResponse:
                return self

            def __exit__(self, exc_type, exc, tb) -> None:
                return None

            def read(self) -> bytes:
                return self._payload

        http_vectors = (
            (b'{"price_brl": 1e309}', "nao finito"),
            (b'{"price_brl": -1e309}', "nao finito"),
            (b'{"caf\\u00e9": 1, "cafe\\u0301": 2}', "NFC"),
            (b'{"\\ud800": 1}', "UTF-8"),
            (b'{"status": "\\ud800"}', "UTF-8"),
        )
        for raw_bytes, expected_msg in http_vectors:
            with self.subTest(http_payload=raw_bytes.decode("utf-8")):
                with mock.patch.object(
                    ocioso.urllib.request,
                    "urlopen",
                    return_value=_FakeResponse(raw_bytes),
                ):
                    with self.assertRaises(ocioso.OciosoError) as ctx:
                        ocioso.http_json("GET", "https://ocioso.genesisinnovation.io/api/gpus")
                self.assertIn(expected_msg, str(ctx.exception))

    def test_validate_base_url_rejects_malformed_control_whitespace_and_userinfo(self) -> None:
        invalid_urls: tuple[object, ...] = (
            None,
            123,
            "",
            "   ",
            "https://",
            "https:///api",
            "https://ocioso.genesisinnovation.io\r\nX-Injected: 1",
            "https://ocioso.genesisinnovation.io/api\n",
            "https://ocioso.genesisinnovation.io/api\x00",
            "https://ocioso.genesisinnovation.io/api\x7f",
            "https://ocioso.genesisinnovation.io/a b",
            " https://ocioso.genesisinnovation.io",
            "https://ocioso.genesisinnovation.io ",
            "https://user:pass@ocioso.genesisinnovation.io",
            "https://user@ocioso.genesisinnovation.io",
            "https://@ocioso.genesisinnovation.io",
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1\r\n",
            "http://",
            "https://api.ocioso.example:",
            "https://api.ocioso.example:0",
            "http://127.0.0.1:0",
            "http://[::1]:",
            "http://[::1]:0",
        )
        for bad_url in invalid_urls:
            with self.subTest(url=bad_url):
                with self.assertRaises(ocioso.OciosoError):
                    ocioso.validate_base_url(bad_url)  # type: ignore[arg-type]

        self.assertEqual(
            ocioso.validate_base_url("https://ocioso.genesisinnovation.io/"),
            "https://ocioso.genesisinnovation.io",
        )
        self.assertEqual(
            ocioso.validate_base_url("http://localhost:8000/"),
            "http://localhost:8000",
        )

    def test_write_manifest_rejects_path_traversal_and_invalid_entries(self) -> None:
        with tempfile.TemporaryDirectory() as parent:
            parent_path = Path(parent)
            secret = parent_path / "secret.txt"
            secret.write_text("segredo\n", encoding="utf-8")
            out = parent_path / "out"
            out.mkdir()
            escape_link = out / "escape.txt"
            escape_link.symlink_to(secret)

            invalid_names: tuple[object, ...] = (
                "../secret.txt",
                "sub/../../secret.txt",
                str(secret),
                "/etc/passwd",
                "quote.json\x00.txt",
                "",
                ".",
                "..",
                "escape.txt",
                123,
                None,
            )
            for bad_name in invalid_names:
                with self.subTest(filename=bad_name):
                    with self.assertRaises(ocioso.OciosoError):
                        ocioso.write_manifest(out, [bad_name])  # type: ignore[list-item]

    def test_submit_rejects_non_true_saldo_ok_fail_closed(self) -> None:
        invalid_saldo_values: tuple[object, ...] = ("false", 0, None, "true", 1, [])
        for bad_saldo in invalid_saldo_values:
            with self.subTest(saldo_ok=bad_saldo):
                calls: list[tuple[str, str]] = []

                def fake_http(
                    method: str,
                    url: str,
                    *,
                    api_key=None,
                    body=None,
                    timeout=30,
                    _saldo=bad_saldo,
                ):
                    calls.append((method, url))
                    return {
                        "preco_h_cent": 112,
                        "preco_gb_cent": 50,
                        "tempo_maximo_cent": 10,
                        "total_maximo_cent": 61,
                        "saldo_ok": _saldo,
                    }

                with tempfile.TemporaryDirectory() as tmp:
                    args = ocioso.build_parser().parse_args(
                        [
                            "submit",
                            "--comando",
                            "nvidia-smi",
                            "--output-dir",
                            tmp,
                            "--confirm-price",
                        ]
                    )
                    with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                        with mock.patch.object(ocioso, "http_json", side_effect=fake_http):
                            with self.assertRaises(ocioso.OciosoError):
                                ocioso.cmd_submit(args)
                self.assertEqual(len(calls), 1)
                self.assertTrue(calls[0][1].endswith("/api/tarefas/orcamento"))

    def test_rejects_invalid_task_id_in_submit_and_status(self) -> None:
        invalid_task_ids: tuple[str, ...] = (
            "../admin/secret?x=1",
            "..",
            ".",
            "t/1",
            "t?x=1",
            "t#frag",
            "t 1",
            "t-1\n",
            "t-1\r\n",
            "",
            "a" * 129,
        )
        for bad_id in invalid_task_ids:
            with self.subTest(cmd="status", task_id=bad_id):
                with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                    with mock.patch.object(ocioso, "http_json") as mock_http:
                        args = ocioso.build_parser().parse_args(["status", "--task-id", bad_id])
                        with self.assertRaises(ocioso.OciosoError):
                            ocioso.cmd_status(args)
                        mock_http.assert_not_called()

        for bad_id in ("../admin/secret?x=1", "..", "t/1", "t?x=1", "t#frag", "t 1", "t\n"):
            with self.subTest(cmd="submit", task_id=bad_id):
                calls: list[tuple[str, str]] = []

                def fake_http(
                    method: str,
                    url: str,
                    *,
                    api_key=None,
                    body=None,
                    timeout=30,
                    _bad_id=bad_id,
                ):
                    calls.append((method, url))
                    if url.endswith("/api/tarefas/orcamento"):
                        return {"preco_h_cent": 39, "preco_gb_cent": 50, "total_max_cent": 120}
                    if method == "POST" and url.endswith("/api/tarefas"):
                        return {"id": _bad_id, "estado": "fila"}
                    raise AssertionError(
                        f"GET nao deveria ser chamado para task_id invalido: {url}"
                    )

                with tempfile.TemporaryDirectory() as tmp:
                    args = ocioso.build_parser().parse_args(
                        [
                            "submit",
                            "--comando",
                            "nvidia-smi",
                            "--output-dir",
                            tmp,
                            "--confirm-price",
                            "--poll",
                            "--poll-interval-seconds",
                            "0.1",
                        ]
                    )
                    with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                        with mock.patch.object(ocioso, "http_json", side_effect=fake_http):
                            with self.assertRaises(ocioso.OciosoError):
                                ocioso.cmd_submit(args)
                self.assertEqual([m for m, _ in calls], ["POST", "POST"])

    def test_build_task_payload_rejects_bool_and_blank_fields(self) -> None:
        base_kwargs = {
            "modo": "gpu",
            "modelo": "RTX 3090",
            "vram_gb": 24,
            "imagem": "nvidia/cuda:12.4.1-runtime-ubuntu22.04",
            "comando": "nvidia-smi",
            "limite_min": 10,
            "aparelho_id": None,
        }
        invalid_overrides: tuple[dict[str, object], ...] = (
            {"limite_min": True},
            {"limite_min": False},
            {"limite_min": "10"},
            {"vram_gb": True},
            {"vram_gb": False},
            {"vram_gb": "24"},
            {"imagem": ""},
            {"imagem": "   \t\n"},
            {"imagem": None},
            {"comando": ""},
            {"comando": "   \t\n"},
            {"comando": None},
        )
        for override in invalid_overrides:
            with self.subTest(override=override):
                ns = argparse.Namespace(**{**base_kwargs, **override})
                with self.assertRaises(ocioso.OciosoError):
                    ocioso.build_task_payload(ns)

    def test_validate_base_url_rejects_malformed_and_credentials_fail_closed(self) -> None:
        """Vetor 1 fail-closed: rejeita URL sem host, credenciais, query/fragmento, porta invalida e controle."""
        bad_urls = (
            "",
            "   ",
            "https://",
            "https:///api",
            "https://user:oc_secret123456@ocioso.genesisinnovation.io",
            "https://ocioso.genesisinnovation.io?debug=1",
            "https://ocioso.genesisinnovation.io#frag",
            "https://ocioso.genesisinnovation.io;param=1",
            "https://ocioso.genesisinnovation.io:notaport",
            "https://ocioso.genesisinnovation.io\n",
            " https://ocioso.genesisinnovation.io",
            "http://example.com",
        )
        for bad in bad_urls:
            with self.subTest(url=bad):
                with self.assertRaises(ocioso.OciosoError):
                    ocioso.validate_base_url(bad)
        self.assertEqual(
            ocioso.validate_base_url("https://ocioso.genesisinnovation.io/"),
            "https://ocioso.genesisinnovation.io",
        )
        self.assertEqual(
            ocioso.validate_base_url("http://[::1]:8080/"),
            "http://[::1]:8080",
        )

    def test_write_manifest_enforces_path_confinement_and_existing_files(self) -> None:
        """Vetor 2 fail-closed: confinamento de caminhos via helper compartilhado e erro em arquivo ausente."""
        with tempfile.TemporaryDirectory() as outer_tmp:
            outer = Path(outer_tmp)
            secret = outer / "secret.txt"
            secret.write_text("segredo\n", encoding="utf-8")
            out = outer / "out"
            out.mkdir()
            (out / "quote.json").write_text("{}\n", encoding="utf-8")
            escaped_link = out / "escape_link.txt"
            escaped_link.symlink_to(secret)

            for bad_name in (
                "../secret.txt",
                str(secret),
                "escape_link.txt",
                "quote.json\x00",
                "quote.json\nfake",
                ".",
                "",
                "missing.json",
            ):
                with self.subTest(filename=bad_name):
                    with self.assertRaises(ocioso.OciosoError):
                        ocioso.write_manifest(out, [bad_name])

            manifest = ocioso.write_manifest(out, ["quote.json"])
            self.assertTrue(manifest.is_file())
            self.assertIn("quote.json", manifest.read_text(encoding="utf-8"))

    def test_declarative_frozen_dataclasses_and_quote_price_lock_fail_closed(self) -> None:
        """Vetor 3 fail-closed: dataclasses congeladas e trava obrigatoria de preco/saldo/orcamento."""
        from dataclasses import FrozenInstanceError

        req = ocioso.OciosoTaskRequest(
            modo="gpu",
            imagem="nvidia/cuda:12.4.1-runtime-ubuntu22.04",
            comando="nvidia-smi",
            limite_min=5,
            modelo="RTX 3090",
            vram_gb=24,
        )
        self.assertTrue(ocioso.OciosoTaskRequest.strict)
        self.assertEqual(ocioso.OciosoTaskRequest.extra, "forbid")
        with self.assertRaises(FrozenInstanceError):
            req.limite_min = 10  # type: ignore[misc]

        for bad_kwargs in (
            {"modo": "invalido", "imagem": "img", "comando": "cmd", "limite_min": 5},
            {"modo": "ci", "imagem": " ", "comando": "cmd", "limite_min": 5},
            {"modo": "ci", "imagem": "img", "comando": "", "limite_min": 5},
            {"modo": "ci", "imagem": "img", "comando": "cmd", "limite_min": True},
            {"modo": "ci", "imagem": "img", "comando": "cmd", "limite_min": 0},
            {"modo": "gpu", "imagem": "img", "comando": "cmd", "limite_min": 5},
            {
                "modo": "gpu",
                "imagem": "img",
                "comando": "cmd",
                "limite_min": 5,
                "modelo": "A100",
                "vram_gb": True,
            },
        ):
            with self.subTest(task_kwargs=bad_kwargs):
                with self.assertRaises(ocioso.OciosoError):
                    ocioso.OciosoTaskRequest(**bad_kwargs)  # type: ignore[arg-type]

        qc = ocioso.OciosoQuoteCheck.from_quote(
            {"preco_h_cent": 39, "preco_gb_cent": 50, "total_max_cent": 120, "saldo_ok": True}
        )
        self.assertTrue(ocioso.OciosoQuoteCheck.strict)
        self.assertEqual(ocioso.OciosoQuoteCheck.extra, "forbid")
        with self.assertRaises(FrozenInstanceError):
            qc.preco_h_cent = 1  # type: ignore[misc]

        bad_quotes = (
            {"preco_gb_cent": 50, "total_max_cent": 100},
            {"preco_h_cent": 39, "total_max_cent": 100},
            {"preco_h_cent": None, "preco_gb_cent": 50},
            {"preco_h_cent": True, "preco_gb_cent": 50},
            {"preco_h_cent": -1, "preco_gb_cent": 50},
            {"preco_h_cent": 39, "preco_gb_cent": "50"},
            {"preco_h_cent": 39, "preco_gb_cent": 50, "saldo_ok": "false"},
            {"preco_h_cent": 39, "preco_gb_cent": 50, "saldo_ok": 0},
        )
        for bad_quote in bad_quotes:
            with self.subTest(quote=bad_quote):
                calls: list[str] = []

                def fake_http(
                    method: str, url: str, *, api_key=None, body=None, timeout=30, _q=bad_quote
                ):
                    calls.append(url)
                    return _q

                with tempfile.TemporaryDirectory() as tmp:
                    with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                        with mock.patch.object(ocioso, "http_json", side_effect=fake_http):
                            with self.assertRaises(ocioso.OciosoError):
                                ocioso.cmd_submit(
                                    ocioso.build_parser().parse_args(
                                        [
                                            "submit",
                                            "--comando",
                                            "nvidia-smi",
                                            "--output-dir",
                                            tmp,
                                            "--confirm-price",
                                        ]
                                    )
                                )
                    self.assertEqual(len(calls), 1)
                    self.assertTrue((Path(tmp) / "MANIFEST.sha256").is_file())

    def test_poll_timeout_and_task_id_injection_fail_closed(self) -> None:
        """Vetor 4 fail-closed: rejeita task_id com path traversal/query e falha fechado no timeout de polling."""
        for bad_id in (
            "",
            " ",
            "../orcamento",
            "t-1/cancelar",
            "t-1?x=1",
            "t-1#frag",
            "t..1",
            ".hidden",
        ):
            with self.subTest(bad_task_id=bad_id):
                with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                    with mock.patch.object(ocioso, "http_json") as mock_http:
                        with self.assertRaises(ocioso.OciosoError):
                            ocioso.cmd_status(
                                ocioso.build_parser().parse_args(["status", "--task-id", bad_id])
                            )
                        mock_http.assert_not_called()

        def fake_never_finishes(method: str, url: str, *, api_key=None, body=None, timeout=30):
            if url.endswith("/api/tarefas/orcamento"):
                return {
                    "preco_h_cent": 39,
                    "preco_gb_cent": 50,
                    "total_max_cent": 120,
                    "saldo_ok": True,
                }
            return {"id": "t-99", "estado": "executando", "log": "rodando\n"}

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"OCIOSO_API_KEY": "oc_test_secret_123456"}):
                with mock.patch.object(ocioso, "http_json", side_effect=fake_never_finishes):
                    with mock.patch.object(ocioso.time, "sleep", return_value=None):
                        with mock.patch.object(ocioso.time, "monotonic", side_effect=[0.0, 2.0]):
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
                                            "--poll",
                                            "--poll-interval-seconds",
                                            "0.1",
                                            "--poll-timeout-seconds",
                                            "1.0",
                                        ]
                                    )
                                )
            self.assertIn("timeout", str(ctx.exception))
            self.assertTrue((Path(tmp) / "task.json").is_file())
            self.assertTrue((Path(tmp) / "MANIFEST.sha256").is_file())

    def test_shared_path_confinement_loads_cleanly_via_spec_from_file_location(self) -> None:
        """Garante que ocioso_runner e run_gpu_validation reutilizam path_confinement sem sys.path previo."""
        import subprocess

        probe = (
            "import importlib.util, pathlib, sys; "
            f"p = pathlib.Path({str(RUNNER_PATH)!r}); "
            "sys.path = [x for x in sys.path if 'ops/gpu' not in x]; "
            "spec = importlib.util.spec_from_file_location('ocioso_iso', p); "
            "mod = importlib.util.module_from_spec(spec); "
            "sys.modules['ocioso_iso'] = mod; "
            "spec.loader.exec_module(mod); "
            "assert mod.resolve_confined_path.__module__ == 'path_confinement'; "
            "print('OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", probe],
            cwd="/tmp",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_validate_base_url_rejects_empty_and_zero_ports_with_and_without_arkhe_runtime(
        self,
    ) -> None:
        """Teste consumidor fail-first: rejeita portas vazias/zero em SSOT e fallback stdlib sob python3 -O."""
        import subprocess

        invalid_port_urls = (
            "https://api.ocioso.example:",
            "https://api.ocioso.example:0",
            "http://127.0.0.1:0",
            "http://[::1]:",
            "http://[::1]:0",
            "https://api.ocioso.example:65536",
            "https://api.ocioso.example?",
            "https://api.ocioso.example#",
        )
        for bad_url in invalid_port_urls:
            with self.subTest(in_process_url=bad_url):
                with self.assertRaises(ocioso.OciosoError):
                    ocioso.validate_base_url(bad_url)

        runtime_dir = str(REPO_ROOT / "cognition" / "arkhe-runtime")
        probe_template = (
            "import importlib.util, pathlib, sys\n"
            "block_runtime = {block_runtime!r}\n"
            "if block_runtime:\n"
            "    class _BlockArkheRuntime:\n"
            "        def find_spec(self, fullname, path=None, target=None):\n"
            "            if fullname == 'arkhe_runtime' or fullname.startswith('arkhe_runtime.'):\n"
            "                raise ImportError('arkhe_runtime bloqueado para teste de fallback')\n"
            "            return None\n"
            "    sys.meta_path.insert(0, _BlockArkheRuntime())\n"
            "    sys.path = [p for p in sys.path if 'arkhe-runtime' not in p]\n"
            "else:\n"
            "    sys.path.insert(0, {runtime_dir!r})\n"
            "spec = importlib.util.spec_from_file_location('ocioso_ssot_probe', pathlib.Path({runner_path!r}))\n"
            "if spec is None or spec.loader is None:\n"
            "    raise SystemExit('spec invalido')\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "sys.modules['ocioso_ssot_probe'] = mod\n"
            "spec.loader.exec_module(mod)\n"
            "if block_runtime:\n"
            "    if getattr(mod, '_ssot_validate_http_url_syntax', object()) is not None:\n"
            "        raise SystemExit('fallback deveria ter _ssot_validate_http_url_syntax=None')\n"
            "else:\n"
            "    from arkhe_runtime.http_egress import validate_http_url_syntax as ssot_fn\n"
            "    if getattr(mod, '_ssot_validate_http_url_syntax', None) is not ssot_fn:\n"
            "        raise SystemExit('esperada delegacao direta a arkhe_runtime.http_egress.validate_http_url_syntax')\n"
            "invalid = {invalid_urls!r}\n"
            "for bad in invalid:\n"
            "    try:\n"
            "        mod.validate_base_url(bad)\n"
            "    except mod.OciosoError:\n"
            "        continue\n"
            "    raise SystemExit(f'URL invalida aceita: {{bad!r}}')\n"
            "valid_cases = (\n"
            "    ('https://ocioso.genesisinnovation.io/', 'https://ocioso.genesisinnovation.io'),\n"
            "    ('http://127.0.0.1:8080/', 'http://127.0.0.1:8080'),\n"
            "    ('http://[::1]:8080/', 'http://[::1]:8080'),\n"
            ")\n"
            "for raw_ok, expected_ok in valid_cases:\n"
            "    got = mod.validate_base_url(raw_ok)\n"
            "    if got != expected_ok:\n"
            "        raise SystemExit(f'URL valida divergente: {{got!r}} != {{expected_ok!r}}')\n"
            "print('OK')\n"
        )

        for mode, block_runtime in (("with_arkhe_runtime", False), ("without_arkhe_runtime", True)):
            with self.subTest(mode=mode):
                env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
                if not block_runtime:
                    env["PYTHONPATH"] = runtime_dir
                probe = probe_template.format(
                    block_runtime=block_runtime,
                    runtime_dir=runtime_dir,
                    runner_path=str(RUNNER_PATH),
                    invalid_urls=invalid_port_urls,
                )
                proc = subprocess.run(
                    [sys.executable, "-O", "-c", probe],
                    cwd="/tmp",
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"modo={mode} stdout={proc.stdout!r} stderr={proc.stderr!r}",
                )
                self.assertEqual(proc.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()

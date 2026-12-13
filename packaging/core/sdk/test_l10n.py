"""Unit tests for packaging/core/sdk/arkhe_l10n.py, arkhe_sdk.py, and Gate 0 audit scripts."""

from __future__ import annotations

import http.server
import importlib.util
import io
import json
import os
import re
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

SDK_DIR = Path(__file__).resolve().parent
CORE_DIR = SDK_DIR.parent
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

import arkhe_l10n  # noqa: E402
import arkhe_sdk  # noqa: E402


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


PACKAGE_BUYER_KIT = _load_module("package_buyer_kit", CORE_DIR / "scripts" / "package_buyer_kit.py")
VERIFY_RELEASE = _load_module("verify_release", CORE_DIR / "scripts" / "verify_release.py")
AUDIT_RECEIPT = _load_module("audit_receipt", CORE_DIR / "audit_receipt.py")

PT_PT_FORBIDDEN = ("ficheiro", "registo", "artefacto", "controlo", "utilizador")
PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)(?:![rsa])?\}")


class ArkheL10nTests(unittest.TestCase):
    def test_catalog_parity_and_pt_br_hygiene(self) -> None:
        pt = arkhe_l10n.CATALOG["pt-BR"]
        en = arkhe_l10n.CATALOG["en-US"]
        self.assertEqual(set(pt.keys()), set(en.keys()))
        self.assertGreaterEqual(len(pt), 60)
        for key, pt_val in pt.items():
            en_val = en[key]
            self.assertTrue(pt_val.strip(), f"empty pt-BR value for {key}")
            self.assertTrue(en_val.strip(), f"empty en-US value for {key}")
            self.assertEqual(
                set(PLACEHOLDER_RE.findall(pt_val)),
                set(PLACEHOLDER_RE.findall(en_val)),
                f"placeholder mismatch for {key}",
            )
            lowered = pt_val.lower()
            for bad in PT_PT_FORBIDDEN:
                self.assertNotIn(bad, lowered, f"pt-PT term {bad!r} found in {key}: {pt_val}")

    def test_locale_resolution_precedence(self) -> None:
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(arkhe_l10n.resolve_locale(), "pt-BR")
        with unittest.mock.patch.dict(os.environ, {"LANG": "en_US.UTF-8"}, clear=True):
            self.assertEqual(arkhe_l10n.resolve_locale(), "en-US")
        with unittest.mock.patch.dict(
            os.environ, {"ARKHE_LANG": "pt-BR", "LANG": "en_US.UTF-8"}, clear=True
        ):
            self.assertEqual(arkhe_l10n.resolve_locale(), "pt-BR")
        with unittest.mock.patch.dict(
            os.environ, {"ARKHE_LANG": "pt-BR", "LANG": "pt_BR.UTF-8"}, clear=True
        ):
            self.assertEqual(arkhe_l10n.resolve_locale("en-US"), "en-US")
        with unittest.mock.patch.dict(os.environ, {"LANG": "C.UTF-8"}, clear=True):
            self.assertEqual(arkhe_l10n.resolve_locale(), "pt-BR")

    def test_sdk_mcp_read_errors_localized(self) -> None:
        with unittest.mock.patch.dict(os.environ, {"ARKHE_LANG": "pt-BR"}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "encerrou stdout"):
                arkhe_sdk._read(io.BytesIO(b""))
            with self.assertRaisesRegex(RuntimeError, "Content-Length"):
                arkhe_sdk._read(io.BytesIO(b"\r\n"))
        with unittest.mock.patch.dict(os.environ, {"ARKHE_LANG": "en-US"}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "closed stdout"):
                arkhe_sdk._read(io.BytesIO(b""))
            with self.assertRaisesRegex(RuntimeError, "missing Content-Length"):
                arkhe_sdk._read(io.BytesIO(b"\r\n"))

    def test_sdk_verify_http_sends_accept_language_and_parses_structured_error(self) -> None:
        observed_headers: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                lang = self.headers.get("Accept-Language", "")
                observed_headers.append(lang)
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length)
                if lang.startswith("en"):
                    payload = {
                        "code": "AUTH_REQUIRED",
                        "error": "Caller authentication required.",
                        "message": "Caller authentication required.",
                    }
                    content_lang = "en-US"
                else:
                    payload = {
                        "code": "AUTH_REQUIRED",
                        "error": "Autenticação do chamador obrigatória.",
                        "message": "Autenticação do chamador obrigatória.",
                    }
                    content_lang = "pt-BR"
                raw = json.dumps(payload).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Language", content_lang)
                self.send_header("Vary", "Accept-Language")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            with unittest.mock.patch.dict(os.environ, {}, clear=True):
                with self.assertRaises(RuntimeError) as ctx_pt:
                    arkhe_sdk.verify_http(url, {}, {}, "gate0-lab")
                self.assertIn("AUTH_REQUIRED", str(ctx_pt.exception))
                self.assertIn("Autenticação do chamador obrigatória", str(ctx_pt.exception))

            with self.assertRaises(RuntimeError) as ctx_en:
                arkhe_sdk.verify_http(url, {}, {}, "gate0-lab", accept_language="en-US")
            self.assertIn("AUTH_REQUIRED", str(ctx_en.exception))
            self.assertIn("Caller authentication required", str(ctx_en.exception))
            self.assertEqual(observed_headers, ["pt-BR", "en-US"])
        finally:
            server.shutdown()
            server.server_close()

    def test_scripts_localize_errors_in_pt_br_and_en_us(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_file = root / "leak.secret"
            secret_file.write_text("x", encoding="utf-8")

            with unittest.mock.patch.dict(os.environ, {"ARKHE_LANG": "pt-BR"}, clear=False):
                with self.assertRaisesRegex(RuntimeError, "RECUSADO: nome de arquivo secreto"):
                    PACKAGE_BUYER_KIT.assert_no_secrets(root)
                with self.assertRaisesRegex(RuntimeError, "segredo privado encontrado no kit"):
                    VERIFY_RELEASE.verify_no_secrets(root)
                with self.assertRaisesRegex(ValueError, "Passo de prova Merkle malformado"):
                    AUDIT_RECEIPT.fold("abc", 0, ["X:bad"])

            with unittest.mock.patch.dict(os.environ, {"ARKHE_LANG": "en-US"}, clear=False):
                with self.assertRaisesRegex(RuntimeError, "REFUSED: secret filename detected"):
                    PACKAGE_BUYER_KIT.assert_no_secrets(root)
                with self.assertRaisesRegex(RuntimeError, "Private secret filename found"):
                    VERIFY_RELEASE.verify_no_secrets(root)
                with self.assertRaisesRegex(ValueError, "Malformed Merkle proof step"):
                    AUDIT_RECEIPT.fold("abc", 0, ["X:bad"])


if __name__ == "__main__":
    unittest.main()

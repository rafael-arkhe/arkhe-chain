#!/usr/bin/env python3
"""Security and regression tests for Catedral OS v9.8 orchestrator."""

import base64
import hashlib
import hmac
import http.client
import http.server
import json
import os
import stat
import tempfile
import threading
import time
import unittest
from html.parser import HTMLParser

import catedral_os.orchestration.cathedral_orchestrator as co
from catedral_os.orchestration.network_orchestrator import NetworkConfig, NetworkOrchestrator


class _ThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class TestSecretAndJWT(unittest.TestCase):
    def test_no_hardcoded_secret_literal_in_source(self):
        source_path = co.__file__
        with open(source_path, encoding="utf-8") as f:
            source = f.read()
        self.assertNotIn("catedral_super_secret_key_v98", source)
        self.assertIsInstance(co.SECRET_KEY, bytes)
        self.assertGreaterEqual(len(co.SECRET_KEY), 32)

    def test_load_secret_key_from_env_or_random(self):
        old = os.environ.get("CATHEDRAL_JWT_SECRET")
        try:
            os.environ.pop("CATHEDRAL_JWT_SECRET", None)
            k1 = co._load_secret_key()
            k2 = co._load_secret_key()
            self.assertIsInstance(k1, bytes)
            self.assertEqual(len(k1), 32)
            self.assertNotEqual(k1, k2)

            os.environ["CATHEDRAL_JWT_SECRET"] = "runtime-configured-secret-value"
            k3 = co._load_secret_key()
            self.assertEqual(k3, b"runtime-configured-secret-value")
        finally:
            if old is None:
                os.environ.pop("CATHEDRAL_JWT_SECRET", None)
            else:
                os.environ["CATHEDRAL_JWT_SECRET"] = old

    def test_valid_token_accepted(self):
        token = co.JWTManager.create_token({"user": "architect", "exp": time.time() + 60})
        self.assertTrue(co.JWTManager.verify_token(token))

    def test_expired_token_rejected(self):
        expired_1 = co.JWTManager.create_token({"user": "architect", "exp": 1})
        self.assertFalse(co.JWTManager.verify_token(expired_1))

        expired_now = co.JWTManager.create_token({"user": "architect", "exp": time.time() - 0.1})
        self.assertFalse(co.JWTManager.verify_token(expired_now))

    def test_invalid_exp_claims_rejected(self):
        for payload in (
            {"user": "architect"},
            {"user": "architect", "exp": None},
            {"user": "architect", "exp": "9999999999"},
            {"user": "architect", "exp": True},
            {"user": "architect", "exp": False},
        ):
            token = co.JWTManager.create_token(payload)
            self.assertFalse(co.JWTManager.verify_token(token), msg=f"Should reject {payload}")

    def test_tampered_payload_or_signature_rejected(self):
        token = co.JWTManager.create_token({"user": "architect", "exp": time.time() + 300})
        header_b64, payload_b64, sig_b64 = token.split(".")

        forged_payload = co.JWTManager._base64_url_encode(
            json.dumps({"user": "root", "exp": time.time() + 99999})
        )
        self.assertFalse(co.JWTManager.verify_token(f"{header_b64}.{forged_payload}.{sig_b64}"))

        tampered_sig = ("A" if sig_b64[0] != "A" else "B") + sig_b64[1:]
        self.assertFalse(co.JWTManager.verify_token(f"{header_b64}.{payload_b64}.{tampered_sig}"))

    def test_non_hs256_algorithm_rejected(self):
        for alg in ("none", "HS512", "RS256", None):
            header = {"typ": "JWT"} if alg is None else {"alg": alg, "typ": "JWT"}
            header_b64 = co.JWTManager._base64_url_encode(json.dumps(header))
            payload_b64 = co.JWTManager._base64_url_encode(
                json.dumps({"user": "architect", "exp": time.time() + 300})
            )
            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            sig = hmac.new(co._get_secret_bytes(), signing_input, hashlib.sha256).digest()
            sig_b64 = co.JWTManager._base64_url_encode_bytes(sig)
            self.assertFalse(co.JWTManager.verify_token(f"{header_b64}.{payload_b64}.{sig_b64}"))

    def test_malformed_tokens_rejected(self):
        for bad in ("", "abc", "a.b", "a.b.c.d", "not-base64.not-base64.sig", None, 123):
            self.assertFalse(co.JWTManager.verify_token(bad))


class TestCathedralHTTPServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.core = co.CathedralV98Core(prolog_file="nonexistent_stub.pl")
        cls.wormgraph = co.WormGraph()
        cls.network = NetworkOrchestrator(NetworkConfig())
        cls.network.start()

        co.CathedralV98Handler.core = cls.core
        co.CathedralV98Handler.wormgraph = cls.wormgraph
        co.CathedralV98Handler.network = cls.network

        cls.server = _ThreadingHTTPServer(("127.0.0.1", 0), co.CathedralV98Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.network.shutdown()

    def setUp(self):
        self._saved_admin = os.environ.get("CATHEDRAL_ADMIN")
        self._saved_pass = os.environ.get("CATHEDRAL_PASS")
        self._saved_cors = os.environ.get("CATHEDRAL_CORS_ORIGINS")
        os.environ.pop("CATHEDRAL_ADMIN", None)
        os.environ.pop("CATHEDRAL_PASS", None)
        os.environ.pop("CATHEDRAL_CORS_ORIGINS", None)

    def tearDown(self):
        if self._saved_admin is None:
            os.environ.pop("CATHEDRAL_ADMIN", None)
        else:
            os.environ["CATHEDRAL_ADMIN"] = self._saved_admin
        if self._saved_pass is None:
            os.environ.pop("CATHEDRAL_PASS", None)
        else:
            os.environ["CATHEDRAL_PASS"] = self._saved_pass
        if self._saved_cors is None:
            os.environ.pop("CATHEDRAL_CORS_ORIGINS", None)
        else:
            os.environ["CATHEDRAL_CORS_ORIGINS"] = self._saved_cors

    def _request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        req_headers = dict(headers or {})
        payload = None
        if body is not None:
            if isinstance(body, (dict, list)):
                payload = json.dumps(body).encode("utf-8")
                req_headers.setdefault("Content-Type", "application/json")
            elif isinstance(body, str):
                payload = body.encode("utf-8")
            else:
                payload = body
        conn.request(method, path, body=payload, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = dict(resp.getheaders())
        conn.close()
        return resp.status, raw, resp_headers

    def test_get_login_rejected_without_token(self):
        status, body, headers = self._request("GET", "/api/login")
        self.assertIn(status, (401, 405))
        self.assertNotIn("token", body)
        if status == 405:
            self.assertEqual(headers.get("Allow"), "POST")

    def test_post_login_fails_closed_when_unconfigured(self):
        status, body, _ = self._request(
            "POST", "/api/login", body={"username": "admin", "password": "secret"}
        )
        self.assertEqual(status, 401)
        self.assertNotIn("token", body)

    def test_post_login_credential_validation(self):
        os.environ["CATHEDRAL_ADMIN"] = "operator"
        os.environ["CATHEDRAL_PASS"] = "s3cr3t-passphrase"

        # Missing credentials
        status, body, _ = self._request("POST", "/api/login", body={})
        self.assertEqual(status, 401)
        self.assertNotIn("token", body)

        # Wrong password
        status, body, _ = self._request(
            "POST", "/api/login", body={"username": "operator", "password": "wrong"}
        )
        self.assertEqual(status, 401)
        self.assertNotIn("token", body)

        # Wrong username
        status, body, _ = self._request(
            "POST", "/api/login", body={"username": "wrong", "password": "s3cr3t-passphrase"}
        )
        self.assertEqual(status, 401)
        self.assertNotIn("token", body)

        # Valid JSON credentials
        status, body, _ = self._request(
            "POST", "/api/login", body={"username": "operator", "password": "s3cr3t-passphrase"}
        )
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertIn("token", data)
        self.assertTrue(co.JWTManager.verify_token(data["token"]))

        # Valid Basic auth on POST /api/login
        basic = base64.b64encode(b"operator:s3cr3t-passphrase").decode("ascii")
        status, body, _ = self._request(
            "POST", "/api/login", headers={"Authorization": f"Basic {basic}"}
        )
        self.assertEqual(status, 200)
        self.assertTrue(co.JWTManager.verify_token(json.loads(body)["token"]))

    def test_protected_endpoints_auth_and_schemas(self):
        os.environ["CATHEDRAL_ADMIN"] = "operator"
        os.environ["CATHEDRAL_PASS"] = "s3cr3t-passphrase"
        status, body, _ = self._request(
            "POST", "/api/login", body={"username": "operator", "password": "s3cr3t-passphrase"}
        )
        self.assertEqual(status, 200)
        valid_token = json.loads(body)["token"]
        expired_token = co.JWTManager.create_token({"user": "architect", "exp": 1})

        # Unauthenticated and expired requests rejected with 401
        for method, path, payload in (
            ("GET", "/api/health", None),
            ("GET", "/api/metrics", None),
            ("GET", "/api/ledger", None),
            ("GET", "/api/eclipse", None),
            ("POST", "/api/think", {"input": "hello"}),
            ("POST", "/api/manifest_iccid", {"iccid": "89441111222233334446"}),
            ("POST", "/api/network/stream", {"content": "test", "quality": "6DoF"}),
        ):
            st_noauth, _, _ = self._request(method, path, body=payload)
            self.assertEqual(st_noauth, 401, msg=f"{method} {path} without auth")

            st_exp, _, _ = self._request(
                method, path, body=payload, headers={"Authorization": f"Bearer {expired_token}"}
            )
            self.assertEqual(st_exp, 401, msg=f"{method} {path} with expired token")

        # Valid token succeeds with expected JSON schemas
        auth_header = {"Authorization": f"Bearer {valid_token}"}

        st, body, _ = self._request("GET", "/api/health", headers=auth_header)
        self.assertEqual(st, 200)
        health = json.loads(body)
        self.assertEqual(health["status"], "online")
        self.assertEqual(health["version"], "9.8")

        st, body, _ = self._request("GET", "/api/metrics", headers=auth_header)
        self.assertEqual(st, 200)
        self.assertIn("iterations", json.loads(body))

        st, body, _ = self._request("GET", "/api/ledger", headers=auth_header)
        self.assertEqual(st, 200)
        self.assertIsInstance(json.loads(body), list)

        st, body, _ = self._request("GET", "/api/eclipse", headers=auth_header)
        self.assertEqual(st, 200)
        self.assertIn("status", json.loads(body))

        st, body, _ = self._request(
            "POST", "/api/think", body={"input": "status"}, headers=auth_header
        )
        self.assertEqual(st, 200)
        think_resp = json.loads(body)
        self.assertIn("output", think_resp)
        self.assertIn("status", think_resp)

        st, body, _ = self._request(
            "POST",
            "/api/manifest_iccid",
            body={"iccid": "89441111222233334446"},
            headers=auth_header,
        )
        self.assertEqual(st, 200)
        self.assertIn("status", json.loads(body))

        st, body, _ = self._request(
            "POST",
            "/api/network/stream",
            body={"content": "holo", "quality": "6DoF"},
            headers=auth_header,
        )
        self.assertEqual(st, 200)
        stream_resp = json.loads(body)
        self.assertIn("stream_id", stream_resp)
        self.assertIn("nodes", stream_resp)
        self.assertIn("latency_ms", stream_resp)

    def test_static_allowlist_blocks_source_and_keys(self):
        valid_token = co.JWTManager.create_token({"user": "architect", "exp": time.time() + 300})
        auth_header = {"Authorization": f"Bearer {valid_token}"}

        # Root serves clareira_fractal.html
        st, body, headers = self._request("GET", "/")
        self.assertEqual(st, 200)
        self.assertIn("Catedral OS v9.8", body)
        self.assertIn("text/html", headers.get("Content-Type", ""))

        # Shared accessibility assets are served with correct MIME types
        st_js, body_js, headers_js = self._request("GET", "/shared/dashboard_a11y_controls.js")
        self.assertEqual(st_js, 200)
        self.assertIn("ArkheDashboardA11y", body_js)
        self.assertIn("javascript", headers_js.get("Content-Type", ""))

        st_css, body_css, headers_css = self._request("GET", "/shared/dashboard_a11y_controls.css")
        self.assertEqual(st_css, 200)
        self.assertIn(".arkhe-a11y-bar", body_css)
        self.assertIn("text/css", headers_css.get("Content-Type", ""))

        # Source files, keys, and traversal paths return 404 even with valid token
        for forbidden in (
            "/cathedral_orchestrator.py",
            "/server.key",
            "/server.crt",
            "/agi_core.pl",
            "/../cathedral_orchestrator.py",
            "/cathedral_orchestrator.py?download=1",
            "/shared/other.js",
            "/shared/../catedral_dashboard.html",
            "/shared/../../README.md",
        ):
            st_unauth, _, _ = self._request("GET", forbidden)
            self.assertEqual(st_unauth, 404, msg=f"Unauth {forbidden}")
            st_auth, _, _ = self._request("GET", forbidden, headers=auth_header)
            self.assertEqual(st_auth, 404, msg=f"Auth {forbidden}")

    def test_iccid_form_accessibility_markup(self):
        class _ElementAttrCollector(HTMLParser):
            def __init__(self):
                super().__init__()
                self.elements = {}

            def handle_starttag(self, tag, attrs):
                attr_map = dict(attrs)
                el_id = attr_map.get("id")
                if el_id:
                    self.elements[el_id] = (tag, attr_map)

        st, body, _ = self._request("GET", "/")
        self.assertEqual(st, 200)

        parser = _ElementAttrCollector()
        parser.feed(body)

        self.assertIn("iccid-form", parser.elements)
        form_tag, form_attrs = parser.elements["iccid-form"]
        self.assertEqual(form_tag, "form")
        self.assertIn("novalidate", form_attrs)

        self.assertIn("iccid-input", parser.elements)
        input_tag, input_attrs = parser.elements["iccid-input"]
        self.assertEqual(input_tag, "input")
        self.assertEqual(input_attrs.get("aria-describedby"), "luhn-status manifest-result")
        self.assertEqual(input_attrs.get("aria-invalid"), "false")
        self.assertIn("required", input_attrs)

        for status_id in ("luhn-status", "manifest-result"):
            self.assertIn(status_id, parser.elements)
            _, status_attrs = parser.elements[status_id]
            self.assertEqual(status_attrs.get("role"), "status")
            self.assertEqual(status_attrs.get("aria-live"), "polite")

    def test_handler_does_not_inherit_simple_http_handler(self):
        self.assertFalse(issubclass(co.CathedralV98Handler, http.server.SimpleHTTPRequestHandler))
        self.assertTrue(issubclass(co.CathedralV98Handler, http.server.BaseHTTPRequestHandler))

    def test_parse_cors_origins_rejects_wildcards_and_malformed_entries(self):
        self.assertEqual(co._parse_cors_origins(None), ())
        self.assertEqual(co._parse_cors_origins(""), ())
        self.assertEqual(
            co._parse_cors_origins(
                "*, https://*.example.com, example.com, ftp://example.com, "
                "https://example.com/, https://example.com/path, https://example.com?a=1, "
                "https://example.com?, https://example.com#frag, https://user:pass@example.com, "
                "https://example.com:badport, https://example.com:, "
                "https://trusted.example, http://localhost:3000, https://trusted.example"
            ),
            ("https://trusted.example", "http://localhost:3000"),
        )

    def test_cors_omits_header_when_allowlist_unset_or_untrusted_origin(self):
        valid_token = co.JWTManager.create_token({"user": "architect", "exp": time.time() + 300})
        auth_headers = {
            "Authorization": f"Bearer {valid_token}",
            "Origin": "https://untrusted.example",
        }

        # Missing CATHEDRAL_CORS_ORIGINS -> no ACAO header on authenticated or unauthenticated routes
        st, _, headers = self._request("GET", "/api/health", headers=auth_headers)
        self.assertEqual(st, 200)
        self.assertIsNone(headers.get("Access-Control-Allow-Origin"))

        st_unauth, _, headers_unauth = self._request(
            "GET", "/api/health", headers={"Origin": "https://untrusted.example"}
        )
        self.assertEqual(st_unauth, 401)
        self.assertIsNone(headers_unauth.get("Access-Control-Allow-Origin"))

        # Wildcard and malformed entries in CATHEDRAL_CORS_ORIGINS are rejected
        os.environ["CATHEDRAL_CORS_ORIGINS"] = "*, https://*.example, untrusted.example"
        st_wc, _, headers_wc = self._request("GET", "/api/health", headers=auth_headers)
        self.assertEqual(st_wc, 200)
        self.assertIsNone(headers_wc.get("Access-Control-Allow-Origin"))

        # Explicit allowlist configured, but request Origin is untrusted
        os.environ["CATHEDRAL_CORS_ORIGINS"] = "https://trusted.example, http://localhost:3000"
        st_untrusted, _, headers_untrusted = self._request(
            "GET", "/api/health", headers=auth_headers
        )
        self.assertEqual(st_untrusted, 200)
        self.assertIsNone(headers_untrusted.get("Access-Control-Allow-Origin"))

    def test_cors_echoes_allowlisted_origin_with_vary_origin(self):
        os.environ["CATHEDRAL_CORS_ORIGINS"] = "*, https://trusted.example, http://localhost:3000"
        valid_token = co.JWTManager.create_token({"user": "architect", "exp": time.time() + 300})

        st, _, headers = self._request(
            "GET",
            "/api/health",
            headers={
                "Authorization": f"Bearer {valid_token}",
                "Origin": "https://trusted.example",
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "https://trusted.example")
        self.assertEqual(headers.get("Vary"), "Origin")

        # Same-origin or non-browser request without Origin header emits no ACAO
        st_no_origin, _, headers_no_origin = self._request(
            "GET", "/api/health", headers={"Authorization": f"Bearer {valid_token}"}
        )
        self.assertEqual(st_no_origin, 200)
        self.assertIsNone(headers_no_origin.get("Access-Control-Allow-Origin"))


class TestTLSCertificateStorage(unittest.TestCase):
    def test_default_tls_dir_outside_static_dir(self):
        static_real = os.path.realpath(co.STATIC_DIR)
        cert_real = os.path.realpath(co.SSL_CERT_FILE)
        key_real = os.path.realpath(co.SSL_KEY_FILE)
        self.assertFalse(cert_real.startswith(static_real + os.sep))
        self.assertFalse(key_real.startswith(static_real + os.sep))

    def test_ensure_tls_certificates_sets_0600_key_permissions(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tls_subdir = os.path.join(tmpdir, "tls")
            cert_path = os.path.join(tls_subdir, "server.crt")
            key_path = os.path.join(tls_subdir, "server.key")

            returned_cert, returned_key = co.ensure_tls_certificates(cert_path, key_path)
            self.assertEqual(returned_cert, cert_path)
            self.assertEqual(returned_key, key_path)
            self.assertTrue(os.path.isfile(cert_path))
            self.assertTrue(os.path.isfile(key_path))

            key_mode = stat.S_IMODE(os.stat(key_path).st_mode)
            self.assertEqual(key_mode, 0o600)
            dir_mode = stat.S_IMODE(os.stat(tls_subdir).st_mode)
            self.assertEqual(dir_mode, 0o700)


if __name__ == "__main__":
    unittest.main()

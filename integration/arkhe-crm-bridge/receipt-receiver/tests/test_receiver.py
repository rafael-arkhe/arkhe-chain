"""End-to-end tests for the hardened OAuth 2.0 CRM receipt receiver service."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

RECEIVER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RECEIVER_DIR))

import server as receiver  # noqa: E402


def _http_request(
    url: str,
    *,
    method: str = "GET",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


class ListLogHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


class ReceiptReceiverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.db_path = self.tmp_path / "receipts.sqlite"
        self.vault_file = self.tmp_path / "vault-oauth.json"
        self.vault_file.write_text(
            json.dumps(
                {
                    "signing_secret": "vault-hmac-signing-secret-at-least-32-bytes-long",
                    "clients": {
                        "sf-outbox-prod": {
                            "secret": "sf-vault-client-secret-01",
                            "scopes": ["receipts:write"],
                        },
                        "sf-readonly": {
                            "secret": "sf-readonly-secret-02",
                            "scopes": ["metrics:read"],
                        },
                    },
                }
            ),
            encoding="utf-8",
        )
        self.alerts: list[dict] = []
        self.log_handler = ListLogHandler()
        self.logger = logging.getLogger(f"test.receiver.{id(self)}")
        self.logger.handlers = [self.log_handler]
        self.logger.propagate = False
        self.logger.setLevel(logging.INFO)
        self._start_server()

    def _start_server(self) -> None:
        cfg = receiver.load_vault_config(db_path=self.db_path, vault_file=self.vault_file)
        self.app = receiver.ReceiptReceiverApp(
            cfg, alert_sink=self.alerts.append, logger=self.logger
        )
        self.httpd = receiver.create_server("127.0.0.1", 0, self.app)
        self.port = self.httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def _stop_server(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def tearDown(self) -> None:
        self._stop_server()
        self.tmp.cleanup()

    def _get_token(
        self,
        client_id: str = "sf-outbox-prod",
        secret: str = "sf-vault-client-secret-01",
        scope: str = "receipts:write",
    ) -> tuple[int, dict]:
        auth = base64.b64encode(f"{client_id}:{secret}".encode()).decode("ascii")
        body = urllib.parse.urlencode({"grant_type": "client_credentials", "scope": scope}).encode(
            "utf-8"
        )
        status, text = _http_request(
            f"{self.base_url}/oauth/token",
            method="POST",
            data=body,
            headers={
                "Authorization": f"Basic {auth}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        return status, json.loads(text)

    def _sample_event(
        self, event_id: str = "evt-001", req_seed: str = "req-1", chk_seed: str = "chk-1"
    ) -> dict[str, str]:
        return {
            "event_id": event_id,
            "request_hash": hashlib.sha256(req_seed.encode()).hexdigest(),
            "checkpoint_hash": hashlib.sha256(chk_seed.encode()).hexdigest(),
            "consumed_at": "2026-10-25T12:00:00.123Z",
        }

    def test_oauth_token_and_durable_deduplication_across_restart(self) -> None:
        status, tok = self._get_token()
        self.assertEqual(status, 200)
        access_token = tok["access_token"]
        payload = json.dumps({"schema": 1, "events": [self._sample_event("evt-persist-1")]}).encode(
            "utf-8"
        )
        headers = {"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"}

        # First delivery commits and returns HTTP 204
        st1, body1 = _http_request(
            f"{self.base_url}/v1/receipts", method="POST", data=payload, headers=headers
        )
        self.assertEqual(st1, 204)
        self.assertEqual(body1, "")
        self.assertEqual(self.app.store.count(), 1)

        # Restart server to verify SQLite persistence
        self._stop_server()
        self._start_server()

        # Re-deliver same event_id with identical hashes -> idempotent HTTP 204 + duplicate metric
        st2, _ = _http_request(
            f"{self.base_url}/v1/receipts", method="POST", data=payload, headers=headers
        )
        self.assertEqual(st2, 204)
        self.assertEqual(self.app.store.count(), 1)

        m_status, metrics_text = _http_request(f"{self.base_url}/metrics")
        self.assertEqual(m_status, 200)
        self.assertIn("arkhe_receipt_duplicates_total 1", metrics_text)
        self.assertIn(
            'arkhe_receipt_requests_total{route="/v1/receipts",status="204"} 1', metrics_text
        )

    def test_rejects_lead_fields_and_never_logs_pii_values(self) -> None:
        _, tok = self._get_token()
        secret_lead_value = "CONFIDENTIAL-LEAD-EMAIL-alice@corp.example"
        bad_event = self._sample_event("evt-lead-pii")
        bad_event["LeadSource"] = secret_lead_value
        payload = json.dumps({"schema": 1, "events": [bad_event]}).encode("utf-8")

        st, body = _http_request(
            f"{self.base_url}/v1/receipts",
            method="POST",
            data=payload,
            headers={
                "Authorization": f"Bearer {tok['access_token']}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st, 400)
        self.assertNotIn(secret_lead_value, body)
        all_logs = "\n".join(self.log_handler.messages)
        self.assertNotIn(secret_lead_value, all_logs)
        self.assertEqual(self.app.store.count(), 0)

    def test_conflict_on_mismatched_hash_rolls_back_and_emits_dead_letter_alert(self) -> None:
        _, tok = self._get_token()
        headers = {
            "Authorization": f"Bearer {tok['access_token']}",
            "Content-Type": "application/json",
        }
        first = json.dumps(
            {"schema": 1, "events": [self._sample_event("evt-dup", "req-a", "chk-a")]}
        ).encode("utf-8")
        st1, _ = _http_request(
            f"{self.base_url}/v1/receipts", method="POST", data=first, headers=headers
        )
        self.assertEqual(st1, 204)

        # Second batch has a new event PLUS a conflicting event -> whole batch must roll back
        second = json.dumps(
            {
                "schema": 1,
                "events": [
                    self._sample_event("evt-should-rollback", "req-new", "chk-new"),
                    self._sample_event("evt-dup", "req-DIFFERENT", "chk-a"),
                ],
            }
        ).encode("utf-8")
        st2, body2 = _http_request(
            f"{self.base_url}/v1/receipts", method="POST", data=second, headers=headers
        )
        self.assertEqual(st2, 409)
        self.assertIn("event_id_conflict", body2)
        # Only evt-dup should exist; evt-should-rollback was rolled back
        self.assertEqual(self.app.store.count(), 1)
        self.assertEqual(len(self.alerts), 1)
        self.assertEqual(self.alerts[0]["category"], "receipt_hash_conflict")
        self.assertEqual(self.alerts[0]["event_id"], "evt-dup")

        # Hardened dead-letter webhook validation: reject metadata/link-local, non-https external, and credentials
        for bad_webhook in [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://alerts.external.example/webhook",
            "https://user:pass@alerts.external.example/webhook",
        ]:
            with self.assertRaises(ValueError, msg=f"Should reject {bad_webhook}"):
                receiver.load_vault_config(
                    db_path=self.db_path,
                    vault_file=self.vault_file,
                    dead_letter_webhook_url=bad_webhook,
                )

        # Verify 3xx webhook redirect is blocked (never followed) AND HTTP_PROXY/HTTPS_PROXY/ALL_PROXY are ignored
        redirect_hits = []
        proxy_hits = []

        class _RedirectWebhookHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                redirect_hits.append(self.path)
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        class _ProxyTrapHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                proxy_hits.append(self.path)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, fmt: str, *args: object) -> None:
                pass

        webhook_srv = HTTPServer(("127.0.0.1", 0), _RedirectWebhookHandler)
        webhook_port = webhook_srv.server_address[1]
        webhook_thread = threading.Thread(target=webhook_srv.serve_forever, daemon=True)
        webhook_thread.start()

        proxy_srv = HTTPServer(("127.0.0.1", 0), _ProxyTrapHandler)
        proxy_port = proxy_srv.server_address[1]
        proxy_thread = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
        proxy_thread.start()
        try:
            cfg_wh = receiver.load_vault_config(
                db_path=self.db_path,
                vault_file=self.vault_file,
                dead_letter_webhook_url=f"http://127.0.0.1:{webhook_port}/alert",
            )
            wh_app = receiver.ReceiptReceiverApp(cfg_wh, logger=self.logger)
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            env_patch = {
                "HTTP_PROXY": proxy_url,
                "HTTPS_PROXY": proxy_url,
                "ALL_PROXY": proxy_url,
                "http_proxy": proxy_url,
                "https_proxy": proxy_url,
                "all_proxy": proxy_url,
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                os.environ.pop("NO_PROXY", None)
                os.environ.pop("no_proxy", None)
                wh_app.emit_dead_letter_alert("receipt_hash_conflict", event_id="evt-dup")
            self.assertEqual(proxy_hits, [], "Dead-letter webhook must ignore HTTP_PROXY/ALL_PROXY")
            self.assertEqual(redirect_hits, ["/alert"])
            self.assertTrue(
                any("dead_letter_webhook_delivery_failed" in m for m in self.log_handler.messages),
                "Expected 302 redirect on dead-letter webhook to be blocked and logged",
            )
        finally:
            webhook_srv.shutdown()
            webhook_srv.server_close()
            webhook_thread.join(timeout=5)
            proxy_srv.shutdown()
            proxy_srv.server_close()
            proxy_thread.join(timeout=5)

    def test_validate_webhook_url_blocks_imds_v6_rfc1918_cgnat_and_dns_rebinding(self) -> None:
        self.assertLessEqual(len(receiver.FORBIDDEN_WEBHOOK_IP_NETWORKS), 8)

        # Public HTTPS webhook resolving to public IP is accepted
        accepted = receiver.validate_webhook_url(
            "https://hooks.public.example/dead-letter",
            resolver=lambda _host, _port: ["93.184.216.34"],
        )
        self.assertEqual(accepted, "https://hooks.public.example/dead-letter")

        # IMDSv6, RFC1918, CGNAT, ULA, Alibaba metadata, NAT64, IPv4-mapped -> rejected
        for bad_url in (
            "https://[fd00:ec2::254]/hook",
            "https://10.0.0.1/hook",
            "https://100.64.0.1/hook",
            "https://100.100.100.200/hook",
            "https://192.168.1.1/hook",
            "https://[fd12::1]/hook",
            "https://[64:ff9b::10.0.0.1]/hook",
            "https://[::ffff:10.0.0.1]/hook",
            "https://[::ffff:169.254.169.254]/hook",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad_url}"):
                receiver.validate_webhook_url(bad_url)

        # DNS rebinding to private, CGNAT, IMDSv6, loopback, mixed or empty -> rejected
        for resolved_ips in (
            ["10.0.0.1"],
            ["100.64.0.1"],
            ["fd00:ec2::254"],
            ["fd12::1"],
            ["127.0.0.1"],
            ["93.184.216.34", "192.168.0.10"],
            [],
        ):
            with self.assertRaises(
                ValueError, msg=f"Should reject DNS rebinding to {resolved_ips}"
            ):
                receiver.validate_webhook_url(
                    "https://rebind.example/hook",
                    resolver=lambda _host, _port, ips=resolved_ips: ips,
                )

        # DNS resolution failure -> fail-closed
        def _failing_resolver(_host: str, _port: int) -> list[str]:
            raise socket.gaierror("Name or service not known")

        with self.assertRaises(ValueError):
            receiver.validate_webhook_url(
                "https://unresolvable.example/hook", resolver=_failing_resolver
            )

        # Explicit loopback rejected when allow_loopback=False
        with self.assertRaises(ValueError):
            receiver.validate_webhook_url("http://127.0.0.1:8080/alert", allow_loopback=False)

    def test_enforces_oauth_auth_and_scope(self) -> None:
        # Missing bearer -> 401
        payload = json.dumps({"schema": 1, "events": [self._sample_event("evt-unauth")]}).encode(
            "utf-8"
        )
        st, _ = _http_request(
            f"{self.base_url}/v1/receipts",
            method="POST",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(st, 401)

        # Wrong client secret -> 401
        st_bad, _ = self._get_token("sf-outbox-prod", "wrong-secret")
        self.assertEqual(st_bad, 401)

        # Valid token with wrong scope -> 403
        st_ro, tok_ro = self._get_token(
            "sf-readonly", "sf-readonly-secret-02", scope="metrics:read"
        )
        self.assertEqual(st_ro, 200)
        st_forbid, _ = _http_request(
            f"{self.base_url}/v1/receipts",
            method="POST",
            data=payload,
            headers={
                "Authorization": f"Bearer {tok_ro['access_token']}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_forbid, 403)

        # Malformed Content-Length: abc -> 400 (not 500 / dropped connection)
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            raw_req = (
                "POST /v1/receipts HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                "Content-Length: abc\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(raw_req)
            raw_resp = b""
            while chunk := sock.recv(4096):
                raw_resp += chunk
        status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
        self.assertIn(" 400 ", status_line)
        self.assertIn(b"invalid_content_length", raw_resp)

        # Helper to craft signed JWTs with arbitrary headers/claims using the real signing secret
        def _forge_jwt(header: dict, claims: dict) -> str:
            signing_input = (
                receiver._b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
                + "."
                + receiver._b64url_encode(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
            )
            sig = hmac.new(
                self.app.config.signing_secret, signing_input.encode("ascii"), hashlib.sha256
            ).digest()
            return f"{signing_input}.{receiver._b64url_encode(sig)}"

        now = int(time.time())
        base_claims = {
            "iss": self.app.config.issuer,
            "aud": self.app.config.audience,
            "sub": "sf-outbox-prod",
            "scope": "receipts:write",
            "iat": now,
            "exp": now + 300,
        }

        # JWT with alg: none (even if HMAC-signed with the server secret) -> 401
        alg_none_tok = _forge_jwt({"alg": "none", "typ": "JWT"}, base_claims)
        st_alg_none, body_alg_none = _http_request(
            f"{self.base_url}/v1/receipts",
            method="POST",
            data=payload,
            headers={
                "Authorization": f"Bearer {alg_none_tok}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_alg_none, 401)
        self.assertIn("invalid_header", body_alg_none)

        # JWT with unexpected typ -> 401
        bad_typ_tok = _forge_jwt({"alg": "HS256", "typ": "at+jwt"}, base_claims)
        st_bad_typ, body_bad_typ = _http_request(
            f"{self.base_url}/v1/receipts",
            method="POST",
            data=payload,
            headers={
                "Authorization": f"Bearer {bad_typ_tok}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_bad_typ, 401)
        self.assertIn("invalid_header", body_bad_typ)

        # JWT with future nbf -> 401
        future_nbf_claims = dict(base_claims, nbf=now + 600)
        future_nbf_tok = _forge_jwt({"alg": "HS256", "typ": "JWT"}, future_nbf_claims)
        st_nbf, body_nbf = _http_request(
            f"{self.base_url}/v1/receipts",
            method="POST",
            data=payload,
            headers={
                "Authorization": f"Bearer {future_nbf_tok}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(st_nbf, 401)
        self.assertIn("token_not_yet_valid", body_nbf)

    def test_health_and_readiness_endpoints(self) -> None:
        st_h, _ = _http_request(f"{self.base_url}/healthz")
        st_r, body_r = _http_request(f"{self.base_url}/readyz")
        self.assertEqual(st_h, 200)
        self.assertEqual(st_r, 200)
        self.assertEqual(json.loads(body_r)["ready"], True)

    def test_rejects_duplicate_nfc_keys_nan_and_unknown_vault_keys(self) -> None:
        # Contractual closed-key sets must be exported by server.py
        self.assertIn("clients", receiver.ALLOWED_VAULT_ROOT_KEYS)
        self.assertEqual(receiver.ALLOWED_OAUTH_CLIENT_KEYS, frozenset({"secret", "scopes"}))
        self.assertEqual(receiver.ALLOWED_JWT_HEADER_KEYS, frozenset({"alg", "typ"}))
        self.assertEqual(
            receiver.ALLOWED_TOKEN_REQUEST_KEYS,
            frozenset({"grant_type", "client_id", "client_secret", "scope"}),
        )

        # 1. load_vault_config: duplicate key ("c1" repeated), NFC collision ("e\u0301" vs "\u00e9"),
        #    NaN/Infinity, and unknown root/client keys must fail closed with ValueError.
        bad_vault_payloads = [
            (
                "duplicate_client_key",
                '{"signing_secret":"vault-hmac-signing-secret-at-least-32-bytes-long",'
                '"clients":{"c1":{"secret":"s1"},"c1":{"secret":"s2"}}}',
            ),
            (
                "nfc_colliding_client_key",
                '{"signing_secret":"vault-hmac-signing-secret-at-least-32-bytes-long",'
                '"clients":{"e\\u0301":{"secret":"s1"},"\\u00e9":{"secret":"s2"}}}',
            ),
            (
                "nan_token_ttl",
                '{"signing_secret":"vault-hmac-signing-secret-at-least-32-bytes-long",'
                '"token_ttl_seconds":NaN,'
                '"clients":{"c1":{"secret":"s1"}}}',
            ),
            (
                "infinity_token_ttl",
                '{"signing_secret":"vault-hmac-signing-secret-at-least-32-bytes-long",'
                '"token_ttl_seconds":Infinity,'
                '"clients":{"c1":{"secret":"s1"}}}',
            ),
            (
                "unknown_vault_root_key",
                '{"signing_secret":"vault-hmac-signing-secret-at-least-32-bytes-long",'
                '"unexpected_root_key":true,'
                '"clients":{"c1":{"secret":"s1"}}}',
            ),
            (
                "unknown_oauth_client_key",
                '{"signing_secret":"vault-hmac-signing-secret-at-least-32-bytes-long",'
                '"clients":{"c1":{"secret":"s1","extra_field":"nope"}}}',
            ),
        ]
        for label, raw_vault in bad_vault_payloads:
            bad_file = self.tmp_path / f"vault-{label}.json"
            bad_file.write_text(raw_vault, encoding="utf-8")
            with self.assertRaises(ValueError, msg=f"load_vault_config should reject {label}"):
                receiver.load_vault_config(db_path=self.db_path, vault_file=bad_file)

        # Also test clients_json env fallback against duplicate & NFC-colliding keys
        for label, raw_clients in [
            ("clients_json_dup", '{"c1":{"secret":"s1"},"c1":{"secret":"s2"}}'),
            ("clients_json_nfc", '{"e\\u0301":{"secret":"s1"},"\\u00e9":{"secret":"s2"}}'),
        ]:
            with self.assertRaises(ValueError, msg=f"clients_json should reject {label}"):
                receiver.load_vault_config(
                    db_path=self.db_path,
                    clients_json=raw_clients,
                    signing_secret="vault-hmac-signing-secret-at-least-32-bytes-long",
                )

        # 2. POST /oauth/token (JSON) via real HTTP against duplicate keys, NFC collisions,
        #    NaN/Infinity, and unknown request keys.
        basic_auth = base64.b64encode(b"sf-outbox-prod:sf-vault-client-secret-01").decode("ascii")
        token_headers = {
            "Authorization": f"Basic {basic_auth}",
            "Content-Type": "application/json",
        }
        bad_token_bodies = [
            (
                "dup_grant_type",
                b'{"grant_type":"client_credentials","grant_type":"client_credentials"}',
            ),
            (
                "nfc_collision",
                b'{"grant_type":"client_credentials","e\\u0301":"a","\\u00e9":"b"}',
            ),
            (
                "nan_value",
                b'{"grant_type":"client_credentials","scope":NaN}',
            ),
            (
                "infinity_value",
                b'{"grant_type":"client_credentials","scope":Infinity}',
            ),
            (
                "unknown_key",
                b'{"grant_type":"client_credentials","unexpected":"x"}',
            ),
        ]
        for label, raw_body in bad_token_bodies:
            st, _ = _http_request(
                f"{self.base_url}/oauth/token",
                method="POST",
                data=raw_body,
                headers=token_headers,
            )
            self.assertEqual(st, 400, msg=f"POST /oauth/token should reject {label} with 400")

        # 3. POST /v1/receipts via real HTTP against duplicate event_id, NFC-equivalent keys,
        #    and NaN/Infinity.
        st_tok, tok = self._get_token()
        self.assertEqual(st_tok, 200)
        receipt_headers = {
            "Authorization": f"Bearer {tok['access_token']}",
            "Content-Type": "application/json",
        }
        req_hash = hashlib.sha256(b"req-strict").hexdigest()
        chk_hash = hashlib.sha256(b"chk-strict").hexdigest()
        bad_receipt_bodies = [
            (
                "duplicate_event_id_key",
                (
                    '{"schema":1,"events":[{'
                    '"event_id":"evt-1","event_id":"evt-2",'
                    f'"request_hash":"{req_hash}","checkpoint_hash":"{chk_hash}",'
                    '"consumed_at":"2026-10-25T12:00:00.123Z"}]}'
                ).encode(),
            ),
            (
                "nfc_equivalent_keys",
                (
                    '{"schema":1,"e\\u0301":1,"\\u00e9":2,"events":[{'
                    '"event_id":"evt-nfc",'
                    f'"request_hash":"{req_hash}","checkpoint_hash":"{chk_hash}",'
                    '"consumed_at":"2026-10-25T12:00:00.123Z"}]}'
                ).encode(),
            ),
            (
                "nan_schema",
                (
                    '{"schema":NaN,"events":[{'
                    '"event_id":"evt-nan",'
                    f'"request_hash":"{req_hash}","checkpoint_hash":"{chk_hash}",'
                    '"consumed_at":"2026-10-25T12:00:00.123Z"}]}'
                ).encode(),
            ),
            (
                "infinity_schema",
                (
                    '{"schema":Infinity,"events":[{'
                    '"event_id":"evt-inf",'
                    f'"request_hash":"{req_hash}","checkpoint_hash":"{chk_hash}",'
                    '"consumed_at":"2026-10-25T12:00:00.123Z"}]}'
                ).encode(),
            ),
        ]
        for label, raw_body in bad_receipt_bodies:
            st, body_resp = _http_request(
                f"{self.base_url}/v1/receipts",
                method="POST",
                data=raw_body,
                headers=receipt_headers,
            )
            self.assertEqual(st, 400, msg=f"POST /v1/receipts should reject {label} with 400")
            self.assertIn(
                "invalid_json",
                body_resp,
                msg=f"POST /v1/receipts should report invalid_json for {label}",
            )

        # 4. JWT header with unknown key or duplicate key must be rejected with 401
        valid_payload = json.dumps(
            {"schema": 1, "events": [self._sample_event("evt-jwt-strict")]}
        ).encode("utf-8")
        now = int(time.time())
        valid_claims_raw = json.dumps(
            {
                "iss": self.app.config.issuer,
                "aud": self.app.config.audience,
                "sub": "sf-outbox-prod",
                "scope": "receipts:write",
                "iat": now,
                "exp": now + 300,
            },
            separators=(",", ":"),
        ).encode("utf-8")

        def _sign_raw_jwt(header_raw: bytes, claims_raw: bytes) -> str:
            signing_input = (
                receiver._b64url_encode(header_raw) + "." + receiver._b64url_encode(claims_raw)
            )
            sig = hmac.new(
                self.app.config.signing_secret, signing_input.encode("ascii"), hashlib.sha256
            ).digest()
            return f"{signing_input}.{receiver._b64url_encode(sig)}"

        for label, bad_header_raw in [
            ("unknown_jwt_header_key", b'{"alg":"HS256","typ":"JWT","kid":"untrusted"}'),
            ("dup_jwt_header_key", b'{"alg":"none","alg":"HS256","typ":"JWT"}'),
        ]:
            forged = _sign_raw_jwt(bad_header_raw, valid_claims_raw)
            st, body_resp = _http_request(
                f"{self.base_url}/v1/receipts",
                method="POST",
                data=valid_payload,
                headers={
                    "Authorization": f"Bearer {forged}",
                    "Content-Type": "application/json",
                },
            )
            self.assertEqual(st, 401, msg=f"verify_bearer should reject {label} with 401")
            self.assertIn("invalid_header", body_resp)

        # Ensure zero events were persisted across all rejected requests
        self.assertEqual(self.app.store.count(), 0)

    def test_oauth_token_rejects_duplicate_form_keys_and_invalid_content_type(self) -> None:
        self.assertEqual(
            receiver.ALLOWED_TOKEN_CONTENT_TYPES,
            frozenset({"application/json", "application/x-www-form-urlencoded"}),
        )

        basic_auth = base64.b64encode(b"sf-outbox-prod:sf-vault-client-secret-01").decode("ascii")
        valid_form = b"grant_type=client_credentials&scope=receipts%3Awrite"
        valid_json = b'{"grant_type":"client_credentials","scope":"receipts:write"}'

        # 1. Content-Type ausente na rede (socket cru) -> 415.
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            raw_req = (
                "POST /oauth/token HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{self.port}\r\n"
                f"Authorization: Basic {basic_auth}\r\n"
                f"Content-Length: {len(valid_form)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + valid_form
            sock.sendall(raw_req)
            raw_resp = b""
            while chunk := sock.recv(4096):
                raw_resp += chunk
        status_line = raw_resp.split(b"\r\n", 1)[0].decode("ascii")
        self.assertIn(" 415 ", status_line)
        self.assertIn(b"unsupported_media_type", raw_resp)

        # 2. Content-Type vazio, não suportado ou com tentativa de bypass por substring -> 415.
        for label, bad_ct, body in [
            ("empty_content_type", "", valid_form),
            ("text_plain", "text/plain", valid_form),
            ("multipart_form_data", "multipart/form-data; boundary=abc", valid_form),
            ("substring_bypass_json", "text/plain; application/json", valid_json),
            ("xml_payload", "application/xml", valid_form),
        ]:
            headers = {
                "Authorization": f"Basic {basic_auth}",
                "Content-Type": bad_ct,
            }
            st, resp_body = _http_request(
                f"{self.base_url}/oauth/token",
                method="POST",
                data=body,
                headers=headers,
            )
            self.assertEqual(
                st,
                415,
                msg=f"POST /oauth/token deve rejeitar {label} ({bad_ct!r}) com 415",
            )
            self.assertEqual(json.loads(resp_body)["error"], "unsupported_media_type")

        # 2. Chaves duplicadas, colisões NFC ou query malformada em form-urlencoded -> 400.
        form_headers = {
            "Authorization": f"Basic {basic_auth}",
            "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
        }
        for label, bad_form in [
            (
                "duplicate_grant_type",
                b"grant_type=client_credentials&grant_type=password&scope=receipts%3Awrite",
            ),
            (
                "duplicate_scope",
                b"grant_type=client_credentials&scope=receipts%3Awrite&scope=metrics%3Aread",
            ),
            (
                "duplicate_client_id",
                b"grant_type=client_credentials&client_id=sf-outbox-prod&client_id=other",
            ),
            (
                "malformed_segment_without_equals",
                b"grant_type=client_credentials&dangling_key",
            ),
        ]:
            st, resp_body = _http_request(
                f"{self.base_url}/oauth/token",
                method="POST",
                data=bad_form,
                headers=form_headers,
            )
            self.assertEqual(
                st,
                400,
                msg=f"POST /oauth/token deve rejeitar {label} com 400",
            )
            self.assertEqual(json.loads(resp_body)["error"], "invalid_request")

        # 3. Media-types permitidos com parâmetro charset continuam aceitos (200).
        st_form, body_form = _http_request(
            f"{self.base_url}/oauth/token",
            method="POST",
            data=valid_form,
            headers=form_headers,
        )
        self.assertEqual(st_form, 200)
        self.assertIn("access_token", json.loads(body_form))

        st_json, body_json = _http_request(
            f"{self.base_url}/oauth/token",
            method="POST",
            data=valid_json,
            headers={
                "Authorization": f"Basic {basic_auth}",
                "Content-Type": "APPLICATION/JSON; charset=UTF-8",
            },
        )
        self.assertEqual(st_json, 200)
        self.assertIn("access_token", json.loads(body_json))


def test_validate_webhook_url_blocks_imds_v6_and_private_literals() -> None:
    """Contrato fail-closed: validate_webhook_url bloqueia IMDSv6, RFC1918, CGNAT e ULA e ignora proxy de ambiente."""
    for blocked_url in (
        "https://[fd00:ec2::254]/hook",
        "https://10.0.0.1/hook",
        "https://172.16.0.1/hook",
        "https://192.168.1.1/hook",
        "https://100.64.0.1/hook",
        "https://[fd12::1]/hook",
        "https://[::ffff:10.0.0.1]/hook",
        "https://[::ffff:100.64.0.1]/hook",
    ):
        try:
            receiver.validate_webhook_url(blocked_url)
        except ValueError:
            pass
        else:
            raise AssertionError(f"validate_webhook_url deveria rejeitar {blocked_url}")

    # Loopback e destinos públicos HTTPS continuam permitidos.
    assert (
        receiver.validate_webhook_url("http://127.0.0.1:8080/hook") == "http://127.0.0.1:8080/hook"
    )
    assert receiver.validate_webhook_url("http://[::1]:8080/hook") == "http://[::1]:8080/hook"
    assert (
        receiver.validate_webhook_url(
            "https://alerts.external.example/hook",
            resolver=lambda _host, _port: ["93.184.216.34"],
        )
        == "https://alerts.external.example/hook"
    )

    # emit_dead_letter_alert deve ignorar HTTP_PROXY/HTTPS_PROXY herdados do ambiente.
    proxy_hits: list[str] = []
    webhook_hits: list[str] = []

    class _RogueProxyHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            proxy_hits.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            del fmt, args

    class _TargetWebhookHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)
            webhook_hits.append(self.path)
            self.send_response(204)
            self.end_headers()

        def log_message(self, fmt: str, *args: object) -> None:
            del fmt, args

    proxy_srv = HTTPServer(("127.0.0.1", 0), _RogueProxyHandler)
    proxy_port = proxy_srv.server_address[1]
    proxy_thread = threading.Thread(target=proxy_srv.serve_forever, daemon=True)
    proxy_thread.start()

    target_srv = HTTPServer(("127.0.0.1", 0), _TargetWebhookHandler)
    target_port = target_srv.server_address[1]
    target_thread = threading.Thread(target=target_srv.serve_forever, daemon=True)
    target_thread.start()

    env_keys = (
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    )
    saved_env = {k: os.environ.get(k) for k in env_keys}
    tmp = tempfile.TemporaryDirectory()
    try:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        for key in (
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ):
            os.environ[key] = proxy_url
        for key in ("NO_PROXY", "no_proxy"):
            os.environ.pop(key, None)

        cfg = receiver.load_vault_config(
            db_path=Path(tmp.name) / "receipts.sqlite",
            clients_json=json.dumps(
                {
                    "sf-outbox-prod": {
                        "secret": "sf-vault-client-secret-01",
                        "scopes": ["receipts:write"],
                    }
                }
            ),
            signing_secret="vault-hmac-signing-secret-at-least-32-bytes-long",
            dead_letter_webhook_url=f"http://127.0.0.1:{target_port}/alert",
        )
        logger = logging.getLogger(f"test.receiver.proxy.{id(cfg)}")
        logger.handlers = [ListLogHandler()]
        logger.propagate = False
        app = receiver.ReceiptReceiverApp(cfg, logger=logger)
        app.emit_dead_letter_alert("receipt_hash_conflict", event_id="evt-proxy-test")
        assert proxy_hits == []
        assert webhook_hits == ["/alert"]
    finally:
        for key, value in saved_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        tmp.cleanup()
        target_srv.shutdown()
        target_srv.server_close()
        target_thread.join(timeout=5)
        proxy_srv.shutdown()
        proxy_srv.server_close()
        proxy_thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()

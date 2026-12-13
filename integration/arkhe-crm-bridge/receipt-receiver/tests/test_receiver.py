"""End-to-end tests for the hardened OAuth 2.0 CRM receipt receiver service."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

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

    def test_health_and_readiness_endpoints(self) -> None:
        st_h, _ = _http_request(f"{self.base_url}/healthz")
        st_r, body_r = _http_request(f"{self.base_url}/readyz")
        self.assertEqual(st_h, 200)
        self.assertEqual(st_r, 200)
        self.assertEqual(json.loads(body_r)["ready"], True)


if __name__ == "__main__":
    unittest.main()

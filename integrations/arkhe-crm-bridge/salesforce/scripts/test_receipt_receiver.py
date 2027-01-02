"""Tests for the Salesforce OAuth 2.0 receipt receiver (POST /v1/receipts)."""

import base64
import importlib.util
import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

SERVER_PATH = Path(__file__).resolve().parents[1] / "receipt-receiver" / "server.py"
SPEC = importlib.util.spec_from_file_location("arkhe_receipt_receiver", SERVER_PATH)
assert SPEC and SPEC.loader
RECEIVER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RECEIVER)


class ReceiptReceiverTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory(prefix="arkhe-receipt-test-")
        self.db_path = Path(self.tmpdir.name) / "receipts.sqlite"
        self.store = RECEIVER.ReceiptStore(self.db_path)
        self.tokens = RECEIVER.TokenRegistry("sf-client-id", "sf-client-secret", ttl_seconds=600)
        self.server = RECEIVER.create_server("127.0.0.1", 0, self.store, self.tokens)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmpdir.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ):
        req = Request(self.base_url + path, data=body, method=method, headers=headers or {})
        try:
            with urlopen(req, timeout=5) as resp:
                return resp.status, resp.read()
        except HTTPError as err:
            return err.code, err.read()

    def _get_token(self) -> str:
        basic = base64.b64encode(b"sf-client-id:sf-client-secret").decode("ascii")
        body = urlencode({"grant_type": "client_credentials", "scope": "receipts"}).encode("utf-8")
        status, raw = self._request(
            "POST",
            "/oauth/token",
            body=body,
            headers={
                "Authorization": f"Basic {basic}",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        self.assertEqual(status, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(data["token_type"], "Bearer")
        self.assertEqual(data["scope"], "receipts")
        return data["access_token"]

    def test_oauth_and_http_204_idempotent_deduplication(self):
        token = self._get_token()
        payload = {
            "schema": 1,
            "events": [
                {
                    "event_id": "evt-001",
                    "request_hash": "a" * 64,
                    "checkpoint_hash": "b" * 64,
                    "consumed_at": "2026-10-25T12:00:00Z",
                },
                {
                    "event_id": "evt-002",
                    "request_hash": "c" * 64,
                    "checkpoint_hash": "d" * 64,
                    "consumed_at": "2026-10-25T12:00:01Z",
                },
            ],
        }
        raw_body = json.dumps(payload).encode("utf-8")
        headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        # First delivery returns HTTP 204 and persists 2 events.
        status, body = self._request("POST", "/v1/receipts", body=raw_body, headers=headers)
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")
        self.assertEqual(self.store.count(), 2)

        # Duplicate retry with identical hashes returns HTTP 204 and does not duplicate rows.
        status, body = self._request("POST", "/v1/receipts", body=raw_body, headers=headers)
        self.assertEqual(status, 204)
        self.assertEqual(body, b"")
        self.assertEqual(self.store.count(), 2)

        # Duplicate event_id with conflicting request_hash is rejected with HTTP 409 and rolls back batch.
        conflicting = {
            "schema": 1,
            "events": [
                {
                    "event_id": "evt-003",
                    "request_hash": "e" * 64,
                    "checkpoint_hash": "f" * 64,
                    "consumed_at": "2026-10-25T12:01:00Z",
                },
                {
                    "event_id": "evt-001",
                    "request_hash": "9" * 64,
                    "checkpoint_hash": "b" * 64,
                    "consumed_at": "2026-10-25T12:00:00Z",
                },
            ],
        }
        status, _ = self._request(
            "POST",
            "/v1/receipts",
            body=json.dumps(conflicting).encode("utf-8"),
            headers=headers,
        )
        self.assertEqual(status, 409)
        self.assertEqual(self.store.count(), 2)

    def test_auth_and_scope_enforcement(self):
        payload = json.dumps(
            {
                "schema": 1,
                "events": [
                    {
                        "event_id": "evt-unauth",
                        "request_hash": "a" * 64,
                        "checkpoint_hash": "b" * 64,
                        "consumed_at": "2026-10-25T12:00:00Z",
                    }
                ],
            }
        ).encode("utf-8")

        # Missing token -> 401
        status, _ = self._request(
            "POST", "/v1/receipts", body=payload, headers={"Content-Type": "application/json"}
        )
        self.assertEqual(status, 401)

        # Invalid client credentials -> 401
        status, _ = self._request(
            "POST",
            "/oauth/token",
            body=urlencode(
                {
                    "grant_type": "client_credentials",
                    "client_id": "sf-client-id",
                    "client_secret": "wrong-secret",
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 401)

        # Wrong scope token -> 403
        self.tokens.register_test_token("wrong-scope-tok", {"other"})
        status, _ = self._request(
            "POST",
            "/v1/receipts",
            body=payload,
            headers={"Authorization": "Bearer wrong-scope-tok", "Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

    def test_invalid_schema_rejected_with_400(self):
        token = self._get_token()
        status, _ = self._request(
            "POST",
            "/v1/receipts",
            body=json.dumps({"schema": 2, "events": []}).encode("utf-8"),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()

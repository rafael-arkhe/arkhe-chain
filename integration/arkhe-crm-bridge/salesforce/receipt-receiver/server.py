"""Lightweight OAuth 2.0 receipt receiver for Arkhe Salesforce CRM Bridge.

Implements the contract in docs/OPERATIONS.md:
- POST /oauth/token (OAuth 2.0 client_credentials grant, scope=receipts)
- POST /v1/receipts (Bearer auth, schema=1 batch, SQLite durable storage,
  HTTP 204 idempotent deduplication by event_id with hash consistency check)
- GET /healthz
"""

from __future__ import annotations

import argparse
import base64
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

MAX_BODY_BYTES = 1024 * 1024  # 1 MiB
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
ALLOWED_SCOPE = "receipts"


class ReceiptStore:
    """SQLite-backed durable idempotent store keyed by event_id."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS receipts (
                    event_id TEXT PRIMARY KEY,
                    request_hash TEXT NOT NULL,
                    checkpoint_hash TEXT NOT NULL,
                    consumed_at TEXT NOT NULL,
                    received_at TEXT NOT NULL
                )
                """
            )

    def record_batch(self, events: list[dict[str, str]]) -> tuple[int, int]:
        """Atomically persist all events.

        Returns (inserted_count, deduplicated_count).
        Raises ValueError on conflicting request_hash/checkpoint_hash for an existing event_id.
        """
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        inserted = 0
        deduplicated = 0
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for ev in events:
                    row = conn.execute(
                        "SELECT request_hash, checkpoint_hash FROM receipts WHERE event_id = ?",
                        (ev["event_id"],),
                    ).fetchone()
                    if row is not None:
                        stored_req, stored_chk = row
                        if stored_req != ev["request_hash"] or stored_chk != ev["checkpoint_hash"]:
                            conn.execute("ROLLBACK")
                            raise ValueError(f"Conflicting hashes for event_id={ev['event_id']}")
                        deduplicated += 1
                    else:
                        conn.execute(
                            """
                            INSERT INTO receipts (event_id, request_hash, checkpoint_hash, consumed_at, received_at)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                ev["event_id"],
                                ev["request_hash"],
                                ev["checkpoint_hash"],
                                ev["consumed_at"],
                                now,
                            ),
                        )
                        inserted += 1
                conn.execute("COMMIT")
            except Exception:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()
        return inserted, deduplicated

    def count(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM receipts").fetchone()
            return int(row[0]) if row else 0


class TokenRegistry:
    """In-memory OAuth 2.0 client_credentials token issuer/validator."""

    def __init__(self, client_id: str, client_secret: str, ttl_seconds: int = 900):
        if not client_id or not client_secret:
            raise ValueError("OAuth client_id and client_secret must be non-empty")
        self._client_id = client_id
        self._client_secret = client_secret
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._tokens: dict[str, tuple[float, set[str]]] = {}

    def issue(
        self, client_id: str, client_secret: str, scope: str | None = None
    ) -> dict[str, object] | None:
        if not (
            hmac.compare_digest(client_id, self._client_id)
            and hmac.compare_digest(client_secret, self._client_secret)
        ):
            return None
        requested = set((scope or ALLOWED_SCOPE).split())
        if not requested or not requested.issubset({ALLOWED_SCOPE}):
            return {"error": "invalid_scope"}
        token = secrets.token_urlsafe(32)
        expires_at = time.monotonic() + self._ttl_seconds
        with self._lock:
            self._prune_locked()
            self._tokens[token] = (expires_at, requested)
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": self._ttl_seconds,
            "scope": " ".join(sorted(requested)),
        }

    def validate(self, token: str, required_scope: str = ALLOWED_SCOPE) -> tuple[bool, bool]:
        """Return (is_authenticated, has_required_scope)."""
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._tokens.get(token)
            if entry is None:
                return False, False
            expires_at, scopes = entry
            if expires_at <= now:
                self._tokens.pop(token, None)
                return False, False
            return True, required_scope in scopes

    def register_test_token(self, token: str, scopes: set[str], ttl_seconds: int = 300) -> None:
        """Helper for unit tests exercising scope enforcement."""
        with self._lock:
            self._tokens[token] = (time.monotonic() + ttl_seconds, set(scopes))

    def _prune_locked(self, now: float | None = None) -> None:
        cutoff = time.monotonic() if now is None else now
        expired = [tok for tok, (exp, _) in self._tokens.items() if exp <= cutoff]
        for tok in expired:
            self._tokens.pop(tok, None)


def validate_receipts_payload(payload: object) -> list[dict[str, str]]:
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a JSON object")
    if payload.get("schema") != 1:
        raise ValueError("Unsupported schema version; expected schema=1")
    events = payload.get("events")
    if not isinstance(events, list) or len(events) == 0 or len(events) > 200:
        raise ValueError("events must be a non-empty array of at most 200 items")
    normalized: list[dict[str, str]] = []
    for idx, item in enumerate(events):
        if not isinstance(item, dict):
            raise ValueError(f"events[{idx}] must be an object")
        event_id = item.get("event_id")
        request_hash = item.get("request_hash")
        checkpoint_hash = item.get("checkpoint_hash")
        consumed_at = item.get("consumed_at")
        if not isinstance(event_id, str) or not (1 <= len(event_id) <= 128):
            raise ValueError(f"events[{idx}].event_id must be a non-empty string up to 128 chars")
        if not isinstance(request_hash, str) or not HEX64_RE.match(request_hash):
            raise ValueError(f"events[{idx}].request_hash must be 64 hex characters")
        if not isinstance(checkpoint_hash, str) or not HEX64_RE.match(checkpoint_hash):
            raise ValueError(f"events[{idx}].checkpoint_hash must be 64 hex characters")
        if not isinstance(consumed_at, str) or not (10 <= len(consumed_at) <= 64):
            raise ValueError(f"events[{idx}].consumed_at must be an ISO-8601 timestamp string")
        normalized.append(
            {
                "event_id": event_id,
                "request_hash": request_hash.lower(),
                "checkpoint_hash": checkpoint_hash.lower(),
                "consumed_at": consumed_at,
            }
        )
    return normalized


def create_server(
    host: str,
    port: int,
    store: ReceiptStore,
    tokens: TokenRegistry,
) -> ThreadingHTTPServer:
    class ReceiptHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, body: dict[str, object]) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> bytes | None:
            header = self.headers.get("Content-Length")
            if header is None:
                self._send_json(411, {"error": "length_required"})
                return None
            try:
                length = int(header)
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "payload_too_large"})
                return None
            return self.rfile.read(length)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok"})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/oauth/token":
                self._handle_token()
                return
            if self.path == "/v1/receipts":
                self._handle_receipts()
                return
            self._send_json(404, {"error": "not_found"})

        def _handle_token(self) -> None:
            raw = self._read_body()
            if raw is None:
                return
            form = parse_qs(raw.decode("utf-8", errors="replace"), keep_blank_values=False)
            grant_type = (form.get("grant_type") or [""])[0]
            if grant_type != "client_credentials":
                self._send_json(400, {"error": "unsupported_grant_type"})
                return

            client_id = (form.get("client_id") or [""])[0]
            client_secret = (form.get("client_secret") or [""])[0]
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                try:
                    decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
                    if ":" in decoded:
                        client_id, client_secret = decoded.split(":", 1)
                except Exception:
                    self._send_json(401, {"error": "invalid_client"})
                    return

            scope = (form.get("scope") or [ALLOWED_SCOPE])[0]
            issued = tokens.issue(client_id, client_secret, scope)
            if issued is None:
                self._send_json(401, {"error": "invalid_client"})
                return
            if "error" in issued:
                self._send_json(400, issued)
                return
            self._send_json(200, issued)

        def _handle_receipts(self) -> None:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                self._send_json(401, {"error": "missing_bearer_token"})
                return
            token = auth[7:].strip()
            authenticated, has_scope = tokens.validate(token, ALLOWED_SCOPE)
            if not authenticated:
                self._send_json(401, {"error": "invalid_token"})
                return
            if not has_scope:
                self._send_json(403, {"error": "insufficient_scope"})
                return

            raw = self._read_body()
            if raw is None:
                return
            try:
                payload = json.loads(raw.decode("utf-8"))
                events = validate_receipts_payload(payload)
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
                self._send_json(400, {"error": "invalid_payload", "detail": str(exc)})
                return

            try:
                store.record_batch(events)
            except ValueError as exc:
                self._send_json(409, {"error": "event_hash_conflict", "detail": str(exc)})
                return

            self.send_response(204)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

    return ThreadingHTTPServer((host, port), ReceiptHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Arkhe Salesforce OAuth 2.0 Receipt Receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument(
        "--db", type=Path, default=Path(os.environ.get("ARKHE_RECEIPT_DB_PATH", "receipts.sqlite"))
    )
    parser.add_argument("--token-ttl", type=int, default=900)
    args = parser.parse_args()

    client_id = os.environ.get("ARKHE_RECEIPT_CLIENT_ID", "")
    client_secret = os.environ.get("ARKHE_RECEIPT_CLIENT_SECRET", "")
    if not client_id or not client_secret:
        raise SystemExit("ARKHE_RECEIPT_CLIENT_ID and ARKHE_RECEIPT_CLIENT_SECRET are required")

    store = ReceiptStore(args.db)
    tokens = TokenRegistry(client_id, client_secret, ttl_seconds=args.token_ttl)
    server = create_server(args.host, args.port, store, tokens)
    print(
        f"Arkhe OAuth receipt receiver listening on http://{args.host}:{args.port} (db={args.db})",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

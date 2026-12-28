"""Hardened OAuth 2.0 receipt receiver for Arkhe Salesforce CRM Bridge.

Implements the strict contract in integration/arkhe-crm-bridge/salesforce/docs/OPERATIONS.md:
  - POST /oauth/token  (OAuth 2.0 client_credentials with vault-backed credentials)
  - POST /v1/receipts  (Bearer scope=receipts:write, strict schema, zero Lead fields,
                        persistent SQLite deduplication by event_id, HTTP 204 on commit)
  - GET  /metrics      (Prometheus exposition format)
  - GET  /healthz      (Liveness)
  - GET  /readyz       (Readiness + SQLite check)

Security invariants:
  - Never accepts or logs Lead field values or unknown payload keys.
  - Never logs bearer tokens or client secrets.
  - Durable SQLite WAL storage with BEGIN IMMEDIATE transactional batching.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import socket
import sqlite3
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REQUIRED_SCOPE = "receipts:write"
MAX_BODY_BYTES = 1_048_576
MAX_BATCH_EVENTS = 200
ALLOWED_TOP_KEYS = frozenset({"schema", "events"})
ALLOWED_EVENT_KEYS = frozenset({"event_id", "request_hash", "checkpoint_hash", "consumed_at"})
ALLOWED_VAULT_ROOT_KEYS = frozenset(
    {
        "clients",
        "signing_secret",
        "issuer",
        "audience",
        "token_ttl_seconds",
        "dead_letter_webhook_url",
    }
)
ALLOWED_OAUTH_CLIENT_KEYS = frozenset({"secret", "scopes"})
ALLOWED_JWT_HEADER_KEYS = frozenset({"alg", "typ"})
ALLOWED_TOKEN_REQUEST_KEYS = frozenset({"grant_type", "client_id", "client_secret", "scope"})
ALLOWED_TOKEN_CONTENT_TYPES = frozenset({"application/json", "application/x-www-form-urlencoded"})
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
EVENT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode(encoded + padding)


def _reject_non_finite_constant(token: str) -> Any:
    """Fail closed on non-finite JSON constants (NaN, Infinity, -Infinity) under F0.1."""
    raise ValueError(f"Non-finite JSON constant forbidden under F0.1: {token!r}")


def _parse_finite_float(token: str) -> float:
    """Fail closed on JSON floats that overflow to non-finite values under F0.1."""
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"Non-finite JSON float forbidden under F0.1: {token!r}")
    return val


def _normalize_utf8_nfc_str(value: str) -> str:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid UTF-8 string forbidden under F0.1: {exc}") from exc
    return unicodedata.normalize("NFC", value)


def _parse_strict_form_urlencoded(raw: bytes) -> dict[str, str]:
    """Faz parsing estrito fail-closed de formulário OAuth rejeitando chaves duplicadas."""
    text = raw.decode("utf-8", errors="strict")
    pairs = urllib.parse.parse_qsl(text, keep_blank_values=False, strict_parsing=True)
    params: dict[str, str] = {}
    for raw_key, raw_value in pairs:
        key = _normalize_utf8_nfc_str(raw_key)
        if key in params:
            raise ValueError(f"FAIL_CLOSED: chave duplicada em formulário OAuth: {key!r}")
        if key not in ALLOWED_TOKEN_REQUEST_KEYS:
            raise ValueError(f"FAIL_CLOSED: chave desconhecida em formulário OAuth: {key!r}")
        params[key] = _normalize_utf8_nfc_str(raw_value)
    return params


def _normalize_nfc_value(value: Any) -> Any:
    if isinstance(value, str):
        return _normalize_utf8_nfc_str(value)
    if isinstance(value, list):
        return [_normalize_nfc_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _normalize_nfc_value(v) for k, v in value.items()}
    return value


def _strict_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON keys and post-NFC key collisions under F0.1."""
    result: dict[str, Any] = {}
    for raw_key, raw_val in pairs:
        norm_key = _normalize_utf8_nfc_str(raw_key)
        if norm_key in result:
            raise ValueError(
                f"Duplicate or NFC-colliding JSON key forbidden under F0.1: {norm_key!r}"
            )
        result[norm_key] = raw_val
    return result


def _strict_json_loads(raw: str) -> Any:
    """Self-contained F0.1 strict JSON decoder (UTF-8 strict, NFC, no duplicate keys, no NaN/Inf)."""
    if not isinstance(raw, str):
        raise ValueError(f"Strict JSON input must be str, got {type(raw).__name__}")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Invalid UTF-8 JSON input forbidden under F0.1: {exc}") from exc
    parsed = json.loads(
        raw,
        parse_constant=_reject_non_finite_constant,
        parse_float=_parse_finite_float,
        object_pairs_hook=_strict_object_pairs_hook,
    )
    return _normalize_nfc_value(parsed)


DnsResolver = Callable[[str, int], Iterable[str]]

_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
    }
)
FORBIDDEN_WEBHOOK_IP_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.IPv4Network("169.254.169.254/32"),  # Cloud IMDSv4
    ipaddress.IPv4Network("100.100.100.200/32"),  # Alibaba Cloud metadata
    ipaddress.IPv4Network("0.0.0.0/8"),  # Unspecified / "this" network
    ipaddress.IPv6Network("fc00::/7"),  # ULA (RFC 4193)
    ipaddress.IPv6Network("::ffff:0:0/96"),  # IPv4-mapped IPv6
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 (RFC 6052)
    ipaddress.IPv6Network("fd00:ec2::254/128"),  # AWS IMDSv2 IPv6
)


def _parse_webhook_ip(
    hostname: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = hostname.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _is_forbidden_webhook_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
) -> bool:
    if any(ip.version == net.version and ip in net for net in FORBIDDEN_WEBHOOK_IP_NETWORKS):
        return True
    if ip.is_loopback:
        return not allow_loopback
    return (
        ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved
    )


def _resolve_webhook_host_ips(
    host: str,
    port: int,
    resolver: DnsResolver | None,
) -> tuple[str, ...]:
    try:
        if resolver is None:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            raw_ips: Iterable[str] = (str(info[4][0]) for info in infos)
        else:
            raw_ips = resolver(host, port)
        deduped = tuple(dict.fromkeys(str(addr).strip() for addr in raw_ips if str(addr).strip()))
    except OSError as exc:
        raise ValueError(
            f"FAIL_CLOSED: falha na resolução DNS do webhook para {host!r}: {exc}"
        ) from exc
    if not deduped:
        raise ValueError(
            f"FAIL_CLOSED: resolução DNS do webhook retornou lista vazia para {host!r}"
        )
    return deduped


def validate_webhook_url(
    url: str,
    *,
    allow_loopback: bool = True,
    resolver: DnsResolver | None = None,
) -> str:
    """Valida URL de webhook dead-letter em modo fail-closed contra SSRF e DNS rebinding.

    Bloqueia faixas privadas (`is_private`: RFC1918 + ULA `fc00::/7`), CGNAT
    (`100.64.0.0/10`), link-local (`169.254.0.0/16`, `fe80::/10`), não
    especificadas, multicast, reservadas, IPv4-mapped IPv6 (`::ffff:0:0/96`),
    NAT64 (`64:ff9b::/96`) e metadados cloud (`169.254.169.254`, `fd00:ec2::254`,
    `100.100.100.200`), além de validar todos os IPs retornados via DNS
    (`socket.getaddrinfo` ou `resolver` injetado), permitindo loopback apenas
    quando explicitamente autorizado (`allow_loopback=True`).
    """
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("FAIL_CLOSED: Webhook URL must not be empty.")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("FAIL_CLOSED: Webhook URL contains forbidden control characters.")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"FAIL_CLOSED: Unsupported webhook URL scheme: {parsed.scheme!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("FAIL_CLOSED: Webhook URL must not contain embedded credentials.")
    host = parsed.hostname
    if not host:
        raise ValueError("FAIL_CLOSED: Webhook URL must include a hostname.")
    try:
        parsed_port = parsed.port
    except ValueError as exc:
        raise ValueError(f"FAIL_CLOSED: Invalid webhook URL port: {exc}") from exc
    port = parsed_port if parsed_port is not None else (443 if scheme == "https" else 80)

    host_clean = host.rstrip(".").lower()
    if host_clean in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"FAIL_CLOSED: Webhook URL targets blocked metadata host: {host!r}")

    ip = _parse_webhook_ip(host_clean)
    is_explicit_loopback = (
        host_clean == "localhost"
        or host_clean.endswith(".localhost")
        or (ip is not None and ip.is_loopback)
    )
    if scheme != "https" and not (allow_loopback and is_explicit_loopback):
        raise ValueError("FAIL_CLOSED: Non-loopback webhook URLs must use https://.")

    if ip is not None:
        if _is_forbidden_webhook_ip(ip, allow_loopback=allow_loopback):
            raise ValueError(f"FAIL_CLOSED: Webhook URL targets blocked IP: {ip}")
    else:
        resolved_addrs = _resolve_webhook_host_ips(host_clean, port, resolver)
        allow_loopback_for_host = allow_loopback and is_explicit_loopback
        for addr in resolved_addrs:
            resolved_ip = _parse_webhook_ip(addr)
            if resolved_ip is None or _is_forbidden_webhook_ip(
                resolved_ip, allow_loopback=allow_loopback_for_host
            ):
                raise ValueError(
                    f"FAIL_CLOSED: Webhook DNS for {host!r} resolved to blocked IP: {addr!r}"
                )

    return cleaned


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler that blocks all HTTP 3xx webhook redirects."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirects are disabled for webhook egress ({code})",
            headers,
            fp,
        )


@dataclass
class ReceiverConfig:
    db_path: Path
    signing_secret: bytes
    clients: dict[str, dict[str, Any]]
    issuer: str = "https://receipts.arkhe.internal"
    audience: str = "arkhe-crm-receipt-receiver"
    token_ttl_seconds: int = 300
    dead_letter_webhook_url: str = ""


def load_vault_config(
    *,
    db_path: Path,
    vault_file: Path | None = None,
    clients_json: str | None = None,
    signing_secret: str | None = None,
    dead_letter_webhook_url: str = "",
) -> ReceiverConfig:
    """Load OAuth client credentials and token signing secret from vault mount or env."""
    raw_vault: dict[str, Any] = {}
    if vault_file is not None and vault_file.is_file():
        loaded_vault = _strict_json_loads(vault_file.read_text(encoding="utf-8"))
        if not isinstance(loaded_vault, dict):
            raise ValueError("Vault credentials file must contain a JSON object.")
        unknown_vault_keys = set(loaded_vault.keys()) - ALLOWED_VAULT_ROOT_KEYS
        if unknown_vault_keys:
            raise ValueError(f"Unknown vault configuration keys: {sorted(unknown_vault_keys)}")
        raw_vault = loaded_vault

    clients_raw = raw_vault.get("clients")
    if clients_raw is None and clients_json:
        clients_raw = _strict_json_loads(clients_json)
    if not isinstance(clients_raw, dict) or not clients_raw:
        raise ValueError("Vault credentials must define at least one OAuth client under 'clients'.")

    clients: dict[str, dict[str, Any]] = {}
    for client_id, meta in clients_raw.items():
        if not isinstance(meta, dict):
            raise ValueError(f"Invalid OAuth client entry for {client_id!r}")
        unknown_client_keys = set(meta.keys()) - ALLOWED_OAUTH_CLIENT_KEYS
        if unknown_client_keys:
            raise ValueError(
                f"Unknown OAuth client keys for {client_id!r}: {sorted(unknown_client_keys)}"
            )
        if not isinstance(meta.get("secret"), str) or not meta["secret"]:
            raise ValueError(f"Invalid OAuth client entry for {client_id!r}")
        scopes = meta.get("scopes", [REQUIRED_SCOPE])
        if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            raise ValueError(f"Invalid scopes for OAuth client {client_id!r}")
        clients[client_id] = {"secret": meta["secret"], "scopes": set(scopes)}

    secret_str = signing_secret or raw_vault.get("signing_secret") or ""
    if len(secret_str) < 32:
        raise ValueError("Token signing_secret must be at least 32 characters.")

    resolved_webhook_url = (
        dead_letter_webhook_url or str(raw_vault.get("dead_letter_webhook_url", ""))
    ).strip()
    if resolved_webhook_url:
        resolved_webhook_url = validate_webhook_url(resolved_webhook_url)

    return ReceiverConfig(
        db_path=db_path,
        signing_secret=secret_str.encode("utf-8"),
        clients=clients,
        issuer=str(raw_vault.get("issuer", "https://receipts.arkhe.internal")),
        audience=str(raw_vault.get("audience", "arkhe-crm-receipt-receiver")),
        token_ttl_seconds=int(raw_vault.get("token_ttl_seconds", 300)),
        dead_letter_webhook_url=resolved_webhook_url,
    )


class MetricsRegistry:
    """Thread-safe Prometheus metrics registry."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.requests_total: dict[tuple[str, int], int] = {}
        self.events_accepted_total: int = 0
        self.duplicates_total: int = 0
        self.conflicts_total: int = 0
        self.rejected_total: dict[str, int] = {}
        self.dead_letter_alerts_total: int = 0
        self.oauth_tokens_issued_total: int = 0
        self.oauth_auth_failures_total: int = 0
        self.duration_sum: float = 0.0
        self.duration_count: int = 0

    def inc_request(self, route: str, status: int, duration_seconds: float) -> None:
        with self._lock:
            key = (route, status)
            self.requests_total[key] = self.requests_total.get(key, 0) + 1
            self.duration_sum += duration_seconds
            self.duration_count += 1

    def inc_accepted(self, count: int) -> None:
        with self._lock:
            self.events_accepted_total += count

    def inc_duplicates(self, count: int) -> None:
        with self._lock:
            self.duplicates_total += count

    def inc_conflict(self) -> None:
        with self._lock:
            self.conflicts_total += 1

    def inc_rejected(self, reason: str) -> None:
        with self._lock:
            self.rejected_total[reason] = self.rejected_total.get(reason, 0) + 1

    def inc_dead_letter_alert(self) -> None:
        with self._lock:
            self.dead_letter_alerts_total += 1

    def inc_oauth_issued(self) -> None:
        with self._lock:
            self.oauth_tokens_issued_total += 1

    def inc_oauth_failure(self) -> None:
        with self._lock:
            self.oauth_auth_failures_total += 1

    def render_prometheus(self) -> str:
        with self._lock:
            lines = [
                "# HELP arkhe_receipt_requests_total Total HTTP requests handled by route and status.",
                "# TYPE arkhe_receipt_requests_total counter",
            ]
            for (route, status), count in sorted(self.requests_total.items()):
                lines.append(
                    f'arkhe_receipt_requests_total{{route="{route}",status="{status}"}} {count}'
                )
            lines.extend(
                [
                    "# HELP arkhe_receipt_events_accepted_total Total new receipt events durably committed.",
                    "# TYPE arkhe_receipt_events_accepted_total counter",
                    f"arkhe_receipt_events_accepted_total {self.events_accepted_total}",
                    "# HELP arkhe_receipt_duplicates_total Total idempotently deduplicated receipt events.",
                    "# TYPE arkhe_receipt_duplicates_total counter",
                    f"arkhe_receipt_duplicates_total {self.duplicates_total}",
                    "# HELP arkhe_receipt_conflicts_total Total conflicting event_id receipt deliveries rejected.",
                    "# TYPE arkhe_receipt_conflicts_total counter",
                    f"arkhe_receipt_conflicts_total {self.conflicts_total}",
                    "# HELP arkhe_receipt_rejected_total Total rejected receipt batches by reason.",
                    "# TYPE arkhe_receipt_rejected_total counter",
                ]
            )
            for reason, count in sorted(self.rejected_total.items()):
                lines.append(f'arkhe_receipt_rejected_total{{reason="{reason}"}} {count}')
            lines.extend(
                [
                    "# HELP arkhe_receipt_dead_letter_alerts_total Total dead-letter alerts emitted.",
                    "# TYPE arkhe_receipt_dead_letter_alerts_total counter",
                    f"arkhe_receipt_dead_letter_alerts_total {self.dead_letter_alerts_total}",
                    "# HELP arkhe_receipt_oauth_tokens_issued_total Total OAuth 2.0 bearer tokens issued.",
                    "# TYPE arkhe_receipt_oauth_tokens_issued_total counter",
                    f"arkhe_receipt_oauth_tokens_issued_total {self.oauth_tokens_issued_total}",
                    "# HELP arkhe_receipt_oauth_auth_failures_total Total OAuth authentication/authorization failures.",
                    "# TYPE arkhe_receipt_oauth_auth_failures_total counter",
                    f"arkhe_receipt_oauth_auth_failures_total {self.oauth_auth_failures_total}",
                    "# HELP arkhe_receipt_request_duration_seconds Request latency summary.",
                    "# TYPE arkhe_receipt_request_duration_seconds summary",
                    f"arkhe_receipt_request_duration_seconds_sum {self.duration_sum:.6f}",
                    f"arkhe_receipt_request_duration_seconds_count {self.duration_count}",
                ]
            )
            return "\n".join(lines) + "\n"


class ReceiptStore:
    """Durable SQLite WAL store for persistent deduplication by event_id."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS receipts (
                        event_id TEXT PRIMARY KEY,
                        request_hash TEXT NOT NULL,
                        checkpoint_hash TEXT NOT NULL,
                        consumed_at TEXT NOT NULL,
                        first_received_at TEXT NOT NULL,
                        last_received_at TEXT NOT NULL,
                        delivery_count INTEGER NOT NULL DEFAULT 1
                    )
                    """
                )
            finally:
                conn.close()

    def ready(self) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT 1").fetchone()
                return row is not None and row[0] == 1
            finally:
                conn.close()

    def ingest_batch(self, events: list[dict[str, str]]) -> tuple[int, int]:
        """Atomically persist all events or roll back on conflict.

        Returns (inserted_count, duplicate_count).
        Raises ConflictError if any event_id exists with mismatched hashes.
        """
        now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        inserted = 0
        duplicates = 0
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                for event in events:
                    row = conn.execute(
                        "SELECT request_hash, checkpoint_hash FROM receipts WHERE event_id = ?",
                        (event["event_id"],),
                    ).fetchone()
                    if row is not None:
                        existing_req, existing_chk = row
                        if (
                            existing_req != event["request_hash"]
                            or existing_chk != event["checkpoint_hash"]
                        ):
                            conn.execute("ROLLBACK")
                            raise ConflictError(event["event_id"])
                        conn.execute(
                            "UPDATE receipts SET last_received_at = ?, delivery_count = delivery_count + 1 WHERE event_id = ?",
                            (now, event["event_id"]),
                        )
                        duplicates += 1
                    else:
                        conn.execute(
                            """
                            INSERT INTO receipts (
                                event_id, request_hash, checkpoint_hash, consumed_at,
                                first_received_at, last_received_at, delivery_count
                            ) VALUES (?, ?, ?, ?, ?, ?, 1)
                            """,
                            (
                                event["event_id"],
                                event["request_hash"],
                                event["checkpoint_hash"],
                                event["consumed_at"],
                                now,
                                now,
                            ),
                        )
                        inserted += 1
                conn.execute("COMMIT")
            except ConflictError:
                raise
            except Exception:
                conn.execute("ROLLBACK")
                raise
            finally:
                conn.close()
        return inserted, duplicates

    def count(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                return int(conn.execute("SELECT COUNT(*) FROM receipts").fetchone()[0])
            finally:
                conn.close()


class ConflictError(Exception):
    def __init__(self, event_id: str) -> None:
        super().__init__(f"Conflicting receipt payload for event_id={event_id}")
        self.event_id = event_id


class ReceiptReceiverApp:
    """Core OAuth 2.0 + Receipt ingestion application logic."""

    def __init__(
        self,
        config: ReceiverConfig,
        *,
        alert_sink: Callable[[dict[str, Any]], None] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self.config = config
        self.store = ReceiptStore(config.db_path)
        self.metrics = MetricsRegistry()
        self.alert_sink = alert_sink
        self.logger = logger or logging.getLogger("arkhe.receipt_receiver")

    def issue_token(
        self, client_id: str, client_secret: str, requested_scope: str | None = None
    ) -> dict[str, Any]:
        client = self.config.clients.get(client_id)
        if client is None or not hmac.compare_digest(client["secret"], client_secret):
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_client")
        scopes = set(requested_scope.split()) if requested_scope else {REQUIRED_SCOPE}
        if not scopes or not scopes.issubset(client["scopes"]):
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_scope")
        now = int(time.time())
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "iss": self.config.issuer,
            "aud": self.config.audience,
            "sub": client_id,
            "scope": " ".join(sorted(scopes)),
            "iat": now,
            "exp": now + self.config.token_ttl_seconds,
            "jti": secrets.token_hex(16),
        }
        signing_input = (
            _b64url_encode(
                json.dumps(header, separators=(",", ":"), allow_nan=False).encode("utf-8")
            )
            + "."
            + _b64url_encode(
                json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
            )
        )
        sig = hmac.new(
            self.config.signing_secret, signing_input.encode("ascii"), hashlib.sha256
        ).digest()
        token = f"{signing_input}.{_b64url_encode(sig)}"
        self.metrics.inc_oauth_issued()
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": self.config.token_ttl_seconds,
            "scope": payload["scope"],
        }

    def verify_bearer(self, authorization: str | None) -> dict[str, Any]:
        if not authorization or not authorization.startswith("Bearer "):
            self.metrics.inc_oauth_failure()
            raise PermissionError("missing_bearer")
        token = authorization[7:].strip()
        parts = token.split(".")
        if len(parts) != 3:
            self.metrics.inc_oauth_failure()
            raise PermissionError("malformed_token")
        try:
            header = _strict_json_loads(_b64url_decode(parts[0]).decode("utf-8"))
        except Exception:
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_header")
        if (
            not isinstance(header, dict)
            or not set(header.keys()).issubset(ALLOWED_JWT_HEADER_KEYS)
            or header.get("alg") != "HS256"
            or header.get("typ") not in (None, "JWT")
        ):
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_header")
        signing_input = f"{parts[0]}.{parts[1]}"
        expected_sig = hmac.new(
            self.config.signing_secret, signing_input.encode("ascii"), hashlib.sha256
        ).digest()
        try:
            actual_sig = _b64url_decode(parts[2])
        except Exception:
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_signature")
        if not hmac.compare_digest(expected_sig, actual_sig):
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_signature")
        try:
            payload = _strict_json_loads(_b64url_decode(parts[1]).decode("utf-8"))
        except Exception:
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_claims")
        if not isinstance(payload, dict):
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_claims")
        now = int(time.time())
        if payload.get("iss") != self.config.issuer or payload.get("aud") != self.config.audience:
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_audience")
        raw_exp = payload.get("exp")
        if isinstance(raw_exp, bool) or raw_exp is None:
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_claims")
        try:
            exp = int(raw_exp)
        except (TypeError, ValueError):
            self.metrics.inc_oauth_failure()
            raise PermissionError("invalid_claims")
        if exp <= now:
            self.metrics.inc_oauth_failure()
            raise PermissionError("token_expired")
        if "nbf" in payload and payload["nbf"] is not None:
            raw_nbf = payload["nbf"]
            if isinstance(raw_nbf, bool):
                self.metrics.inc_oauth_failure()
                raise PermissionError("invalid_claims")
            try:
                nbf = int(raw_nbf)
            except (TypeError, ValueError):
                self.metrics.inc_oauth_failure()
                raise PermissionError("invalid_claims")
            if nbf > now:
                self.metrics.inc_oauth_failure()
                raise PermissionError("token_not_yet_valid")
        token_scopes = set(str(payload.get("scope", "")).split())
        if REQUIRED_SCOPE not in token_scopes:
            self.metrics.inc_oauth_failure()
            raise ValueError("insufficient_scope")
        return payload

    def validate_payload(self, body: Any) -> list[dict[str, str]]:
        """Enforce strict receipt contract; reject any Lead fields or extra keys without logging values."""
        if not isinstance(body, dict) or set(body.keys()) != ALLOWED_TOP_KEYS:
            self.metrics.inc_rejected("invalid_top_level_schema")
            raise ValueError("Payload must contain exact keys: schema, events")
        if body.get("schema") != 1:
            self.metrics.inc_rejected("unsupported_schema")
            raise ValueError("Unsupported schema version; expected 1")
        events = body.get("events")
        if not isinstance(events, list) or not (1 <= len(events) <= MAX_BATCH_EVENTS):
            self.metrics.inc_rejected("invalid_events_batch")
            raise ValueError(f"events must be a non-empty list of at most {MAX_BATCH_EVENTS} items")

        validated: list[dict[str, str]] = []
        for idx, item in enumerate(events):
            if not isinstance(item, dict) or set(item.keys()) != ALLOWED_EVENT_KEYS:
                self.metrics.inc_rejected("forbidden_or_missing_event_fields")
                raise ValueError(
                    f"Event at index {idx} must contain ONLY event_id, request_hash, checkpoint_hash, consumed_at"
                )
            event_id = item["event_id"]
            request_hash = item["request_hash"]
            checkpoint_hash = item["checkpoint_hash"]
            consumed_at = item["consumed_at"]
            if not isinstance(event_id, str) or not EVENT_ID_RE.fullmatch(event_id):
                self.metrics.inc_rejected("invalid_event_id")
                raise ValueError(f"Invalid event_id at index {idx}")
            if not isinstance(request_hash, str) or not HEX64_RE.fullmatch(request_hash):
                self.metrics.inc_rejected("invalid_request_hash")
                raise ValueError(f"Invalid request_hash at index {idx}")
            if not isinstance(checkpoint_hash, str) or not HEX64_RE.fullmatch(checkpoint_hash):
                self.metrics.inc_rejected("invalid_checkpoint_hash")
                raise ValueError(f"Invalid checkpoint_hash at index {idx}")
            if not isinstance(consumed_at, str) or not ISO_UTC_RE.fullmatch(consumed_at):
                self.metrics.inc_rejected("invalid_consumed_at")
                raise ValueError(f"Invalid consumed_at at index {idx}")
            validated.append(
                {
                    "event_id": event_id,
                    "request_hash": request_hash,
                    "checkpoint_hash": checkpoint_hash,
                    "consumed_at": consumed_at,
                }
            )
        return validated

    def emit_dead_letter_alert(self, category: str, event_id: str | None = None) -> None:
        self.metrics.inc_dead_letter_alert()
        alert = {
            "service": "arkhe-crm-receipt-receiver",
            "severity": "critical",
            "category": category,
            "event_id": event_id,
            "timestamp": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        }
        # Never log any payload field values; log only structured metadata.
        self.logger.warning(
            "dead_letter_alert category=%s event_id=%s", category, event_id or "none"
        )
        if self.alert_sink is not None:
            self.alert_sink(alert)
        elif self.config.dead_letter_webhook_url:
            try:
                webhook_url = validate_webhook_url(self.config.dead_letter_webhook_url)
            except ValueError:
                self.logger.error("dead_letter_webhook_invalid_url category=%s", category)
                return
            req = urllib.request.Request(
                webhook_url,
                data=json.dumps(alert, allow_nan=False).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}), _NoRedirectHandler()
            )
            try:
                with opener.open(req, timeout=5):
                    pass
            except Exception:
                self.logger.error("dead_letter_webhook_delivery_failed category=%s", category)


def make_handler(app: ReceiptReceiverApp):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            # Structured, zero-PII request logging only.
            app.logger.info("http %s", fmt % args)

        def _send_json(self, status: int, body: dict[str, Any], route: str, start: float) -> None:
            encoded = json.dumps(body, allow_nan=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)
            app.metrics.inc_request(route, status, time.monotonic() - start)

        def _send_empty(self, status: int, route: str, start: float) -> None:
            self.send_response(status)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            app.metrics.inc_request(route, status, time.monotonic() - start)

        def do_GET(self) -> None:
            start = time.monotonic()
            if self.path == "/healthz":
                self._send_json(200, {"status": "ok"}, "/healthz", start)
                return
            if self.path == "/readyz":
                ok = app.store.ready()
                self._send_json(200 if ok else 503, {"ready": ok}, "/readyz", start)
                return
            if self.path == "/metrics":
                payload = app.metrics.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                app.metrics.inc_request("/metrics", 200, time.monotonic() - start)
                return
            self._send_json(404, {"error": "not_found"}, "unknown", start)

        def do_POST(self) -> None:
            start = time.monotonic()
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                app.metrics.inc_rejected("invalid_content_length")
                self._send_json(
                    400,
                    {"error": "invalid_content_length"},
                    self.path,
                    start,
                )
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                app.metrics.inc_rejected("payload_size")
                self._send_json(
                    413 if length > MAX_BODY_BYTES else 400,
                    {"error": "invalid_content_length"},
                    self.path,
                    start,
                )
                return
            raw = self.rfile.read(length)

            if self.path == "/oauth/token":
                self._handle_token(raw, start)
                return
            if self.path == "/v1/receipts":
                self._handle_receipts(raw, start)
                return
            self._send_json(404, {"error": "not_found"}, "unknown", start)

        def _handle_token(self, raw: bytes, start: float) -> None:
            content_type = self.headers.get("Content-Type", "")
            media_type = content_type.split(";", 1)[0].strip().lower()
            if media_type not in ALLOWED_TOKEN_CONTENT_TYPES:
                app.metrics.inc_oauth_failure()
                self._send_json(415, {"error": "unsupported_media_type"}, "/oauth/token", start)
                return

            params: dict[str, str] = {}
            if media_type == "application/json":
                try:
                    parsed = _strict_json_loads(raw.decode("utf-8"))
                except Exception:
                    app.metrics.inc_oauth_failure()
                    self._send_json(400, {"error": "invalid_request"}, "/oauth/token", start)
                    return
                if (
                    not isinstance(parsed, dict)
                    or not set(parsed.keys()).issubset(ALLOWED_TOKEN_REQUEST_KEYS)
                    or not all(isinstance(v, str) for v in parsed.values())
                ):
                    app.metrics.inc_oauth_failure()
                    self._send_json(400, {"error": "invalid_request"}, "/oauth/token", start)
                    return
                params = dict(parsed)
            else:
                try:
                    params = _parse_strict_form_urlencoded(raw)
                except (UnicodeDecodeError, ValueError):
                    app.metrics.inc_oauth_failure()
                    self._send_json(400, {"error": "invalid_request"}, "/oauth/token", start)
                    return

            if params.get("grant_type") != "client_credentials":
                app.metrics.inc_oauth_failure()
                self._send_json(400, {"error": "unsupported_grant_type"}, "/oauth/token", start)
                return

            client_id = params.get("client_id", "")
            client_secret = params.get("client_secret", "")
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                try:
                    decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
                    client_id, client_secret = decoded.split(":", 1)
                except Exception:
                    app.metrics.inc_oauth_failure()
                    self._send_json(401, {"error": "invalid_client"}, "/oauth/token", start)
                    return

            try:
                token_response = app.issue_token(client_id, client_secret, params.get("scope"))
            except PermissionError as err:
                self._send_json(401, {"error": str(err)}, "/oauth/token", start)
                return
            self._send_json(200, token_response, "/oauth/token", start)

        def _handle_receipts(self, raw: bytes, start: float) -> None:
            try:
                claims = app.verify_bearer(self.headers.get("Authorization"))
            except PermissionError as err:
                self._send_json(401, {"error": str(err)}, "/v1/receipts", start)
                return
            except ValueError as err:
                self._send_json(403, {"error": str(err)}, "/v1/receipts", start)
                return

            try:
                parsed = _strict_json_loads(raw.decode("utf-8"))
            except Exception:
                app.metrics.inc_rejected("invalid_json")
                self._send_json(400, {"error": "invalid_json"}, "/v1/receipts", start)
                return

            try:
                events = app.validate_payload(parsed)
            except ValueError as err:
                # Never log raw payload values.
                app.logger.warning(
                    "receipt_batch_rejected client=%s reason=%s", claims.get("sub"), err
                )
                self._send_json(400, {"error": str(err)}, "/v1/receipts", start)
                return

            try:
                inserted, duplicates = app.store.ingest_batch(events)
            except ConflictError as err:
                app.metrics.inc_conflict()
                app.emit_dead_letter_alert("receipt_hash_conflict", event_id=err.event_id)
                self._send_json(
                    409,
                    {"error": "event_id_conflict", "event_id": err.event_id},
                    "/v1/receipts",
                    start,
                )
                return

            app.metrics.inc_accepted(inserted)
            app.metrics.inc_duplicates(duplicates)
            app.logger.info(
                "receipt_batch_committed client=%s inserted=%d duplicates=%d",
                claims.get("sub"),
                inserted,
                duplicates,
            )
            self._send_empty(204, "/v1/receipts", start)

    return Handler


def create_server(host: str, port: int, app: ReceiptReceiverApp) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(app))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Arkhe OAuth 2.0 CRM receipt receiver service."
    )
    parser.add_argument("--host", default=os.environ.get("ARKHE_RECEIPT_HOST", "127.0.0.1"))
    parser.add_argument(
        "--port", type=int, default=int(os.environ.get("ARKHE_RECEIPT_PORT", "8443"))
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=Path(
            os.environ.get("ARKHE_RECEIPT_DB_PATH", "/var/lib/arkhe-receipts/receipts.sqlite")
        ),
    )
    parser.add_argument(
        "--vault-file",
        type=Path,
        default=Path(os.environ["ARKHE_RECEIPT_VAULT_CREDENTIALS_FILE"])
        if os.environ.get("ARKHE_RECEIPT_VAULT_CREDENTIALS_FILE")
        else None,
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    config = load_vault_config(
        db_path=args.db,
        vault_file=args.vault_file,
        clients_json=os.environ.get("ARKHE_RECEIPT_CLIENTS_JSON"),
        signing_secret=os.environ.get("ARKHE_RECEIPT_SIGNING_SECRET"),
        dead_letter_webhook_url=os.environ.get("ARKHE_DEAD_LETTER_WEBHOOK_URL", ""),
    )
    app = ReceiptReceiverApp(config)
    server = create_server(args.host, args.port, app)
    logging.getLogger("arkhe.receipt_receiver").info(
        "listening host=%s port=%d", args.host, args.port
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

"""Read-only view of the simulated broker.

The process binds one port, answers health, telemetry, and advisory endpoints,
and writes those facts to the log. It does not call the learning step. Goal
overrides on /v1/advisory and /v2/advisory require HMAC-SHA256 authentication.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import logging
import math
import os
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from arkhe_runtime.orchestrator import AgenticCognitiveCycle

LOG = logging.getLogger("arkhe.broker")

ADVISORY_SCHEMA_VERSION = "v1"
ADVISORY_SCHEMA_VERSION_V2 = "v2"
ADVISORY_HMAC_HEADER = "X-Arkhe-Signature"
ADVISORY_TIMESTAMP_HEADER = "X-Arkhe-Timestamp"
ADVISORY_HMAC_MAX_SKEW_SECONDS = 60
GOAL_TOKEN_ENV = "ARKHE_BROKER_GOAL_TOKEN"

DEFAULT_TELEMETRY = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}

_TELEMETRY_KEYS = (
    "cpu_usage",
    "network_latency",
    "active_connections",
    "memory_usage",
)

_CANONICAL_ACTION_ALIASES = {
    "TRIGGER_AGRESSIVE_PURGE": "TRIGGER_AGGRESSIVE_PURGE",
}


def canonicalize_v2_action(action: str | None) -> str | None:
    if action is None:
        return None
    return _CANONICAL_ACTION_ALIASES.get(action, action)


def sign_advisory_request(secret: str, path_and_query: str, timestamp: int) -> str:
    message = f"{path_and_query}\n{timestamp}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_advisory_hmac(
    secret: str | None,
    path_and_query: str,
    signature_header: str | None,
    timestamp_header: str | None,
    *,
    now: int | None = None,
    max_skew_seconds: int = ADVISORY_HMAC_MAX_SKEW_SECONDS,
) -> tuple[bool, str]:
    if not secret:
        return False, "goal override authentication not configured"
    if not signature_header or not timestamp_header:
        return False, "missing HMAC authentication headers for goal override"
    try:
        timestamp = int(timestamp_header.strip())
    except ValueError:
        return False, "invalid HMAC timestamp header"
    current = int(time.time()) if now is None else int(now)
    if abs(current - timestamp) > max_skew_seconds:
        return False, "expired HMAC timestamp"
    expected = sign_advisory_request(secret, path_and_query, timestamp)
    if not hmac.compare_digest(expected, signature_header.strip().lower()):
        return False, "invalid HMAC signature"
    return True, "ok"


class BrokerService(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        port: int,
        cycle: AgenticCognitiveCycle,
        telemetry: dict,
        hmac_secret: str | None = None,
        goal_token: str | None = None,
    ):
        self.cycle = cycle
        self.telemetry = dict(telemetry)
        self.hmac_secret = (
            hmac_secret.strip()
            if isinstance(hmac_secret, str) and hmac_secret.strip()
            else os.environ.get("ARKHE_ADVISORY_HMAC_SECRET", "").strip() or None
        )
        configured = goal_token if goal_token is not None else os.environ.get(GOAL_TOKEN_ENV)
        self.goal_token: str | None = configured.strip() if isinstance(configured, str) and configured.strip() else None
        self._lock = threading.Lock()
        super().__init__(("127.0.0.1", port), _Handler)

    def authorize_goal_override(self, auth_header: str | None) -> bool:
        if not self.goal_token or not auth_header:
            return False
        scheme, _, token = auth_header.strip().partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            return False
        return hmac.compare_digest(token.strip(), self.goal_token)

    @property
    def port(self) -> int:
        return int(self.server_address[1])


def _parse_advisory_query(query: str, defaults: dict) -> tuple[dict, str | None]:
    params = parse_qs(query, keep_blank_values=False)
    telemetry = {key: float(defaults.get(key, 0.0)) for key in _TELEMETRY_KEYS}
    for key in _TELEMETRY_KEYS:
        if key in params:
            raw_val = params[key][0]
            try:
                parsed = float(raw_val)
            except ValueError as exc:
                raise ValueError(f"invalid numeric telemetry parameter: {key}") from exc
            if not math.isfinite(parsed):
                raise ValueError(f"non-finite telemetry parameter: {key}")
            telemetry[key] = parsed
    goal = params["goal"][0].strip() if "goal" in params and params["goal"][0].strip() else None
    return telemetry, goal


def _build_ranked_actions(plan: dict, *, canonical_v2: bool = False) -> list[dict]:
    ranked: list[dict] = []
    seen: set[str] = set()
    for subgoal in plan.get("subgoals", []):
        for cand in subgoal.get("candidates", []):
            action = cand.get("action")
            if canonical_v2:
                action = canonicalize_v2_action(action)
            if not action or action in seen:
                continue
            seen.add(action)
            ranked.append(
                {
                    "action": action,
                    "value": float(cand.get("value", 0.0)),
                    "ethics": str(cand.get("ethics", "ALLOW")),
                    "rollout_depth": int(cand.get("rollout_depth", plan.get("horizon", 1))),
                }
            )
    ranked.sort(key=lambda item: item["value"], reverse=True)
    return ranked


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path == "/health":
            self._send({"status": "ok", "mode": "read-only", "port": self.server.port})
            return
        if parsed.path == "/telemetry":
            with self.server._lock:
                decision = self.server.cycle.decide(self.server.telemetry, mutate=False)
            self._send(
                {
                    "mode": "read-only",
                    "telemetry": self.server.telemetry,
                    "anchor": decision["anchor"],
                    "action": decision["action"],
                    "saturation": decision["saturation"],
                }
            )
            return
        if parsed.path in ("/v1/advisory", "/v2/advisory"):
            is_v2 = parsed.path == "/v2/advisory"
            try:
                telemetry, external_goal = _parse_advisory_query(parsed.query, self.server.telemetry)
            except ValueError as exc:
                self._send({"error": str(exc), "mode": "read-only"}, status=400)
                return
            if external_goal is not None:
                has_hmac_headers = bool(
                    self.headers.get(ADVISORY_HMAC_HEADER)
                    or self.headers.get(ADVISORY_TIMESTAMP_HEADER)
                )
                if self.server.hmac_secret is not None or has_hmac_headers:
                    path_and_query = f"{parsed.path}?{parsed.query}" if parsed.query else parsed.path
                    ok, reason = verify_advisory_hmac(
                        self.server.hmac_secret,
                        path_and_query,
                        self.headers.get(ADVISORY_HMAC_HEADER),
                        self.headers.get(ADVISORY_TIMESTAMP_HEADER),
                    )
                    if not ok:
                        LOG.info("rejected unauthenticated goal override path=%s reason=%s", parsed.path, reason)
                        self._send({"error": reason, "mode": "read-only"}, status=401)
                        return
                elif self.server.goal_token is not None:
                    if not self.server.authorize_goal_override(self.headers.get("Authorization")):
                        LOG.info(
                            "ignored unauthenticated goal override goal=%s port=%s",
                            external_goal,
                            self.server.port,
                        )
                        external_goal = None
                else:
                    reason = "goal override authentication not configured"
                    LOG.info("rejected unauthenticated goal override path=%s reason=%s", parsed.path, reason)
                    self._send({"error": reason, "mode": "read-only"}, status=401)
                    return
            with self.server._lock:
                decision = self.server.cycle.decide(
                    telemetry,
                    external_goal=external_goal,
                    mutate=False,
                )
            ethics = decision["ethics"]
            plan = decision["plan"]
            action = canonicalize_v2_action(decision["action"]) if is_v2 else decision["action"]
            self._send(
                {
                    "schema_version": ADVISORY_SCHEMA_VERSION_V2 if is_v2 else ADVISORY_SCHEMA_VERSION,
                    "mode": "read-only",
                    "telemetry": telemetry,
                    "anchor": decision["anchor"],
                    "goal": decision["goal"]["goal"],
                    "action": action,
                    "saturation": decision["saturation"],
                    "horizon": int(plan.get("horizon", self.server.cycle.meta.horizon)),
                    "ethics": {
                        "verdict": ethics["verdict"],
                        "penalty": float(ethics["penalty"]),
                        "reasons": list(ethics.get("reasons", [])),
                    },
                    "ranked_actions": _build_ranked_actions(plan, canonical_v2=is_v2),
                }
            )
            return
        self.send_error(404)

    def do_POST(self) -> None:
        LOG.info("rejected write path=%s port=%s", self.path, self.server.port)
        self.send_error(405)

    def _send(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        LOG.info("request port=%s " + fmt, self.server.port, *args)


def bind_service(
    port: int,
    telemetry: dict | None = None,
    cycle: AgenticCognitiveCycle | None = None,
    hmac_secret: str | None = None,
    goal_token: str | None = None,
) -> BrokerService:
    service = BrokerService(
        port,
        cycle or AgenticCognitiveCycle(),
        telemetry or DEFAULT_TELEMETRY,
        hmac_secret=hmac_secret,
        goal_token=goal_token,
    )
    LOG.info("listening host=127.0.0.1 port=%s mode=read-only", service.port)
    return service


def probe(host: str, port: int, timeout: float = 0.5) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            LOG.info("probe connected host=%s port=%s", host, port)
            return "connected"
    except OSError as exc:
        LOG.info("probe failed host=%s port=%s error=%s", host, port, exc)
        return "failed"


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    parser = argparse.ArgumentParser(description="Read-only simulated broker")
    parser.add_argument("--port", type=int, default=int(os.environ.get("ARKHE_BROKER_PORT", "8765")))
    args = parser.parse_args()
    try:
        service = bind_service(args.port)
    except OSError as exc:
        LOG.info("bind failed port=%s error=%s", args.port, exc)
        raise
    service.serve_forever()


if __name__ == "__main__":
    main()

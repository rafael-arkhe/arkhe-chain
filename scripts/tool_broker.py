"""Budget mediator for trusted adapters; built-in tools run in short-lived workers.

This is not a sandbox for arbitrary code or an authoritative model token meter.
"""

import json
import math
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from pathlib import Path
from threading import RLock


class BudgetExceeded(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def natural(value, name):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a nonnegative integer")
    return value


def strict_printable_str(value, name, *, max_len=256):
    if (
        not isinstance(value, str)
        or not value
        or len(value) > max_len
        or value != value.strip()
        or not value.isprintable()
        or not unicodedata.is_normalized("NFC", value)
    ):
        raise ValueError(f"{name} must be a non-empty printable NFC string")
    return value


def strict_loopback_http_url(value, name="base_url"):
    url = strict_printable_str(value, name, max_len=2048)
    if any(c.isspace() for c in url) or "?" in url or "#" in url:
        raise ValueError(f"{name} must be a loopback HTTP endpoint")
    parsed = urllib.parse.urlsplit(url)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"{name} has an invalid port") from error
    if (
        parsed.scheme != "http"
        or parsed.hostname not in ("127.0.0.1", "localhost", "::1")
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or parsed.netloc.endswith(":")
        or parsed.query
        or parsed.fragment
        or parsed.path not in ("", "/")
        or (port is not None and not (1 <= port <= 65535))
    ):
        raise ValueError(f"{name} must be a loopback HTTP endpoint")
    return url.rstrip("/")


def strict_https_or_loopback_url(url, label="url"):
    cleaned = strict_printable_str(url, label, max_len=2048)
    if any(c.isspace() for c in cleaned):
        raise ValueError(f"{label} must use https:// or loopback http://")
    parsed = urllib.parse.urlsplit(cleaned)
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"{label} has an invalid port") from error
    hostname = parsed.hostname
    if (
        parsed.scheme not in ("https", "http")
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
        or "\\" in parsed.netloc
        or parsed.netloc.endswith(":")
        or (port is not None and not (1 <= port <= 65535))
        or (parsed.scheme == "http" and hostname not in ("127.0.0.1", "localhost", "::1"))
    ):
        raise ValueError(f"{label} must use https:// or loopback http://")
    return cleaned


def parse_strict_json(raw: str | bytes):
    """Parse JSON under strict AACA/F0.1 discipline (UTF-8, finite, unique NFC keys, no surrogates)."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("JSON input must be valid UTF-8") from exc
    elif isinstance(raw, str):
        try:
            raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("JSON input must be valid UTF-8 without surrogates") from exc
        text = raw
    else:
        raise ValueError("JSON input must be str or bytes")

    def reject_nonfinite(token):
        raise ValueError(f"nonfinite JSON constant: {token}")

    def parse_finite_float(token):
        value = float(token)
        if not math.isfinite(value):
            raise ValueError(f"nonfinite JSON float overflow: {token}")
        return value

    def unique_nfc_pairs(pairs):
        result = {}
        seen_nfc = set()
        for key, value in pairs:
            try:
                key.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError("JSON object key contains invalid UTF-8/surrogate") from exc
            nfc_key = unicodedata.normalize("NFC", key)
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            if nfc_key in seen_nfc:
                raise ValueError(f"duplicate JSON key after NFC normalization: {nfc_key!r}")
            seen_nfc.add(nfc_key)
            result[key] = value
        return result

    parsed = json.loads(
        text,
        object_pairs_hook=unique_nfc_pairs,
        parse_constant=reject_nonfinite,
        parse_float=parse_finite_float,
    )
    stack = [parsed]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                raise ValueError("decoded JSON string contains invalid UTF-8/surrogate") from exc
        elif isinstance(current, dict):
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return parsed


class ToolBroker:
    """One instance per task/arm/attempt; same limits, independent counters.

    Token reservation is an upper-bound admission check for a future trusted
    provider adapter. It is not inferred from text or accepted from the agent.
    Unsettled grants retain their full reservation; no optimistic refunds.
    """

    def __init__(self, limits, data=None, clock=time.monotonic):
        self.max_tokens = natural(limits["max_tokens"], "max_tokens")
        self.max_tool_calls = natural(limits["max_tool_calls"], "max_tool_calls")
        wall = limits["max_wall_clock"]
        if (
            isinstance(wall, bool)
            or not isinstance(wall, (int, float))
            or not math.isfinite(wall)
            or wall <= 0
        ):
            raise ValueError("max_wall_clock must be positive and finite")
        self._clock = clock
        self._started = clock()
        self._deadline = self._started + wall
        self._data = parse_strict_json(json.dumps(data or {}, allow_nan=False))
        self._lock = RLock()
        self._grants = {}
        self._next_grant = 0
        self._tokens = 0
        self._reserved = 0
        self._calls = 0
        self._closed = False
        self._failure = None
        self.events = []

    def _check(self):
        if self._failure:
            raise BudgetExceeded(self._failure)
        if self._closed:
            raise RuntimeError("broker closed")
        if self._clock() >= self._deadline:
            self._fail("timeout")

    def _fail(self, reason):
        self._failure = reason
        self.events.append({"event": "budget_rejected", "reason": reason})
        raise BudgetExceeded(reason)

    def reserve_tokens(self, upper_bound):
        """Host-only API: provider must enforce this bound on total metered tokens."""
        with self._lock:
            self._check()
            natural(upper_bound, "upper_bound")
            if self._tokens + self._reserved + upper_bound > self.max_tokens:
                self._fail("token_limit")
            grant = self._next_grant
            self._next_grant += 1
            self._grants[grant] = upper_bound
            self._reserved += upper_bound
            self.events.append(
                {"event": "tokens_reserved", "grant": grant, "upper_bound": upper_bound}
            )
            return grant

    def settle_tokens(self, grant, measured):
        """Host-only, trusted provider usage; never expose settlement to a candidate."""
        with self._lock:
            natural(grant, "grant")
            natural(measured, "measured")
            if grant not in self._grants:
                raise ValueError("unknown or already settled grant")
            bound = self._grants[grant]
            if measured > bound:
                # Preserve the actual reported overrun rather than hiding its cost.
                self._tokens += measured
                self._reserved -= self._grants.pop(grant)
                self._fail("token_limit")
            self._tokens += measured
            self._reserved -= self._grants.pop(grant)
            self.events.append({"event": "tokens_settled", "grant": grant, "measured": measured})
            self._check()

    def call(self, name, arguments):
        with self._lock:
            self._check()
            if self._calls >= self.max_tool_calls:
                self._fail("tool_limit")
            if name not in ("lookup", "add"):
                raise ValueError("tool not allowed")
            payload = json.dumps(
                {"name": name, "arguments": arguments, "data": self._data}, allow_nan=False
            ).encode()
            if len(payload) > 65536:
                raise ValueError("tool input too large")
            self._calls += 1
            self.events.append({"event": "tool_started", "name": name, "call": self._calls})
            remaining = self._deadline - self._clock()
            if remaining <= 0:
                self._fail("timeout")
            try:
                # Only this fixed worker runs: no candidate executable or shell.
                process = subprocess.run(
                    [sys.executable, "-I", str(Path(__file__).resolve()), "--worker"],
                    input=payload,
                    capture_output=True,
                    timeout=remaining,
                    check=False,
                    creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0,
                )
            except subprocess.TimeoutExpired:
                self._fail("timeout")
            self._check()
            if process.returncode:
                raise ValueError("tool rejected arguments")
            result = parse_strict_json(process.stdout)
            self.events.append({"event": "tool_finished", "name": name, "call": self._calls})
            return result

    def usage(self):
        with self._lock:
            return {
                "tokens": self._tokens + self._reserved,
                "tool_calls": self._calls,
                "wall_seconds": max(0, self._clock() - self._started),
                "measured_tokens": self._tokens,
                "reserved_tokens": self._reserved,
            }

    def remaining_seconds(self):
        with self._lock:
            self._check()
            return self._deadline - self._clock()

    def reject_budget(self, reason):
        """Trusted adapter reports a terminal provider-enforced budget stop."""
        if reason not in ("timeout", "token_limit", "tool_limit"):
            raise ValueError("unknown budget rejection")
        with self._lock:
            self._fail(reason)

    def finish(self):
        with self._lock:
            self._check()
            if self._grants:
                raise RuntimeError("unsettled token grants prevent completion")
            self._closed = True
            return self.usage()


def worker(payload):
    args = payload["arguments"]
    if payload["name"] == "lookup":
        key = args["key"]
        if not isinstance(key, str):
            raise ValueError("lookup key must be a string")
        return payload["data"][key]
    if payload["name"] == "add":
        values = args["values"]
        if not isinstance(values, list) or len(values) > 256:
            raise ValueError("bounded list required")
        if any(
            isinstance(v, bool) or not isinstance(v, int) or v.bit_length() > 1024 for v in values
        ):
            raise ValueError("bounded integers required")
        return sum(values)
    raise ValueError("tool not allowed")


if __name__ == "__main__":
    if sys.argv[1:] != ["--worker"]:
        raise SystemExit("Import ToolBroker; only --worker is supported as a subprocess.")
    raw = sys.stdin.buffer.read(65537)
    if len(raw) > 65536:
        raise SystemExit("input too large")
    print(json.dumps(worker(parse_strict_json(raw)), allow_nan=False))

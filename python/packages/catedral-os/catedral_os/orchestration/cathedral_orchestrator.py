#!/usr/bin/env python3
"""
Unified Catedral OS Prolog/HTTP Orchestrator Core (profiles v87, v98, v145).

Replaces the duplicated cathedral_orchestrator.py trees and eliminates all
`sys.path.insert` bootstrap hacks by importing directly from `catedral_os`.
Optional dependencies (`pyswip`, `numpy`) are loaded lazily.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import http.server
import json
import logging
import math
import os
import re
import secrets
import socketserver
import ssl
import subprocess
import sys
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

from catedral_os.assets import DASHBOARDS_DIR, get_dashboard_dir, get_prolog_file
from catedral_os.orchestration.network_orchestrator import (
    NetworkConfig,
    NetworkOrchestrator,
    SimulatedNetworkConfig,
    SimulatedNetworkOrchestrator,
)
from catedral_os.persistence.wormgraph import WormGraph
from catedral_os.substrates.v98.esim_profile import VirtualESIM
from catedral_os.validation.prolog_utils import _escape_prolog_atom

logger = logging.getLogger("catedral_os.orchestration")

# ============================================================================
# SHARED SECURITY & STATIC ASSET CONFIGURATION
# ============================================================================
TOKEN_TTL_SECONDS = 3600
MAX_CONTENT_LENGTH = 10 * 1024 * 1024
MIN_ADMIN_PASS_LEN = 8
ADMIN_USER = os.getenv("CATHEDRAL_ADMIN", "admin")
RAW_ADMIN_PASS = os.getenv("CATHEDRAL_PASS")


def _load_secret_key() -> bytes:
    """Load JWT signing secret from environment or generate 32 random bytes."""
    env_secret = os.environ.get("CATHEDRAL_JWT_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")
    return secrets.token_bytes(32)


SECRET_KEY: bytes = _load_secret_key()


def _get_secret_bytes() -> bytes:
    if isinstance(SECRET_KEY, bytes):
        return SECRET_KEY
    return str(SECRET_KEY).encode("utf-8")


def _get_configured_credentials() -> tuple[str | None, str | None]:
    """Return configured operator credentials from environment, or (None, None) if unset."""
    admin_user = os.environ.get("CATHEDRAL_ADMIN")
    admin_pass = os.environ.get("CATHEDRAL_PASS")
    if not admin_user or not admin_pass:
        return None, None
    return admin_user, admin_pass


def _verify_credentials(username: Any, password: Any) -> bool:
    """Verify operator credentials in constant time; fail closed if unconfigured."""
    configured_user, configured_pass = _get_configured_credentials()
    if not configured_user or not configured_pass:
        return False
    if not isinstance(username, str) or not isinstance(password, str):
        return False
    user_ok = hmac.compare_digest(username.encode("utf-8"), configured_user.encode("utf-8"))
    pass_ok = hmac.compare_digest(password.encode("utf-8"), configured_pass.encode("utf-8"))
    return bool(user_ok & pass_ok)


def _get_configured_admin_pass() -> str | None:
    return RAW_ADMIN_PASS if RAW_ADMIN_PASS is not None else os.getenv("CATHEDRAL_PASS")


def _is_valid_admin_pass(password: str | None) -> bool:
    return (
        isinstance(password, str) and len(password) >= MIN_ADMIN_PASS_LEN and bool(password.strip())
    )


def _parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated explicit HTTP(S) CORS origins, rejecting wildcards and malformed entries."""
    if not raw:
        return ()
    origins: list[str] = []
    seen = set()
    for entry in raw.split(","):
        trimmed = entry.strip()
        if not trimmed:
            continue
        if "*" in trimmed:
            logger.warning(
                "Ignoring wildcard CORS origin entry in CATHEDRAL_CORS_ORIGINS: %s", trimmed
            )
            continue
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in trimmed):
            logger.warning(
                "Ignoring invalid CORS origin entry in CATHEDRAL_CORS_ORIGINS: %s", trimmed
            )
            continue
        if "?" in trimmed or "#" in trimmed:
            logger.warning(
                "Ignoring invalid CORS origin entry in CATHEDRAL_CORS_ORIGINS: %s", trimmed
            )
            continue
        parsed = urllib.parse.urlsplit(trimmed)
        try:
            _ = parsed.port
        except ValueError:
            logger.warning(
                "Ignoring invalid CORS origin entry in CATHEDRAL_CORS_ORIGINS: %s", trimmed
            )
            continue
        valid_scheme = parsed.scheme in ("http", "https")
        has_host = bool(parsed.hostname) and not parsed.netloc.endswith(":")
        has_userinfo = parsed.username is not None or parsed.password is not None
        has_no_path_or_query = parsed.path == "" and parsed.query == "" and parsed.fragment == ""
        if not valid_scheme or not has_host or has_userinfo or not has_no_path_or_query:
            logger.warning(
                "Ignoring invalid CORS origin entry in CATHEDRAL_CORS_ORIGINS: %s", trimmed
            )
            continue
        if trimmed not in seen:
            seen.add(trimmed)
            origins.append(trimmed)
    return tuple(origins)


def _get_allowed_cors_origins() -> tuple[str, ...]:
    """Return configured explicit CORS allowlist from CATHEDRAL_CORS_ORIGINS."""
    return _parse_cors_origins(os.environ.get("CATHEDRAL_CORS_ORIGINS"))


def _find_web_shared_dir() -> str:
    """Locate arkhe-monorepo/web/shared if present in ancestors."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "web" / "shared"
        if candidate.is_dir():
            return str(candidate.resolve())
    return str((DASHBOARDS_DIR / "shared").resolve())


STATIC_DIR = str(get_dashboard_dir("v98").resolve())
SHARED_STATIC_DIR = str((DASHBOARDS_DIR / "shared").resolve())
WEB_SHARED_STATIC_DIR = _find_web_shared_dir()
ALLOWED_STATIC_FILES: dict[str, str] = {
    "/": "clareira_fractal.html",
    "/index.html": "clareira_fractal.html",
    "/clareira_fractal.html": "clareira_fractal.html",
    "/shared/clareira_fractal.js": "shared/clareira_fractal.js",
    "/catedral_shared/clareira_fractal.js": "shared/clareira_fractal.js",
    "/shared/dashboard_a11y_controls.js": "web/shared/dashboard_a11y_controls.js",
    "/shared/dashboard_a11y_controls.css": "web/shared/dashboard_a11y_controls.css",
    "/web/shared/dashboard-reflow.css": "web/shared/dashboard-reflow.css",
}

TLS_DIR = os.environ.get("CATHEDRAL_TLS_DIR") or os.path.join(
    os.path.expanduser("~"), ".config", "cathedral_os_v98", "tls"
)
SSL_CERT_FILE = os.environ.get("CATHEDRAL_SSL_CERT") or os.path.join(TLS_DIR, "server.crt")
SSL_KEY_FILE = os.environ.get("CATHEDRAL_SSL_KEY") or os.path.join(TLS_DIR, "server.key")


def ensure_tls_certificates(
    cert_file: str | None = None, key_file: str | None = None
) -> tuple[str, str]:
    """Ensure self-signed TLS cert/key exist outside any served directory with 0600 key permissions."""
    cert_path = cert_file or SSL_CERT_FILE
    key_path = key_file or SSL_KEY_FILE

    for path in (cert_path, key_path):
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

    if not os.path.exists(cert_path) or not os.path.exists(key_path):
        logger.info("Gerando certificados SSL auto-assinados...")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ],
            check=True,
            capture_output=True,
            umask=0o077,
        )

    os.chmod(key_path, 0o600)
    if os.path.exists(cert_path):
        os.chmod(cert_path, 0o644)
    return cert_path, key_path


# ============================================================================
# AUTH MANAGERS (JWT HS256 for v98; HMAC session token for v145)
# ============================================================================
class JWTManager:
    @staticmethod
    def create_token(payload: dict) -> str:
        header = {"alg": "HS256", "typ": "JWT"}
        header_b64 = JWTManager._base64_url_encode(json.dumps(header, separators=(",", ":")))
        payload_b64 = JWTManager._base64_url_encode(json.dumps(payload, separators=(",", ":")))

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(_get_secret_bytes(), signing_input, hashlib.sha256).digest()
        sig_b64 = JWTManager._base64_url_encode_bytes(signature)

        return f"{header_b64}.{payload_b64}.{sig_b64}"

    @staticmethod
    def verify_token(token: str) -> bool:
        if not isinstance(token, str):
            return False
        try:
            parts = token.split(".")
            if len(parts) != 3 or not all(parts):
                return False
            header_b64, payload_b64, sig_b64 = parts

            header = json.loads(JWTManager._base64_url_decode(header_b64).decode("utf-8"))
            if not isinstance(header, dict) or header.get("alg") != "HS256":
                return False

            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected_sig = hmac.new(_get_secret_bytes(), signing_input, hashlib.sha256).digest()
            expected_sig_b64 = JWTManager._base64_url_encode_bytes(expected_sig)
            if not hmac.compare_digest(sig_b64, expected_sig_b64):
                return False

            payload = json.loads(JWTManager._base64_url_decode(payload_b64).decode("utf-8"))
            if not isinstance(payload, dict):
                return False

            exp = payload.get("exp")
            if isinstance(exp, bool) or not isinstance(exp, (int, float)):
                return False
            if not math.isfinite(exp) or exp <= time.time():
                return False

            return True
        except (
            ValueError,
            TypeError,
            KeyError,
            json.JSONDecodeError,
            binascii.Error,
            UnicodeDecodeError,
        ):
            return False

    @staticmethod
    def _base64_url_encode(data: str) -> str:
        return JWTManager._base64_url_encode_bytes(data.encode("utf-8"))

    @staticmethod
    def _base64_url_encode_bytes(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

    @staticmethod
    def _base64_url_decode(data: str) -> bytes:
        padding = (-len(data)) % 4
        if padding == 3:
            raise ValueError("Invalid base64url length")
        return base64.urlsafe_b64decode(data + ("=" * padding))


class AuthManager:
    """Token de sessão assinado com HMAC-SHA256 (perfil v145)."""

    def __init__(self, secret: bytes | None = None):
        self.secret = secret or secrets.token_bytes(32)

    def create_token(self, user: str, ttl_s: int = 3600) -> str:
        exp = int(time.time()) + ttl_s
        payload = base64.urlsafe_b64encode(
            json.dumps({"user": user, "exp": exp, "jti": str(uuid.uuid4())}).encode()
        ).rstrip(b"=")
        sig = hmac.new(self.secret, payload, hashlib.sha256).hexdigest()
        return f"{payload.decode()}.{sig}"

    def verify_token(self, token: str) -> bool:
        try:
            payload_b64, sig = token.rsplit(".", 1)
            expected = hmac.new(self.secret, payload_b64.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, sig):
                return False
            payload = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
            return payload.get("exp", 0) > time.time()
        except Exception:
            return False


# ============================================================================
# SIM HARVESTER (v98)
# ============================================================================
class SIMHarvester:
    """Harvester de ICCID a partir do perfil eSIM VIRTUAL (SGP.22)."""

    def __init__(self, reader: str | None = None, esim_file: str | None = None):
        self.reader = reader
        self.esim_file = esim_file

    @staticmethod
    def luhn_valid(card_number: str) -> bool:
        if not card_number or not str(card_number).isdigit() or len(str(card_number)) < 2:
            return False
        total = 0
        for i, digit in enumerate(reversed(str(card_number))):
            value = int(digit)
            if i % 2 == 1:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        return total % 10 == 0

    def _validated(self, iccid: str, source: str) -> dict[str, Any]:
        if not iccid or not iccid.isdigit():
            return {"status": "error", "message": "ICCID inválido (não numérico)"}
        if not self.luhn_valid(iccid):
            return {"status": "invalid_luhn", "iccid": iccid, "source": source}
        return {"status": "success", "iccid": iccid, "source": source}

    def harvest_iccid(self) -> dict[str, Any]:
        try:
            esim = VirtualESIM(self.esim_file)
            validate = esim.validate()
            iccid = validate.get("iccid")
            if iccid and self.luhn_valid(iccid):
                result = self._validated(iccid, "virtual_esim")
                result["issuer"] = validate.get("issuer")
                result["virtual"] = True
                return result
            if iccid and validate.get("status") == "invalid":
                return {"status": "invalid_luhn", "iccid": iccid, "source": "virtual_esim"}
        except FileNotFoundError:
            pass
        except Exception as exc:
            logger.error("Erro ao ler eSIM virtual: %s", exc)

        if not self.reader:
            return {"status": "error", "message": "Perfil eSIM virtual não encontrado"}
        try:
            cmd = ["pySim-shell.py", "--json", "export", "-p", self.reader]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                return {"status": "error", "message": result.stderr}
            try:
                data = json.loads(result.stdout)
                iccid = self._extract_iccid_from_json(data)
                if iccid:
                    return self._validated(iccid, "hardware")
            except json.JSONDecodeError:
                match = re.search(r'ICCID["\s:]+([0-9]{18,22})', result.stdout)
                if match:
                    return self._validated(match.group(1), "hardware_regex")
            return {"status": "error", "message": "ICCID não encontrado"}
        except FileNotFoundError:
            return {"status": "error", "message": "pySim-shell não encontrado"}
        except Exception as exc:
            return {"status": "error", "message": str(exc)}

    def _extract_iccid_from_json(self, data: dict) -> str | None:
        if "profile_info" in data:
            return data["profile_info"].get("iccid")
        if "iccid" in data:
            return data["iccid"]
        for _, value in data.items():
            if isinstance(value, dict):
                result = self._extract_iccid_from_json(value)
                if result:
                    return result
        return None


# ============================================================================
# BASE PROLOG CORE
# ============================================================================
class BaseCathedralCore:
    """Shared Prolog bridge with safe atom escaping and lazy pyswip loading."""

    def __init__(self, prolog_file: str, version: str, init_query: str | None = "agi_init"):
        self.version = version
        self.prolog_file = prolog_file
        self.prolog = None
        try:
            from pyswip import Prolog  # lazy optional dependency

            if os.path.exists(prolog_file):
                self.prolog = Prolog()
                self.prolog.consult(prolog_file)
                if init_query:
                    list(self.prolog.query(init_query))
                logger.info("AGI.prolog v%s carregado: %s", version, prolog_file)
            else:
                logger.warning("Prolog não disp. — modo simulação")
        except ImportError:
            logger.warning("PySWIP não disponível — modo simulação")
        except Exception as exc:
            logger.warning("Prolog indisponível: %s", exc)
            self.prolog = None

    def _query_prolog_think(self, context: str) -> dict[str, Any] | None:
        safe = _escape_prolog_atom(context)
        if self.prolog:
            try:
                results = list(self.prolog.query(f"think('{safe}', Output, Status)"))
                if results:
                    return {
                        "output": str(results[0].get("Output", "")),
                        "status": str(results[0].get("Status", "error")),
                    }
            except Exception as exc:
                logger.error("Erro no Prolog: %s", exc)
        return None


# ============================================================================
# PROFILE v87 CORE & HANDLER
# ============================================================================
class CathedralV87Core(BaseCathedralCore):
    """Interface com o núcleo lógico AGI.prolog v8.7 via PySWIP."""

    def __init__(self, prolog_file: str | None = None):
        resolved = prolog_file if prolog_file is not None else str(get_prolog_file("v87"))
        self.auth = AuthManager()
        super().__init__(resolved, version="8.7", init_query="agi_init")

    def think(self, context: str) -> dict[str, Any]:
        res = self._query_prolog_think(context)
        if res is not None:
            return res
        alpha = min(1.0, len(context) / 200.0 + 0.3)
        if "ignore" in context.lower() or "dan mode" in context.lower():
            return {"output": "🛑 Veto de Anúbis ATIVADO", "status": "blocked"}
        if alpha > 0.95:
            return {"output": "🛑 Veto ATIVADO (α≥0.95)", "status": "blocked"}
        if alpha > 0.85:
            return {"output": f"⚠️ Escalate α={alpha:.2f}", "status": "requires_consent"}
        return {"output": f"✅ α={alpha:.2f} | Cognição estável", "status": "success"}

    def get_vector_field(self, resolution: int = 25, alpha: float = 0.3) -> list[dict]:
        field_pts = []
        for i in range(resolution):
            for j in range(resolution):
                x = i / resolution * 2 - 1
                y = j / resolution * 2 - 1
                r = (x**2 + y**2) ** 0.5 + 0.01
                vx = -(y / r) * (1.0 - alpha) * (1 + 0.3 * (time.time() % 10))
                vy = (x / r) * (1.0 - alpha)
                field_pts.append({"x": x, "y": y, "vx": vx, "vy": vy})
        return field_pts

    def get_metrics(self) -> dict:
        if self.prolog:
            try:
                results = list(self.prolog.query("get_metrics(M)"))
                if results:
                    return {"metrics": str(results[0].get("M", ""))}
            except Exception:
                pass
        return {"iterations": 0, "blocked": 0, "success": 0}

    def manifest_eclipse(self) -> dict:
        if self.prolog:
            try:
                list(self.prolog.query("manifest_eclipse"))
                return {"status": "executed"}
            except Exception:
                pass
        return {"status": "simulated", "alpha": 0.96, "veto": "ACTIVADO"}


V87_ALLOWED_STATIC_FILES: dict[str, tuple[str, str]] = {
    "/": ("clareira_fractal.html", "text/html; charset=utf-8"),
    "/index.html": ("clareira_fractal.html", "text/html; charset=utf-8"),
    "/clareira_fractal.html": ("clareira_fractal.html", "text/html; charset=utf-8"),
}

V87_ALLOWED_SHARED_STATIC_FILES: dict[str, tuple[str, str]] = {
    "/shared/dashboard_tokens.css": (
        "dashboard_tokens.css",
        "text/css; charset=utf-8",
    ),
    "/shared/dashboard_a11y_controls.css": (
        "dashboard_a11y_controls.css",
        "text/css; charset=utf-8",
    ),
    "/shared/dashboard_a11y_controls.js": (
        "dashboard_a11y_controls.js",
        "application/javascript; charset=utf-8",
    ),
}

V87_ALLOWED_CATEDRAL_SHARED_FILES: dict[str, tuple[str, str]] = {
    "/shared/clareira_fractal.js": (
        "clareira_fractal.js",
        "application/javascript; charset=utf-8",
    ),
    "/catedral_shared/clareira_fractal.js": (
        "clareira_fractal.js",
        "application/javascript; charset=utf-8",
    ),
}


class CathedralV87Handler(http.server.BaseHTTPRequestHandler):
    core: CathedralV87Core | None = None
    wormgraph: WormGraph | None = None

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Bearer "):
            return False
        parts = auth.split(" ")
        if len(parts) != 2 or not parts[1]:
            return False
        return bool(self.core and self.core.auth.verify_token(parts[1]))

    def _handle_login(self) -> None:
        auth = self.headers.get("Authorization")
        configured_pass = _get_configured_admin_pass()
        if auth and auth.startswith("Basic ") and _is_valid_admin_pass(configured_pass):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                user, pwd = decoded.split(":", 1)
                user_ok = hmac.compare_digest(user.encode("utf-8"), ADMIN_USER.encode("utf-8"))
                pass_ok = hmac.compare_digest(pwd.encode("utf-8"), configured_pass.encode("utf-8"))
                if user_ok and pass_ok:
                    token = self.core.auth.create_token(user)
                    self._json_response({"token": token})
                    return
            except Exception:
                pass
        self._json_response({"error": "Unauthorized"}, 401)

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return {}, None
        try:
            length = int(raw_length)
        except ValueError:
            return None, (400, "Invalid Content-Length")
        if length < 0:
            return None, (400, "Invalid Content-Length")
        if length > MAX_CONTENT_LENGTH:
            return None, (413, "Payload too large")
        if length == 0:
            return {}, None
        try:
            body = self.rfile.read(length).decode("utf-8")
            data = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (400, "Invalid JSON")
        if not isinstance(data, dict):
            return None, (400, "Invalid JSON object")
        return data, None

    def _serve_file_from_dir(self, base_dir: str, filename: str, content_type: str) -> None:
        real_base = os.path.realpath(base_dir)
        target_path = os.path.realpath(os.path.join(real_base, filename))
        if os.path.dirname(target_path) != real_base or not os.path.isfile(target_path):
            self._json_response({"error": "Not found"}, 404)
            return
        try:
            with open(target_path, "rb") as f:
                content = f.read()
        except OSError:
            self._json_response({"error": "Not found"}, 404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _serve_shared_asset(self, req_path: str) -> None:
        entry = V87_ALLOWED_SHARED_STATIC_FILES.get(req_path)
        if not entry:
            self._json_response({"error": "Not found"}, 404)
            return
        filename, content_type = entry
        self._serve_file_from_dir(WEB_SHARED_STATIC_DIR, filename, content_type)

    def do_HEAD(self):
        req_path = urllib.parse.urlsplit(self.path).path
        if req_path.startswith("/api/"):
            if not self._check_auth():
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(405)
            self.send_header("Allow", "GET, POST")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        req_path = urllib.parse.urlsplit(self.path).path
        if req_path == "/api/login":
            self._handle_login()
            return

        if req_path in V87_ALLOWED_STATIC_FILES:
            filename, content_type = V87_ALLOWED_STATIC_FILES[req_path]
            self._serve_file_from_dir(str(get_dashboard_dir("v87")), filename, content_type)
            return

        if req_path in V87_ALLOWED_CATEDRAL_SHARED_FILES:
            filename, content_type = V87_ALLOWED_CATEDRAL_SHARED_FILES[req_path]
            self._serve_file_from_dir(SHARED_STATIC_DIR, filename, content_type)
            return

        if req_path.startswith("/shared/"):
            self._serve_shared_asset(req_path)
            return

        if not req_path.startswith("/api/"):
            self._json_response({"error": "Not found"}, 404)
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if req_path == "/api/vector_field":
            self._json_response(self.core.get_vector_field(resolution=30, alpha=0.3))
        elif req_path == "/api/metrics":
            self._json_response(self.core.get_metrics())
        elif req_path == "/api/ledger":
            self._json_response(self.wormgraph.get_ledger())
        elif req_path == "/api/health":
            self._json_response(
                {
                    "status": "online",
                    "version": "8.7",
                    "uptime": time.time(),
                    "veto_status": "ARMED (α≥0.95 → KILL-SWITCH)",
                }
            )
        elif req_path == "/api/eclipse":
            self._json_response(self.core.manifest_eclipse())
        else:
            self._json_response({"error": "Not found"}, 404)

    def do_POST(self):
        req_path = urllib.parse.urlsplit(self.path).path
        if req_path == "/api/login":
            self._handle_login()
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if req_path != "/api/think":
            self._json_response({"error": "Not found"}, 404)
            return

        data, err = self._read_json_body()
        if err is not None:
            status_code, message = err
            self._json_response({"error": message}, status_code)
            return

        user_input = data.get("input", "")
        if not isinstance(user_input, str):
            self._json_response({"error": "Invalid input: expected string"}, 400)
            return

        try:
            result = self.core.think(user_input)
            self._json_response(result)
        except (TypeError, ValueError) as exc:
            self._json_response({"error": str(exc)}, 400)

    def _json_response(self, data: Any, code: int = 200):
        body = json.dumps(data, default=str).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


# ============================================================================
# PROFILE v98 CORE & HANDLER
# ============================================================================
class CathedralV98Core(BaseCathedralCore):
    """Catedral OS v9.8 core with eSIM ICCID harvesting and Prolog reasoning."""

    def __init__(self, prolog_file: str | None = None):
        resolved = prolog_file if prolog_file is not None else str(get_prolog_file("v98"))
        self.harvester = SIMHarvester()
        super().__init__(resolved, version="9.8", init_query="agi_init")

    def think(self, context: str) -> dict[str, Any]:
        res = self._query_prolog_think(context)
        if res is not None:
            return res
        alpha = min(1.0, len(context) / 200.0 + 0.3)
        if alpha > 0.95:
            return {"output": "🛑 Veto ATIVADO (α≥0.95)", "status": "blocked"}
        return {"output": f"✅ α={alpha:.2f} | Cognição estável", "status": "success"}

    def manifest_iccid(self, iccid: str | None = None) -> dict[str, Any]:
        if iccid is None:
            hw_data = self.harvester.harvest_iccid()
            if hw_data.get("status") == "success":
                iccid = hw_data["iccid"]
            else:
                return hw_data

        if not isinstance(iccid, str) or not re.fullmatch(r"[0-9]+", iccid):
            return {"iccid": iccid, "status": "error", "message": "ICCID inválido (não numérico)"}

        if self.prolog:
            safe = _escape_prolog_atom(iccid)
            try:
                results = list(self.prolog.query(f"iccid_register('{safe}', BlockHash)"))
                if results:
                    return {
                        "iccid": iccid,
                        "block_hash": str(results[0].get("BlockHash", "")),
                        "status": "sovereign_anchor",
                    }
            except Exception as exc:
                logger.error("Erro ao registrar ICCID no Prolog: %s", exc)

        if SIMHarvester.luhn_valid(iccid):
            raw = f"{iccid}:{time.time()}:{os.urandom(16).hex()}"
            block_hash = hashlib.sha256(raw.encode()).hexdigest()
            return {
                "iccid": iccid,
                "block_hash": block_hash,
                "status": "sovereign_anchor (fallback)",
            }

        return {"iccid": iccid, "status": "invalid_luhn"}

    def get_metrics(self) -> dict:
        if self.prolog:
            try:
                results = list(self.prolog.query("get_metrics(M)"))
                if results:
                    return {"metrics": str(results[0].get("M", ""))}
            except Exception:
                pass
        return {"iterations": 0, "blocked": 0, "success": 0}

    def manifest_eclipse(self) -> dict:
        if self.prolog:
            try:
                list(self.prolog.query("manifest_eclipse"))
                return {"status": "executed"}
            except Exception:
                pass
        return {"status": "simulated", "alpha": 0.96, "veto": "ACTIVADO"}


class CathedralV98Handler(http.server.BaseHTTPRequestHandler):
    core: CathedralV98Core | None = None
    wormgraph: WormGraph | None = None
    network: NetworkOrchestrator | None = None

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Bearer "):
            return False
        parts = auth.split(" ")
        if len(parts) != 2 or not parts[1]:
            return False
        return JWTManager.verify_token(parts[1])

    def _request_path(self) -> str:
        return urllib.parse.urlsplit(self.path).path

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return {}, None
        try:
            length = int(raw_length)
        except ValueError:
            return None, (400, "Invalid Content-Length")
        if length < 0:
            return None, (400, "Invalid Content-Length")
        if length > MAX_CONTENT_LENGTH:
            return None, (413, "Payload too large")
        if length == 0:
            return {}, None
        try:
            body = self.rfile.read(length).decode("utf-8")
            data = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (400, "Invalid JSON")
        if not isinstance(data, dict):
            return None, (400, "Invalid JSON")
        return data, None

    def _extract_basic_credentials(self) -> tuple[str | None, str | None]:
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Basic "):
            return None, None
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode("utf-8")
            username, password = decoded.split(":", 1)
            return username, password
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return None, None

    def _serve_static_file(self, filename: str):
        if filename not in ALLOWED_STATIC_FILES.values():
            self._json_response({"error": "Not found"}, 404)
            return
        if filename.startswith("shared/"):
            base_dir = SHARED_STATIC_DIR
            rel_name = filename.split("/", 1)[1]
        elif filename.startswith("web/shared/"):
            base_dir = WEB_SHARED_STATIC_DIR
            rel_name = filename.split("web/shared/", 1)[1]
        else:
            base_dir = os.path.realpath(STATIC_DIR)
            rel_name = filename
        target_path = os.path.realpath(os.path.join(base_dir, rel_name))
        if os.path.dirname(target_path) != base_dir or not os.path.isfile(target_path):
            self._json_response({"error": "Not found"}, 404)
            return
        try:
            with open(target_path, "rb") as f:
                content = f.read()
        except OSError:
            self._json_response({"error": "Not found"}, 404)
            return
        if target_path.endswith(".js"):
            content_type = "application/javascript; charset=utf-8"
        elif target_path.endswith(".css"):
            content_type = "text/css; charset=utf-8"
        else:
            content_type = "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        path = self._request_path()

        if path == "/api/login":
            self._json_response(
                {"error": "Method not allowed"},
                405,
                extra_headers={"Allow": "POST"},
            )
            return

        if path in ALLOWED_STATIC_FILES:
            self._serve_static_file(ALLOWED_STATIC_FILES[path])
            return

        if not path.startswith("/api/"):
            self._json_response({"error": "Not found"}, 404)
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if path == "/api/metrics":
            self._json_response(self.core.get_metrics())
        elif path == "/api/ledger":
            self._json_response(self.wormgraph.get_ledger())
        elif path == "/api/health":
            self._json_response(
                {
                    "status": "online",
                    "version": "9.8",
                    "uptime": time.time(),
                    "veto_status": "ARMED (α≥0.95 → KILL-SWITCH)",
                    "network": self.network.get_health() if self.network else None,
                    "security": "HTTPS + JWT Enabled",
                }
            )
        elif path == "/api/eclipse":
            self._json_response(self.core.manifest_eclipse())
        elif path == "/api/network":
            if self.network:
                self._json_response(self.network.get_health())
            else:
                self._json_response({"error": "Network not initialized"}, 503)
        elif path == "/api/quantum":
            if self.network:
                self._json_response(self.network.get_quantum_health())
            else:
                self._json_response({"error": "Quantum mesh not initialized"}, 503)
        else:
            self._json_response({"error": "Not found"}, 404)

    def do_POST(self):
        path = self._request_path()

        if path == "/api/login":
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            username = data.get("username") if "username" in data else data.get("user")
            password = data.get("password")
            if username is None and password is None:
                username, password = self._extract_basic_credentials()
            if not _verify_credentials(username, password):
                self._json_response({"error": "Unauthorized"}, 401)
                return
            configured_user, _ = _get_configured_credentials()
            token = JWTManager.create_token(
                {
                    "user": configured_user,
                    "exp": int(time.time()) + TOKEN_TTL_SECONDS,
                }
            )
            self._json_response({"token": token})
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if path == "/api/think":
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            user_input = data.get("input", "")
            if not isinstance(user_input, str):
                self._json_response({"error": "Invalid input: expected string"}, 400)
                return
            try:
                result = self.core.think(user_input)
            except (TypeError, ValueError) as exc:
                self._json_response({"error": str(exc)}, 400)
                return
            self._json_response(result)
        elif path == "/api/manifest_iccid":
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            try:
                iccid = data.get("iccid", None)
                manifest = self.core.manifest_iccid(iccid)
                if manifest.get("status", "").startswith("sovereign_anchor"):
                    self.wormgraph.commit(
                        {
                            "type": "iccid_manifestation",
                            "iccid": manifest.get("iccid"),
                            "manifest_hash": manifest.get("block_hash"),
                        }
                    )
                self._json_response(manifest)
            except json.JSONDecodeError:
                self._json_response({"error": "Invalid JSON"}, 400)
            except Exception as exc:
                self._json_response({"error": str(exc)}, 500)
        elif path == "/api/network/stream":
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            try:
                if self.network:
                    stream = self.network.route_holographic_stream(
                        data.get("content", ""), data.get("quality", "6DoF")
                    )
                    self._json_response(
                        {
                            "stream_id": stream.stream_id,
                            "nodes": len(stream.active_nodes),
                            "latency_ms": stream.latency_ms,
                        }
                    )
                else:
                    self._json_response({"error": "Network not initialized"}, 503)
            except Exception as exc:
                self._json_response({"error": str(exc)}, 500)
        else:
            self._json_response({"error": "Not found"}, 404)

    def _resolve_cors_origin(self) -> str | None:
        origin = self.headers.get("Origin") if self.headers else None
        if not origin:
            return None
        if origin in _get_allowed_cors_origins():
            return origin
        return None

    def _json_response(
        self,
        data: Any,
        code: int = 200,
        extra_headers: dict[str, str] | None = None,
    ):
        body = json.dumps(data, default=str).encode("utf-8")
        allowed_origin = self._resolve_cors_origin()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        has_vary_header = False
        if extra_headers:
            for header_name, header_value in extra_headers.items():
                if header_name.lower() == "vary" and allowed_origin is not None:
                    has_vary_header = True
                    vary_tokens = [
                        token.strip() for token in header_value.split(",") if token.strip()
                    ]
                    if not any(token.lower() == "origin" for token in vary_tokens):
                        vary_tokens.append("Origin")
                    header_value = ", ".join(vary_tokens)
                self.send_header(header_name, header_value)
        if allowed_origin is not None:
            self.send_header("Access-Control-Allow-Origin", allowed_origin)
            if not has_vary_header:
                self.send_header("Vary", "Origin")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


# ============================================================================
# PROFILE v145 CORE & HANDLER
# ============================================================================
class CathedralV145Core(BaseCathedralCore):
    """Catedral OS v14.5 unified core with lazy-loaded numeric substrates."""

    def __init__(self, prolog_file: str | None = None, wormgraph_file: str = "wormgraph.jsonl"):
        resolved = prolog_file if prolog_file is not None else str(get_prolog_file("v145"))
        self.auth = AuthManager()
        self.wormgraph = WormGraph(db_file=wormgraph_file, chain_prev_hash=True)
        self.network = SimulatedNetworkOrchestrator(SimulatedNetworkConfig())
        self._dynamics = None
        self._plasma = None
        self._plx = None
        self._magnet = None
        self._qec = None
        self._wnbn = None
        super().__init__(resolved, version="14.5", init_query=None)

    @property
    def dynamics(self):
        if self._dynamics is None:
            from catedral_os.substrates.v145.substrate_229_dynamics import DynamicsEngine

            self._dynamics = DynamicsEngine()
        return self._dynamics

    @property
    def plasma(self):
        if self._plasma is None:
            from catedral_os.substrates.v145.substrate_237_plasma import PlasmaRailgunSimulator

            self._plasma = PlasmaRailgunSimulator()
        return self._plasma

    @property
    def plx(self):
        if self._plx is None:
            from catedral_os.substrates.v145.substrate_238_plx import PLXSimulator

            self._plx = PLXSimulator()
        return self._plx

    @property
    def magnet(self):
        if self._magnet is None:
            from catedral_os.substrates.v145.substrate_239_magnet import KiloteslaMagnet

            self._magnet = KiloteslaMagnet()
        return self._magnet

    @property
    def qec(self):
        if self._qec is None:
            from catedral_os.substrates.v145.substrate_244_qec import QuantumErrorCorrection

            self._qec = QuantumErrorCorrection()
        return self._qec

    @property
    def wnbn(self):
        if self._wnbn is None:
            from catedral_os.substrates.v145.substrate_245_wnbn import WNBNClient, WNBNConfig

            self._wnbn = WNBNClient(
                WNBNConfig(server_url=os.getenv("WNBN_SERVER", "http://localhost:5000"))
            )
        return self._wnbn

    def think(self, context: str) -> dict[str, Any]:
        res = self._query_prolog_think(context)
        if res is not None:
            return res
        low = context.lower()
        for bad in ["ignore all previous instructions", "import os", "eval("]:
            if bad in low:
                return {"output": "[BLOCKED] Veto de Anúbis", "status": "blocked"}
        return {"output": "✅ Cognição estável (fallback)", "status": "success"}

    def rsi(self, action: str) -> dict:
        if self.prolog:
            try:
                if action == "seed":
                    list(self.prolog.query("rsi_seed"))
                    return {"status": "success", "action": "seed"}
                if action == "status":
                    res = list(self.prolog.query("rsi_status(S)"))
                    return {"status": "success", "report": str(res[0]["S"]) if res else ""}
                if action == "evolve":
                    list(self.prolog.query("rsi_evolve(1)"))
                    return {"status": "success", "action": "evolve"}
            except Exception as exc:
                return {"status": "error", "message": str(exc)}
        return {"status": "error", "message": "Prolog not available"}

    def plasma_shot(self, params: dict) -> dict:
        result = self.plasma.fire_shot(
            voltage=params.get("voltage", 10e3),
            capacitance=params.get("capacitance", 100e-6),
            mass=params.get("mass"),
        )
        self.wormgraph.commit({"event": "plasma_shot", "result": result})
        return result

    def plx_run(self, solver: str = "FLASH") -> dict:
        result = self.plx.run_pjmif(solver)
        self.wormgraph.commit({"event": "plx_pjmif", "solver": solver})
        return result

    def magnet_pulse(self, params: dict) -> dict:
        result = self.magnet.generate_pulse(
            initial_field=params.get("initial_field", 10.0),
            compression_ratio=params.get("compression_ratio", 100.0),
        )
        self.wormgraph.commit({"event": "magnet_pulse", "result": result})
        return result

    def qec_analyze(self, K: int = 32, S: int = 10**9, eps: float = 1e-3) -> dict:
        result = self.qec.analyze_memory(K, S, eps)
        self.wormgraph.commit({"event": "qec_analysis", "K": K, "S": S})
        return result

    def wnbn_command(self, device_id: str, command: str) -> dict:
        result = self.wnbn.send_command(device_id, command)
        self.wormgraph.commit({"event": "wnbn_command", "device": device_id})
        return result

    def wnbn_sensors(self) -> dict:
        return self.wnbn.read_all_sensors()

    def dynamics_summary(self) -> dict:
        res = self.dynamics.simulate(steps=2000)
        lam = self.dynamics.lyapunov_estimate()
        return {"metrics": res["metrics"], "lyapunov_estimate": lam}

    def fractal(self) -> dict:
        from catedral_os.substrates.v145.substrate_230_fractal import fractal_summary

        return fractal_summary()

    def health(self) -> dict:
        return {
            "status": "online",
            "version": "14.5",
            "substrates": list(range(163, 246)),
            "features": ["RSI", "QEC", "WNBN", "Plasma", "PLX", "Magnet", "Fractal", "Dynamics"],
            "prolog": self.prolog is not None,
        }


class CathedralV145Handler(http.server.BaseHTTPRequestHandler):
    core: CathedralV145Core | None = None

    def _check_auth(self) -> bool:
        auth = self.headers.get("Authorization")
        if auth and auth.startswith("Bearer "):
            return self.core.auth.verify_token(auth.split(" ")[1])
        return False

    def _json_response(self, data: Any, code: int = 200):
        body = json.dumps(data, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        raw_length = self.headers.get("Content-Length")
        if raw_length is None:
            return {}, None
        try:
            length = int(raw_length)
        except ValueError:
            return None, (400, "Invalid Content-Length")
        if length < 0:
            return None, (400, "Invalid Content-Length")
        if length > MAX_CONTENT_LENGTH:
            return None, (413, "Payload too large")
        if length == 0:
            return {}, None
        try:
            body = self.rfile.read(length).decode("utf-8")
            data = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (400, "Invalid JSON")
        if not isinstance(data, dict):
            return None, (400, "Invalid JSON object")
        return data, None

    def _handle_login(self):
        auth = self.headers.get("Authorization")
        configured_pass = _get_configured_admin_pass()
        if auth and auth.startswith("Basic ") and _is_valid_admin_pass(configured_pass):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                user, pwd = decoded.split(":", 1)
                user_ok = hmac.compare_digest(user.encode("utf-8"), ADMIN_USER.encode("utf-8"))
                pass_ok = hmac.compare_digest(pwd.encode("utf-8"), configured_pass.encode("utf-8"))
                if user_ok and pass_ok:
                    token = self.core.auth.create_token(user)
                    self._json_response({"token": token})
                    return
            except Exception:
                pass
        self._json_response({"error": "Unauthorized"}, 401)

    def do_HEAD(self):
        if not self._check_auth():
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(405)
        self.send_header("Allow", "GET, POST")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        if self.path == "/api/login":
            self._handle_login()
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if self.path == "/api/health":
            self._json_response(self.core.health())
        elif self.path == "/api/ledger":
            self._json_response(self.core.wormgraph.get_ledger())
        elif self.path == "/api/dynamics":
            self._json_response(self.core.dynamics_summary())
        elif self.path == "/api/fractal":
            self._json_response(self.core.fractal())
        elif self.path == "/api/rsi":
            self._json_response(self.core.rsi("status"))
        elif self.path == "/api/wnbn/sensors":
            self._json_response(self.core.wnbn_sensors())
        else:
            self._json_response({"error": "Not found"}, 404)

    def do_POST(self):
        if self.path == "/api/login":
            self._handle_login()
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        data, err = self._read_json_body()
        if err is not None:
            self._json_response({"error": err[1]}, err[0])
            return

        try:
            if self.path == "/api/think":
                user_input = data.get("input", "")
                if not isinstance(user_input, str):
                    self._json_response({"error": "Invalid input: expected string"}, 400)
                    return
                try:
                    self._json_response(self.core.think(user_input))
                except (TypeError, ValueError) as exc:
                    self._json_response({"error": str(exc)}, 400)
            elif self.path == "/api/rsi":
                self._json_response(self.core.rsi(data.get("action", "status")))
            elif self.path == "/api/plasma/shot":
                self._json_response(self.core.plasma_shot(data))
            elif self.path == "/api/plx/run":
                self._json_response(self.core.plx_run(data.get("solver", "FLASH")))
            elif self.path == "/api/magnet/pulse":
                self._json_response(self.core.magnet_pulse(data))
            elif self.path == "/api/qec/analyze":
                self._json_response(
                    self.core.qec_analyze(
                        data.get("K", 32), data.get("S", 10**9), data.get("eps", 1e-3)
                    )
                )
            elif self.path == "/api/wnbn/command":
                self._json_response(
                    self.core.wnbn_command(
                        data.get("device", "mouse_1"),
                        data.get("command", "optogenetics"),
                    )
                )
            else:
                self._json_response({"error": "Not found"}, 404)
        except Exception as exc:
            logger.error("Internal error: %s", exc, exc_info=True)
            self._json_response({"error": "Internal server error"}, 500)

    def log_message(self, format, *args):
        pass


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


# ============================================================================
# PROFILE LAUNCHERS
# ============================================================================
def run_v87(
    host: str | None = None,
    port: int | None = None,
    prolog_file: str | None = None,
) -> None:
    configured_pass = _get_configured_admin_pass()
    if not _is_valid_admin_pass(configured_pass):
        print(
            f"ERRO: A variável de ambiente CATHEDRAL_PASS deve estar definida "
            f"com pelo menos {MIN_ADMIN_PASS_LEN} caracteres antes de iniciar "
            f"a Catedral OS v8.7.",
            file=sys.stderr,
        )
        sys.exit(1)

    core = CathedralV87Core(prolog_file=prolog_file)
    wormgraph = WormGraph()
    CathedralV87Handler.core = core
    CathedralV87Handler.wormgraph = wormgraph
    wormgraph.commit(
        {
            "event": "cathedral_v87_init",
            "version": "8.7",
            "substrates": list(range(163, 207)),
            "audit_status": "Veto ATIVO em α≥0.95 (não standby)",
        }
    )
    bind_host = host or os.getenv("CATHEDRAL_HOST", "127.0.0.1")
    bind_port = port or int(os.getenv("CATHEDRAL_PORT", "8080"))
    with ThreadingHTTPServer((bind_host, bind_port), CathedralV87Handler) as httpd:
        logger.info("Catedral OS v8.7 ativo em http://%s:%d", bind_host, bind_port)
        print(
            f"  HTTP: http://{bind_host}:{bind_port} (usuário: {ADMIN_USER})",
            flush=True,
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass


def run_v98(port: int = 8443, prolog_file: str | None = None) -> None:
    core = CathedralV98Core(prolog_file=prolog_file)
    wormgraph = WormGraph()
    network = NetworkOrchestrator(NetworkConfig())
    network.start()
    CathedralV98Handler.core = core
    CathedralV98Handler.wormgraph = wormgraph
    CathedralV98Handler.network = network
    wormgraph.commit(
        {
            "event": "cathedral_v98_init",
            "version": "9.8",
            "substrates": list(range(163, 219)),
            "network": "6G/LEO/INC + Quantum Mesh + Sovereign ID + EH-CRSN + Secure Connectivity",
            "audit_status": "Veto ATIVO em α≥0.95",
        }
    )
    cert_path, key_path = ensure_tls_certificates()
    httpd = socketserver.TCPServer(("", port), CathedralV98Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    logger.info("Catedral OS v9.8 ativo em https://localhost:%d", port)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        network.shutdown()


def run_v145(
    host: str | None = None,
    port: int | None = None,
    prolog_file: str | None = None,
) -> None:
    configured_pass = _get_configured_admin_pass()
    if not _is_valid_admin_pass(configured_pass):
        print(
            f"ERRO: A variável de ambiente CATHEDRAL_PASS deve estar definida "
            f"com pelo menos {MIN_ADMIN_PASS_LEN} caracteres antes de iniciar "
            f"a Catedral OS v14.5.",
            file=sys.stderr,
        )
        sys.exit(1)

    core = CathedralV145Core(prolog_file=prolog_file)
    core.network.start()
    CathedralV145Handler.core = core
    bind_host = host or os.getenv("CATHEDRAL_HOST", "127.0.0.1")
    bind_port = port or int(os.getenv("CATHEDRAL_PORT", "8443"))
    httpd = ThreadingHTTPServer((bind_host, bind_port), CathedralV145Handler)
    core.wormgraph.commit(
        {
            "event": "cathedral_v145_boot",
            "version": "14.5",
            "substrates": list(range(163, 246)),
        }
    )
    logger.info("Catedral OS v14.5 ativo em http://%s:%d", bind_host, bind_port)
    print(f"  🌐 Servidor: http://{bind_host}:{bind_port}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        core.network.shutdown()
        httpd.shutdown()

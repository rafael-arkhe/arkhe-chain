"""Dashboard local (porta 8080) — Flask + Socket.IO (opcional).

Exibe métricas dos agentes, detecções de edge vision e alertas de
segurança em tempo real, tudo lido localmente.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import secrets
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

import yaml
from flask import Flask, Response, abort, g, jsonify, render_template, request, send_from_directory
from sophia_local.edge_vision import EdgeVisionClient
from sophia_local.orchestrator import LocalOrchestrator
from sophia_local.security.integrity import IntegrityMonitor

app = Flask(__name__)

# --- Assets compartilhados de acessibilidade (read-only allowlist) ---
SHARED_WEB_DIR = Path(__file__).resolve().parents[2] / "web" / "shared"
ALLOWED_SHARED_ASSETS = frozenset(
    {
        "dashboard_tokens.css",
        "dashboard_a11y_controls.js",
        "dashboard_a11y_controls.css",
    }
)

# --- Estado em runtime (configurável por env) ---
BASE_DIR = Path(__file__).resolve().parent.parent
SHARED_REFLOW_CSS_PATH = BASE_DIR.parent / "web" / "shared" / "dashboard-reflow.css"
CONFIG_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "sophia.yaml"
CONFIG: dict[str, Any] = {}
if CONFIG_PATH.exists():
    CONFIG = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8")) or {}

_run_dir = Path(CONFIG.get("paths", {}).get("output", BASE_DIR))
_run_dir.mkdir(parents=True, exist_ok=True)

orchestrator = LocalOrchestrator(
    state_path=_run_dir / "state.json",
    ledger_path=_run_dir / "ledger.jsonl",
)
vision = EdgeVisionClient(detections_path=_run_dir / "edge_detections.json")
integrity = IntegrityMonitor(
    watch_dir=Path(CONFIG.get("security", {}).get("watch_dir", BASE_DIR)),
    baseline_path=_run_dir / "file_hashes.json",
    critical_files=[BASE_DIR / "pyproject.toml"],
)

_orch_thread: threading.Thread | None = None
_running = False

DEFAULT_BIND_HOST = "127.0.0.1"
TOKEN_ENV_VAR = "SOPHIA_DASHBOARD_TOKEN"
SECRETS_FILE_ENV_VAR = "SOPHIA_SECRETS_FILE"


def _is_loopback_host(host: str) -> bool:
    """Retorna True apenas para endereços de loopback locais."""
    normalized = host.strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def _read_token_from_secrets_file(secrets_path: Path) -> str | None:
    """Lê SOPHIA_DASHBOARD_TOKEN de um arquivo de segredos chave=valor."""
    try:
        if not secrets_path.is_file():
            return None
        for raw_line in secrets_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("export "):
                line = line[len("export ") :].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip() != TOKEN_ENV_VAR:
                continue
            token = value.strip()
            if len(token) >= 2 and token[0] == token[-1] and token[0] in {"'", '"'}:
                token = token[1:-1].strip()
            if token:
                return token
    except OSError:
        return None
    return None


def _get_dashboard_token() -> str | None:
    """Obtém o token Bearer configurado via variável de ambiente ou arquivo de segredos."""
    env_token = os.environ.get(TOKEN_ENV_VAR, "").strip()
    if env_token:
        return env_token
    secrets_file = os.environ.get(SECRETS_FILE_ENV_VAR) or CONFIG.get("paths", {}).get("secrets")
    if secrets_file:
        return _read_token_from_secrets_file(Path(secrets_file))
    return None


def _extract_bearer_token(auth_header: str | None) -> str | None:
    """Extrai o token de um cabeçalho Authorization: Bearer <token>."""
    if not auth_header:
        return None
    parts = auth_header.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


def _is_authorized_request() -> bool:
    """Valida o token Bearer em tempo constante; falha fechado sem token configurado."""
    expected = _get_dashboard_token()
    if not expected:
        return False
    provided = _extract_bearer_token(request.headers.get("Authorization"))
    if not provided:
        return False
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _resolve_bind_host() -> str:
    """Resolve o host de escuta padrão (loopback) e recusa exposição externa sem token."""
    host = (
        os.environ.get("SOPHIA_DASHBOARD_HOST", "").strip()
        or str(CONFIG.get("dashboard", {}).get("host", DEFAULT_BIND_HOST)).strip()
        or DEFAULT_BIND_HOST
    )
    if not _is_loopback_host(host) and not _get_dashboard_token():
        raise RuntimeError(
            f"Recusando escuta no endereço não-loopback '{host}' sem {TOKEN_ENV_VAR} configurado."
        )
    return host


def _start_background() -> None:
    """Inicia orquestrador e monitor de integridade em threads."""
    global _orch_thread, _running
    if _running:
        return
    _running = True
    orchestrator.bridge.anchor("dashboard_boot", {"version": "5.0.0"})
    _orch_thread = threading.Thread(target=orchestrator.start, daemon=True)
    _orch_thread.start()
    # mantém uma detecção de exemplo para o dashboard renderizar glifos
    demo = {
        "detections": [
            {"label": "Aleph", "confidence": 0.95, "bbox": {"x": 10, "y": 10, "w": 50, "h": 50}},
            {"label": "Beth", "confidence": 0.87, "bbox": {"x": 70, "y": 30, "w": 40, "h": 60}},
            {"label": "Mem", "confidence": 0.72, "bbox": {"x": 20, "y": 80, "w": 45, "h": 45}},
        ]
    }
    (_run_dir / "edge_detections.json").write_text(json.dumps(demo), encoding="utf-8")


@app.before_request
def _generate_csp_nonce() -> None:
    g.csp_nonce = secrets.token_urlsafe(16)


@app.before_request
def _require_api_auth() -> Response | None:
    if request.path.startswith("/api/") and not _is_authorized_request():
        resp = jsonify({"error": "unauthorized"})
        resp.status_code = 401
        resp.headers["WWW-Authenticate"] = 'Bearer realm="sophia-dashboard"'
        return resp
    return None


@app.after_request
def _set_security_headers(response: Response) -> Response:
    nonce = getattr(g, "csp_nonce", "")
    script_src = f"'self' 'nonce-{nonce}'" if nonce else "'self'"
    csp = (
        "default-src 'self'; "
        f"script-src {script_src}; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers.setdefault("Content-Security-Policy", csp)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response


@app.route("/")
def index() -> str:
    return render_template("dashboard.html", csp_nonce=getattr(g, "csp_nonce", ""))


@app.route("/shared/<path:filename>", methods=["GET"])
def shared_asset(filename: str) -> Any:
    if filename not in ALLOWED_SHARED_ASSETS:
        abort(404)
    return send_from_directory(SHARED_WEB_DIR, filename)


@app.route("/api/status")
def api_status() -> Any:
    det = vision.reload()
    status = {
        "orchestrator": orchestrator.status()["orchestrator"],
        "temporal": orchestrator.status()["temporal"],
        "vision": {
            "last_detection": vision.last_detection(),
            "detections": det,
            "camera_path": Path(vision.detections_path).name,
        },
        "security": {
            "alerts": integrity.recent_alerts(10),
            "baseline": Path(integrity.baseline_path).name,
        },
    }
    return jsonify(status)


@app.route("/api/health")
def api_health() -> Any:
    ok, count = orchestrator.bridge.verify()
    return jsonify({"ok": ok, "ledger_entries": count, "ts": time.time()})


def main() -> None:
    host = _resolve_bind_host()
    port = int(CONFIG.get("dashboard", {}).get("port", 8080))
    debug = bool(CONFIG.get("dashboard", {}).get("debug", False))
    _start_background()
    if CONFIG.get("dashboard", {}).get("open_browser"):
        threading.Timer(1.5, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    app.run(host=host, port=port, debug=debug, use_reloader=False)


if __name__ == "__main__":
    main()

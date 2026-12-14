#!/usr/bin/env python3
"""Testes de endurecimento de autenticação, limites e arquivos estáticos da Catedral OS v8.7."""

import base64
import http.client
import http.server
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from catedral_os.orchestration import cathedral_orchestrator as co
from catedral_os.persistence import WormGraph

PACKAGE_ROOT = str(Path(__file__).resolve().parents[2])


def _subprocess_env(base_env: dict) -> dict:
    env = base_env.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{PACKAGE_ROOT}{os.pathsep}{existing}" if existing else PACKAGE_ROOT
    return env


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait_for_port(host: str, port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            raise RuntimeError(
                f"Servidor encerrou prematuramente (rc={proc.returncode}): stdout={out!r} stderr={err!r}"
            )
        try:
            with socket.create_connection((host, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError(f"Servidor não escutou em {host}:{port} em {timeout}s")


def test_handler_inherits_base_http_request_handler():
    assert issubclass(co.CathedralV87Handler, http.server.BaseHTTPRequestHandler)
    assert not issubclass(co.CathedralV87Handler, http.server.SimpleHTTPRequestHandler)


def test_startup_fails_closed_when_password_unset(tmp_path):
    env = _subprocess_env(os.environ)
    env.pop("CATHEDRAL_PASS", None)
    env["CATHEDRAL_PORT"] = str(_free_port())

    result = subprocess.run(
        [sys.executable, "-m", "catedral_os", "--profile", "v87"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )

    assert result.returncode != 0
    combined = result.stdout + result.stderr
    assert "CATHEDRAL_PASS" in combined


def test_startup_fails_closed_when_password_too_short(tmp_path):
    env = _subprocess_env(os.environ)
    env["CATHEDRAL_PASS"] = "short"
    env["CATHEDRAL_PORT"] = str(_free_port())

    result = subprocess.run(
        [sys.executable, "-m", "catedral_os", "--profile", "v87"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )

    assert result.returncode != 0
    combined = result.stdout + result.stderr
    assert "CATHEDRAL_PASS" in combined


def test_unauthenticated_think_does_not_invoke_core():
    core = co.CathedralV87Core(prolog_file="nonexistent.pl")
    called = []
    original_think = core.think

    def tracked_think(context: str):
        called.append(context)
        return original_think(context)

    core.think = tracked_think

    class _IsolatedHandler(co.CathedralV87Handler):
        pass

    _IsolatedHandler.core = core
    _IsolatedHandler.wormgraph = WormGraph()

    server = http.server.HTTPServer(("127.0.0.1", 0), _IsolatedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/think",
            body=json.dumps({"input": "health-probe-marker"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 401
        assert "error" in body
        assert resp.getheader("Access-Control-Allow-Origin") is None
        assert called == []
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_content_length_validation_and_limits():
    core = co.CathedralV87Core(prolog_file="nonexistent.pl")
    token = core.auth.create_token("admin")

    class _IsolatedHandler(co.CathedralV87Handler):
        pass

    _IsolatedHandler.core = core
    _IsolatedHandler.wormgraph = WormGraph()

    server = http.server.HTTPServer(("127.0.0.1", 0), _IsolatedHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. Oversized Content-Length -> 413 (without needing to send huge payload)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/api/think")
        conn.putheader("Authorization", f"Bearer {token}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", str(co.MAX_CONTENT_LENGTH + 1))
        conn.endheaders()
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 413
        assert "error" in body

        # 2. Negative Content-Length -> 400
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/api/think")
        conn.putheader("Authorization", f"Bearer {token}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "-1")
        conn.endheaders()
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 400
        assert "error" in body

        # 3. Non-integer Content-Length -> 400
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.putrequest("POST", "/api/think")
        conn.putheader("Authorization", f"Bearer {token}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "not-a-number")
        conn.endheaders()
        resp = conn.getresponse()
        body = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 400
        assert "error" in body
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_server_end_to_end_auth_static_allowlist_and_loopback_bind(tmp_path):
    configured_pass = f"cathedral-v87-{secrets.token_hex(8)}"
    port = _free_port()
    env = _subprocess_env(os.environ)
    env["CATHEDRAL_PASS"] = configured_pass
    env["CATHEDRAL_PORT"] = str(port)
    env.pop("CATHEDRAL_HOST", None)

    proc = subprocess.Popen(
        [sys.executable, "-m", "catedral_os", "--profile", "v87"],
        cwd=str(tmp_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_port("127.0.0.1", port, proc)

        # 1. Unauthenticated GET /api/* routes return 401
        for path in (
            "/api/metrics",
            "/api/vector_field",
            "/api/ledger",
            "/api/health",
            "/api/eclipse",
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            assert resp.status == 401, f"Expected 401 for GET {path}, got {resp.status}"
            assert resp.getheader("Access-Control-Allow-Origin") is None

        # 2. Unauthenticated POST /api/think returns 401
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/think",
            body=json.dumps({"input": "health-probe-marker"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 401

        # 3. Invalid login rejected with 401
        bad_creds = base64.b64encode(b"admin:wrong-password").decode()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("POST", "/api/login", headers={"Authorization": f"Basic {bad_creds}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 401

        # 4. Valid login via GET and POST issues Bearer token
        valid_creds = base64.b64encode(f"admin:{configured_pass}".encode()).decode()
        token = None
        for method in ("GET", "POST"):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request(method, "/api/login", headers={"Authorization": f"Basic {valid_creds}"})
            resp = conn.getresponse()
            data = json.loads(resp.read().decode("utf-8"))
            conn.close()
            assert resp.status == 200
            assert data.get("token")
            token = data["token"]

        auth_headers = {"Authorization": f"Bearer {token}"}

        # 5. Authenticated GET /api/* routes return 200 without wildcard CORS
        for path in (
            "/api/metrics",
            "/api/vector_field",
            "/api/ledger",
            "/api/health",
            "/api/eclipse",
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path, headers=auth_headers)
            resp = conn.getresponse()
            raw = resp.read()
            conn.close()
            assert resp.status == 200, (
                f"Expected 200 for authenticated GET {path}, got {resp.status}"
            )
            assert resp.getheader("Access-Control-Allow-Origin") is None
            json.loads(raw.decode("utf-8"))

        # 6. Authenticated POST /api/think returns 200
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST",
            "/api/think",
            body=json.dumps({"input": "teste seguro"}).encode("utf-8"),
            headers={**auth_headers, "Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        think_data = json.loads(resp.read().decode("utf-8"))
        conn.close()
        assert resp.status == 200
        assert think_data["status"] == "success"
        assert resp.getheader("Access-Control-Allow-Origin") is None

        # 7. Allowlisted dashboard & shared static assets return 200
        for path, expected_ct in (
            ("/", "text/html"),
            ("/index.html", "text/html"),
            ("/clareira_fractal.html", "text/html"),
            ("/shared/dashboard_a11y_controls.css", "text/css"),
            ("/shared/dashboard_a11y_controls.js", "application/javascript"),
            ("/shared/clareira_fractal.js", "application/javascript"),
            ("/catedral_shared/clareira_fractal.js", "application/javascript"),
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            assert resp.status == 200, f"Expected 200 for GET {path}, got {resp.status}"
            assert expected_ct in (resp.getheader("Content-Type") or "")
            assert len(body) > 0

        # 8. Source files and traversal paths return 404 (no SimpleHTTPRequestHandler fallback)
        for blocked_path in (
            "/cathedral_orchestrator.py",
            "/agi_core.pl",
            "/run_cathedral.sh",
            "/../catedral_os_v145/cathedral_orchestrator.py",
            "/shared/../catedral_dashboard.html",
        ):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", blocked_path)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            assert resp.status == 404, f"Expected 404 for GET {blocked_path}, got {resp.status}"
    finally:
        proc.terminate()
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            stdout, stderr = proc.communicate(timeout=5)

    combined_logs = stdout + stderr
    assert configured_pass not in combined_logs
    assert "127.0.0.1" in combined_logs

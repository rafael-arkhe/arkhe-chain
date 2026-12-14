#!/usr/bin/env python3
"""Testes de endurecimento de autenticação e HTTP handler da Catedral OS v14.5."""

import base64
import http.client
import http.server
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import time

ORCHESTRATOR_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "cathedral_orchestrator.py",
)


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


def _connect(host: str, port: int, use_https: bool) -> http.client.HTTPConnection:
    if use_https:
        ctx = ssl._create_unverified_context()
        return http.client.HTTPSConnection(host, port, context=ctx, timeout=5)
    return http.client.HTTPConnection(host, port, timeout=5)


def _raw_http_request(
    host: str,
    port: int,
    use_https: bool,
    raw_headers: bytes,
    body: bytes = b"",
) -> tuple[int, dict]:
    raw_sock = socket.create_connection((host, port), timeout=5)
    sock = (
        ssl._create_unverified_context().wrap_socket(raw_sock, server_hostname=host)
        if use_https
        else raw_sock
    )
    try:
        sock.settimeout(5)
        sock.sendall(raw_headers)
        if body:
            try:
                sock.sendall(body)
            except OSError:
                # O servidor pode responder e fechar a conexão antes de consumir o corpo rejeitado.
                pass

        chunks = []
        while True:
            try:
                chunk = sock.recv(4096)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.close()

    raw_response = b"".join(chunks)
    assert raw_response, "Conexão encerrada sem resposta HTTP"
    header_bytes, _, body_bytes = raw_response.partition(b"\r\n\r\n")
    status_line = header_bytes.split(b"\r\n", 1)[0].decode("ascii")
    status_code = int(status_line.split(" ", 2)[1])
    payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
    return status_code, payload


def test_handler_inherits_base_http_request_handler():
    import catedral_os.orchestration.cathedral_orchestrator as co

    assert issubclass(co.CathedralV145Handler, http.server.BaseHTTPRequestHandler)
    assert not issubclass(co.CathedralV145Handler, http.server.SimpleHTTPRequestHandler)


def test_startup_fails_closed_when_password_unset(tmp_path):
    env = os.environ.copy()
    env.pop("CATHEDRAL_PASS", None)
    env["CATHEDRAL_PORT"] = str(_free_port())

    result = subprocess.run(
        [sys.executable, "-m", "catedral_os", "--profile", "v145"],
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
    env = os.environ.copy()
    env["CATHEDRAL_PASS"] = "short"
    env["CATHEDRAL_PORT"] = str(_free_port())

    result = subprocess.run(
        [sys.executable, "-m", "catedral_os", "--profile", "v145"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )

    assert result.returncode != 0
    combined = result.stdout + result.stderr
    assert "CATHEDRAL_PASS" in combined


def test_server_auth_no_password_log_and_head_hardening(tmp_path):
    configured_pass = f"cathedral-pass-{secrets.token_hex(8)}"
    port = _free_port()
    env = os.environ.copy()
    env["CATHEDRAL_PASS"] = configured_pass
    env["CATHEDRAL_PORT"] = str(port)
    env.pop("CATHEDRAL_HOST", None)

    proc = subprocess.Popen(
        [sys.executable, "-m", "catedral_os", "--profile", "v145"],
        cwd=str(tmp_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_port("127.0.0.1", port, proc)
        use_https = (tmp_path / "server.crt").exists()

        # Aguarda o commit inicial de boot criar wormgraph.jsonl no diretório de trabalho
        deadline = time.time() + 5.0
        while not (tmp_path / "wormgraph.jsonl").exists() and time.time() < deadline:
            time.sleep(0.05)
        assert (tmp_path / "wormgraph.jsonl").exists()

        # 1. Credencial padrão antiga deve ser rejeitada (401)
        default_creds = base64.b64encode(b"admin:catedral_secret_v145").decode()
        conn = _connect("127.0.0.1", port, use_https)
        conn.request("GET", "/api/login", headers={"Authorization": f"Basic {default_creds}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 401

        # 2. Usuário inválido deve ser rejeitado (401)
        bad_user_creds = base64.b64encode(f"wrong:{configured_pass}".encode()).decode()
        conn = _connect("127.0.0.1", port, use_https)
        conn.request("GET", "/api/login", headers={"Authorization": f"Basic {bad_user_creds}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 401

        # 3. HEAD sem autenticação nunca retorna 200 (deve retornar 401 ou 405)
        conn = _connect("127.0.0.1", port, use_https)
        conn.request("HEAD", "/wormgraph.jsonl")
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status in (401, 405)

        # 4. Login válido via GET e POST emite Bearer token
        valid_creds = base64.b64encode(f"admin:{configured_pass}".encode()).decode()
        for method in ("GET", "POST"):
            conn = _connect("127.0.0.1", port, use_https)
            conn.request(method, "/api/login", headers={"Authorization": f"Basic {valid_creds}"})
            resp = conn.getresponse()
            body = json.loads(resp.read().decode())
            conn.close()
            assert resp.status == 200
            assert body.get("token")

        token = body["token"]

        # 5. Rota autenticada /api/health retorna 200
        conn = _connect("127.0.0.1", port, use_https)
        conn.request("GET", "/api/health", headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        health = json.loads(resp.read().decode())
        conn.close()
        assert resp.status == 200
        assert health["status"] == "online"

        # 6. HEAD autenticado retorna 405 (nunca 200)
        conn = _connect("127.0.0.1", port, use_https)
        conn.request("HEAD", "/wormgraph.jsonl", headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        assert resp.status == 405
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


def test_post_content_length_and_body_validation(tmp_path):
    configured_pass = f"cathedral-pass-{secrets.token_hex(8)}"
    port = _free_port()
    env = os.environ.copy()
    env["CATHEDRAL_PASS"] = configured_pass
    env["CATHEDRAL_PORT"] = str(port)
    env.pop("CATHEDRAL_HOST", None)

    proc = subprocess.Popen(
        [sys.executable, "-m", "catedral_os", "--profile", "v145"],
        cwd=str(tmp_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_port("127.0.0.1", port, proc)
        use_https = (tmp_path / "server.crt").exists()

        valid_creds = base64.b64encode(f"admin:{configured_pass}".encode()).decode()
        conn = _connect("127.0.0.1", port, use_https)
        conn.request("POST", "/api/login", headers={"Authorization": f"Basic {valid_creds}"})
        resp = conn.getresponse()
        login_body = json.loads(resp.read().decode())
        conn.close()
        assert resp.status == 200
        token = login_body["token"]

        # 1. Content-Length não numérico deve retornar 400 sem derrubar a conexão
        status, body = _raw_http_request(
            "127.0.0.1",
            port,
            use_https,
            (
                "POST /api/think HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                "Content-Length: invalid\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii"),
        )
        assert status == 400
        assert "Invalid Content-Length" in body.get("error", "")

        # 2. Content-Length negativo com payload acima de 10 MiB deve retornar 400 sem ler o corpo
        oversized_payload = b'{"input":"' + (b"a" * (10 * 1024 * 1024)) + b'"}'
        status, body = _raw_http_request(
            "127.0.0.1",
            port,
            use_https,
            (
                "POST /api/think HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                "Content-Length: -1\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii"),
            body=oversized_payload,
        )
        assert status == 400
        assert "Invalid Content-Length" in body.get("error", "")

        # 3. Content-Length acima de 10 MiB deve retornar 413
        status, body = _raw_http_request(
            "127.0.0.1",
            port,
            use_https,
            (
                "POST /api/think HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                f"Content-Length: {10 * 1024 * 1024 + 1}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii"),
        )
        assert status == 413
        assert "Payload too large" in body.get("error", "")

        # 4. Content-Length ausente deve ser tratado como {} e retornar 200
        status, body = _raw_http_request(
            "127.0.0.1",
            port,
            use_https,
            (
                "POST /api/think HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii"),
        )
        assert status == 200
        assert isinstance(body, dict)

        # 5. Content-Length igual a 0 deve ser tratado como {} e retornar 200
        status, body = _raw_http_request(
            "127.0.0.1",
            port,
            use_https,
            (
                "POST /api/think HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                "Content-Length: 0\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii"),
        )
        assert status == 200
        assert isinstance(body, dict)

        # 6. Bytes UTF-8 inválidos devem retornar 400
        invalid_utf8 = b"\xff\xfe\xfd"
        status, body = _raw_http_request(
            "127.0.0.1",
            port,
            use_https,
            (
                "POST /api/think HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{port}\r\n"
                f"Authorization: Bearer {token}\r\n"
                f"Content-Length: {len(invalid_utf8)}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii"),
            body=invalid_utf8,
        )
        assert status == 400
        assert "Invalid JSON" in body.get("error", "")
    finally:
        proc.terminate()
        try:
            proc.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=5)

"""Consumer regression tests for deepinfer.engine.profile_server."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import sys
import threading
import types
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest

# Allow importing deepinfer.engine.profile_server on CPU-only hosts without torch/psutil/deep_cluster.
if "torch" not in sys.modules:
    try:
        import torch  # noqa: F401
    except ImportError:
        _torch_stub = types.ModuleType("torch")
        _torch_stub.profiler = types.SimpleNamespace(profile=object)
        sys.modules["torch"] = _torch_stub

if "deepinfer.utils" not in sys.modules:
    try:
        import deepinfer.utils  # noqa: F401
    except ImportError:
        _utils_stub = types.ModuleType("deepinfer.utils")
        _utils_stub.get_ip = lambda: "127.0.0.1"
        sys.modules["deepinfer.utils"] = _utils_stub

from deepinfer import environ
from deepinfer.engine import profile_server
from deepinfer.engine.profile_server import ProfileManager, _Reply, resolve_confined_output_dir


async def _asgi_request(
    app: Any,
    method: str,
    path: str = "/profile",
    *,
    query_string: bytes = b"",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> tuple[int, dict[str, Any]]:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query_string,
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 6070),
    }

    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 0
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    payload = json.loads(b"".join(chunks).decode("utf-8"))
    return status_code, payload


def _make_manager(monkeypatch: pytest.MonkeyPatch, base_dir: Path, token: str | None = None) -> ProfileManager:
    monkeypatch.setenv("DEEPINFER_TORCH_PROFILER_DIR", str(base_dir))
    if token is None:
        monkeypatch.delenv("DEEPINFER_PROFILE_HTTP_TOKEN", raising=False)
    else:
        monkeypatch.setenv("DEEPINFER_PROFILE_HTTP_TOKEN", token)
    environ.rearm_all()
    monkeypatch.setattr(profile_server, "get_ip", lambda: "127.0.0.1")
    return ProfileManager(gpu_id=0, global_rank=0)


def test_resolve_confined_output_dir_accepts_default_and_relative(tmp_path: Path) -> None:
    base = tmp_path / "profiles"
    base.mkdir()

    assert resolve_confined_output_dir(None, str(base)) == base.resolve()
    assert resolve_confined_output_dir("", str(base)) == base.resolve()
    assert resolve_confined_output_dir("run1/sub", str(base)) == (base / "run1" / "sub").resolve()


def test_resolve_confined_output_dir_rejects_traversal_absolute_and_symlinks(tmp_path: Path) -> None:
    base = tmp_path / "profiles"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    escape_link = base / "escape_link"
    os.symlink(outside, escape_link)

    with pytest.raises(ValueError, match="relative"):
        resolve_confined_output_dir(str(outside), str(base))

    with pytest.raises(ValueError, match=r"\.\."):
        resolve_confined_output_dir("../outside", str(base))

    with pytest.raises(ValueError, match=r"\.\."):
        resolve_confined_output_dir("nested/../../outside", str(base))

    with pytest.raises(ValueError, match="escapes"):
        resolve_confined_output_dir("escape_link", str(base))

    with pytest.raises(ValueError, match="escapes"):
        resolve_confined_output_dir("escape_link/new_child", str(base))


def test_profile_endpoint_rejects_get_with_405(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mgr = _make_manager(monkeypatch, tmp_path)
    app = mgr._build_app()

    status, body = asyncio.run(_asgi_request(app, "GET", "/profile"))
    assert status == HTTPStatus.METHOD_NOT_ALLOWED
    assert body["status"] == "error"


def test_profile_endpoint_enforces_bearer_token(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mgr = _make_manager(monkeypatch, tmp_path, token="s3cr3t-token")
    app = mgr._build_app()

    status_missing, body_missing = asyncio.run(_asgi_request(app, "POST", "/profile"))
    assert status_missing == HTTPStatus.UNAUTHORIZED
    assert body_missing["status"] == "error"

    status_wrong, body_wrong = asyncio.run(_asgi_request(app, "POST", "/profile", headers={"Authorization": "Bearer wrong-token"}))
    assert status_wrong == HTTPStatus.UNAUTHORIZED
    assert body_wrong["status"] == "error"

    status_bad_scheme, _ = asyncio.run(_asgi_request(app, "POST", "/profile", headers={"Authorization": "Basic s3cr3t-token"}))
    assert status_bad_scheme == HTTPStatus.UNAUTHORIZED


def test_profile_endpoint_rejects_traversal_and_symlink_escape_without_creating_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    base = tmp_path / "base"
    outside = tmp_path / "outside"
    base.mkdir()
    outside.mkdir()
    os.symlink(outside, base / "sym_out")

    mgr = _make_manager(monkeypatch, base, token="tok")
    app = mgr._build_app()
    headers = {"Authorization": "Bearer tok", "Content-Type": "application/json"}

    for bad_dir in ["../pwned", str(tmp_path / "abs_pwned"), "sym_out/nested_pwned"]:
        status, body = asyncio.run(
            _asgi_request(app, "POST", "/profile", headers=headers, body=json.dumps({"output_dir": bad_dir}).encode())
        )
        assert status == HTTPStatus.BAD_REQUEST
        assert body["status"] == "error"

    assert not (tmp_path / "pwned").exists()
    assert not (tmp_path / "abs_pwned").exists()
    assert not (outside / "nested_pwned").exists()


def test_profile_endpoint_rejects_concurrent_request_before_makedirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = tmp_path / "base"
    base.mkdir()
    mgr = _make_manager(monkeypatch, base)
    mgr._req_ready.set()
    app = mgr._build_app()

    status, body = asyncio.run(
        _asgi_request(
            app,
            "POST",
            "/profile",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"output_dir": "should_not_exist"}).encode(),
        )
    )
    assert status == HTTPStatus.CONFLICT
    assert body["status"] == "error"
    assert not (base / "should_not_exist").exists()


def test_profile_endpoint_accepts_valid_relative_subdir_with_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = tmp_path / "base"
    base.mkdir()
    mgr = _make_manager(monkeypatch, base, token="valid-token")
    app = mgr._build_app()

    captured: dict[str, Any] = {}

    async def fake_wait(req: Any) -> _Reply:
        captured["output_dir"] = req.output_dir
        captured["num_steps"] = req.num_steps
        return _Reply.ok("profiling finished", gpu_id=0, trace_file=f"{req.output_dir}/trace.json")

    monkeypatch.setattr(mgr, "_wait", fake_wait)

    status, body = asyncio.run(
        _asgi_request(
            app,
            "POST",
            "/profile",
            headers={"Authorization": "Bearer valid-token", "Content-Type": "application/json"},
            body=json.dumps({"output_dir": "exp1/sub", "num_steps": 5}).encode(),
        )
    )
    expected_dir = (base / "exp1" / "sub").resolve()
    assert status == HTTPStatus.OK
    assert body["status"] == "ok"
    assert expected_dir.is_dir()
    assert captured["output_dir"] == str(expected_dir)
    assert captured["num_steps"] == 5


def test_start_http_server_defaults_to_loopback_and_refuses_non_loopback_without_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bound_addresses: list[tuple[str, int]] = []

    class _FakeSocket:
        def close(self) -> None:
            pass

    def fake_create_server(addr: tuple[str, int], **kwargs: Any) -> _FakeSocket:
        bound_addresses.append(addr)
        return _FakeSocket()

    class _FakeThread:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def start(self) -> None:
            pass

    monkeypatch.setattr(socket, "create_server", fake_create_server)
    monkeypatch.setattr(threading, "Thread", _FakeThread)

    # 1. Default host (127.0.0.1) without token succeeds and binds 127.0.0.1.
    monkeypatch.delenv("DEEPINFER_PROFILE_HTTP_HOST", raising=False)
    mgr_local = _make_manager(monkeypatch, tmp_path, token=None)
    mgr_local.start_http_server()
    assert bound_addresses == [("127.0.0.1", 6070)]

    # 2. Non-loopback host (0.0.0.0) without token is refused before binding.
    bound_addresses.clear()
    monkeypatch.setenv("DEEPINFER_PROFILE_HTTP_HOST", "0.0.0.0")
    mgr_refused = _make_manager(monkeypatch, tmp_path, token=None)
    mgr_refused.start_http_server()
    assert bound_addresses == []

    # 3. Non-loopback host (0.0.0.0) with token is allowed.
    monkeypatch.setenv("DEEPINFER_PROFILE_HTTP_HOST", "0.0.0.0")
    mgr_remote = _make_manager(monkeypatch, tmp_path, token="remote-secret")
    mgr_remote.start_http_server()
    assert bound_addresses == [("0.0.0.0", 6070)]


def test_profile_manager_emits_balanced_nvtx_ranges_for_nsys_correlation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list[tuple[str, str]] = []

    class _FakeProfiler:
        def start(self) -> None:
            events.append(("profiler", "start"))

        def stop(self) -> None:
            events.append(("profiler", "stop"))

    fake_nvtx = types.SimpleNamespace(
        range_push=lambda label: events.append(("nvtx_push", label)),
        range_pop=lambda: events.append(("nvtx_pop", "")),
    )
    fake_torch = types.SimpleNamespace(
        profiler=types.SimpleNamespace(profile=_FakeProfiler),
        cuda=types.SimpleNamespace(nvtx=fake_nvtx),
    )
    monkeypatch.setattr(profile_server, "torch", fake_torch)

    mgr = _make_manager(monkeypatch, tmp_path)
    req = profile_server._ProfileRequest(output_dir=str(tmp_path), num_steps=1)
    mgr._pending_req = req
    mgr._req_ready.set()

    # Step 1: starts profiler and pushes NVTX range, decrements remaining_steps 1 -> 0.
    mgr.step()
    # Step 2: finishes profiling, pops NVTX range, stops profiler.
    mgr.step()

    assert events == [
        ("profiler", "start"),
        ("nvtx_push", "deepinfer.profile.gpu0.rank0"),
        ("nvtx_pop", ""),
        ("profiler", "stop"),
    ]

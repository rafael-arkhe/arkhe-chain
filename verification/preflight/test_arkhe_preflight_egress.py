"""Testes de endurecimento de egress HTTP contra SSRF em arkhe_preflight.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

PREFLIGHT_DIR = Path(__file__).resolve().parent
if str(PREFLIGHT_DIR) not in sys.path:
    sys.path.insert(0, str(PREFLIGHT_DIR))

import arkhe_preflight  # noqa: E402


class _FakeResponse:
    def __init__(
        self,
        *,
        status_code: int = 200,
        chunks: list[bytes] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._chunks = chunks if chunks is not None else [b'{"jsonrpc":"2.0","id":1,"result":null}']
        self.headers = headers or {}
        self.closed = False

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def close(self) -> None:
        self.closed = True

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 65536):
        yield from self._chunks

    def json(self):
        return json.loads(b"".join(self._chunks).decode("utf-8"))


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://rpc.externo",
        "http://rpc.externo:8899/",
        "https://169.254.169.254",
        "https://169.254.169.254/latest/meta-data/",
        "https://user:pass@rpc.example.com",
        "https://user@rpc.example.com",
        "https://:pass@rpc.example.com",
        "https://metadata.google.internal",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://metadata.goog",
        "https://0.0.0.0",
        "https://[::]",
        "https://[fe80::1]",
        "https://[::ffff:169.254.169.254]",
        "https://224.0.0.1",
        "ftp://rpc.example.com",
        "",
    ],
)
def test_fetch_transaction_rejects_blocked_rpc_urls_before_egress(monkeypatch, blocked_url):
    called = False

    def _forbid_post(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("requests.post não deveria ser chamado para URL bloqueada")

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(post=_forbid_post))

    with pytest.raises(ValueError):
        arkhe_preflight.validate_rpc_url(blocked_url)

    with pytest.raises(ValueError):
        arkhe_preflight.fetch_transaction(blocked_url, "sig-teste")

    assert not called


def test_fetch_transaction_rejects_http_302_redirect(monkeypatch):
    captured: dict[str, object] = {}

    def _fake_post(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return _FakeResponse(
            status_code=302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            chunks=[b""],
        )

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(post=_fake_post))

    with pytest.raises(ValueError, match="redirecionamento|redirect|302"):
        arkhe_preflight.fetch_transaction("https://api.mainnet-beta.solana.com", "sig-teste")

    kwargs = captured["kwargs"]
    assert kwargs["allow_redirects"] is False
    assert kwargs["timeout"] == (5, 15)
    assert kwargs["stream"] is True


def test_fetch_transaction_rejects_response_exceeding_4_mib(monkeypatch):
    oversized_chunk = b"a" * (1024 * 1024)
    chunks = [oversized_chunk] * 5  # 5 MiB > 4 MiB

    def _fake_post(url, **kwargs):
        return _FakeResponse(status_code=200, chunks=chunks)

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(post=_fake_post))

    with pytest.raises(ValueError, match="4 MiB|tamanho|excede|limite"):
        arkhe_preflight.fetch_transaction("https://api.mainnet-beta.solana.com", "sig-teste")


def test_fetch_transaction_rejects_content_length_exceeding_4_mib(monkeypatch):
    def _fake_post(url, **kwargs):
        return _FakeResponse(
            status_code=200,
            headers={"Content-Length": str(arkhe_preflight.MAX_RPC_RESPONSE_BYTES + 1)},
            chunks=[b"{}"],
        )

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(post=_fake_post))

    with pytest.raises(ValueError, match="4 MiB|tamanho|excede|limite"):
        arkhe_preflight.fetch_transaction("https://api.mainnet-beta.solana.com", "sig-teste")


@pytest.mark.parametrize(
    "allowed_url",
    [
        "https://api.mainnet-beta.solana.com",
        "http://127.0.0.1:8899",
        "http://localhost:8899",
        "http://[::1]:8899",
    ],
)
def test_fetch_transaction_allows_valid_rpc_url_with_hardened_options(monkeypatch, allowed_url):
    captured: dict[str, object] = {}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"slot": 42}}).encode("utf-8")

    def _fake_post(url, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return _FakeResponse(status_code=200, chunks=[body])

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(post=_fake_post))

    result = arkhe_preflight.fetch_transaction(allowed_url, "sig-ok")
    assert result == {"slot": 42}
    assert captured["url"] == allowed_url
    kwargs = captured["kwargs"]
    assert kwargs["timeout"] == (5, 15)
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True

"""Testes consumidores e negativos de egresso HTTP fail-closed para `arkhe_preflight.py`.

Estes testes devem falhar imediatamente caso a guarda compartilhada
`verification/http_egress_guard.py` seja removida ou enfraquecida em
`arkhe_preflight.fetch_transaction`.
"""

from __future__ import annotations

import json
import sys
import threading
import unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

VERIFICATION_DIR = Path(__file__).resolve().parent.parent
PREFLIGHT_DIR = Path(__file__).resolve().parent
ARKHE_RUNTIME_DIR = VERIFICATION_DIR.parent / "cognition" / "arkhe-runtime"
for _p in (str(VERIFICATION_DIR), str(PREFLIGHT_DIR), str(ARKHE_RUNTIME_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import arkhe_preflight  # noqa: E402
import http_egress_guard as egress  # noqa: E402
from arkhe_runtime import f01_jcs_core  # noqa: E402


class _RecordingServer:
    """Servidor HTTP local em 127.0.0.1 para validar redirecionamento, corpo excedido e sucesso."""

    def __init__(self, handler_cls: type[BaseHTTPRequestHandler]) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def __enter__(self) -> _RecordingServer:
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3)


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

    def close(self) -> None:
        self.closed = True

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 65536):
        yield from self._chunks


@pytest.mark.parametrize(
    "forbidden_url",
    [
        "",
        "   ",
        " https://api.devnet.solana.com",
        "https://api.devnet.solana.com\r\nX-Injected: 1",
        "ftp://api.devnet.solana.com/rpc",
        "file:///etc/passwd",
        "http://api.devnet.solana.com",
        "http://rpc.externo:8899/",
        "http://localhost.evil.com/rpc",
        "http://127.0.0.1:8899",
        "https://user:pass@api.devnet.solana.com",
        "https://user@api.devnet.solana.com",
        "https://:pass@rpc.example.com",
        "https://169.254.169.254/latest/meta-data/",
        "http://169.254.169.254/latest/meta-data/",
        "https://0xa9fea9fe/latest/meta-data/",
        "https://2852039166/latest/meta-data/",
        "https://[fe80::1]/rpc",
        "https://[::ffff:169.254.169.254]/rpc",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.google.internal./computeMetadata/v1/",
        "https://metadata.goog",
        "https://metadata.aws.internal/latest/meta-data/",
        "https://10.0.0.1/rpc",
        "https://172.16.0.1/rpc",
        "https://192.168.1.10/rpc",
        "https://100.64.0.1/rpc",
        "https://224.0.0.1/rpc",
        "https://0.0.0.0/rpc",
        "https://[::]/rpc",
        "https://",
        "https://./rpc",
    ],
)
def test_fetch_transaction_rejects_ssrf_userinfo_and_insecure_urls(
    forbidden_url: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fetch_transaction e validate_rpc_url devem rejeitar URLs proibidas antes de qualquer envio na rede."""
    network_called = False

    def _forbid_network(*_args: object, **_kwargs: object) -> object:
        nonlocal network_called
        network_called = True
        raise AssertionError(f"rede não deve ser acionada para URL proibida: {forbidden_url}")

    monkeypatch.setattr(arkhe_preflight.requests, "post", _forbid_network)
    monkeypatch.setattr(arkhe_preflight.requests, "request", _forbid_network)

    with pytest.raises(egress.EgressBlockedError):
        arkhe_preflight.validate_rpc_url(forbidden_url)

    with pytest.raises(egress.EgressBlockedError):
        arkhe_preflight.fetch_transaction(forbidden_url, "sig-test")

    assert not network_called


def test_env_allowlist_restricts_hosts_and_never_bypasses_ssrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ARKHE_VERIFICATION_EGRESS_ALLOWLIST restringe hosts válidos sem relaxar SSRF."""
    monkeypatch.setenv(
        egress.EGRESS_ALLOWLIST_ENV,
        "api.devnet.solana.com, rpc.allowed.example:8443",
    )

    assert egress.validate_egress_url("https://api.devnet.solana.com") == (
        "https://api.devnet.solana.com"
    )
    assert egress.validate_egress_url("https://rpc.allowed.example:8443/v1") == (
        "https://rpc.allowed.example:8443/v1"
    )

    with pytest.raises(egress.EgressBlockedError):
        egress.validate_egress_url("https://api.mainnet-beta.solana.com")

    with pytest.raises(egress.EgressBlockedError):
        egress.validate_egress_url("https://rpc.allowed.example:9443/v1")

    # Mesmo se alguém tentar listar um destino de metadados na allowlist, o controle continua fail-closed.
    monkeypatch.setenv(
        egress.EGRESS_ALLOWLIST_ENV,
        "169.254.169.254,metadata.google.internal",
    )
    with pytest.raises(egress.EgressBlockedError):
        egress.validate_egress_url("https://169.254.169.254/latest/meta-data/")
    with pytest.raises(egress.EgressBlockedError):
        egress.validate_egress_url("https://metadata.google.internal/computeMetadata/v1/")


def test_fetch_transaction_blocks_redirects_without_following_and_enforces_size_limit() -> None:
    """Teste consumidor real sobre loopback: bloqueia 302, limita bytes e aceita JSON-RPC válido."""
    redirect_target_hits = 0

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: object) -> None:
            return

        def do_POST(self) -> None:
            nonlocal redirect_target_hits
            length = int(self.headers.get("Content-Length", "0"))
            if length > 0:
                self.rfile.read(length)

            if self.path == "/ok":
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"slot": 42}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "/target")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            if self.path == "/target":
                redirect_target_hits += 1
                body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"leaked": True}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/oversized":
                body = b'{"jsonrpc":"2.0","id":1,"result":"' + (b"x" * 4096) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/oversized-stream":
                body = b'{"jsonrpc":"2.0","id":1,"result":"' + (b"y" * 4096) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return

            self.send_response(404)
            self.end_headers()

        def do_GET(self) -> None:
            nonlocal redirect_target_hits
            if self.path == "/target":
                redirect_target_hits += 1
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

    with _RecordingServer(_Handler) as srv:
        # Por padrão, loopback HTTP é bloqueado; exige allow_loopback_http=True explícito.
        with pytest.raises(egress.EgressBlockedError):
            arkhe_preflight.fetch_transaction(f"{srv.base_url}/ok", "sig-ok")

        # Sucesso com loopback explicitamente habilitado e dentro do limite de bytes.
        tx = arkhe_preflight.fetch_transaction(
            f"{srv.base_url}/ok",
            "sig-ok",
            allow_loopback_http=True,
            max_response_bytes=1024,
        )
        assert tx == {"slot": 42}

        # Redirecionamento 302 deve ser bloqueado sem acionar /target.
        with pytest.raises(egress.EgressBlockedError):
            arkhe_preflight.fetch_transaction(
                f"{srv.base_url}/redirect",
                "sig-redir",
                allow_loopback_http=True,
                max_response_bytes=1024,
            )
        assert redirect_target_hits == 0

        # Resposta acima do limite com Content-Length deve falhar fechado.
        with pytest.raises(egress.EgressBlockedError):
            arkhe_preflight.fetch_transaction(
                f"{srv.base_url}/oversized",
                "sig-big",
                allow_loopback_http=True,
                max_response_bytes=512,
            )

        # Resposta acima do limite sem Content-Length (stream) também deve falhar fechado.
        with pytest.raises(egress.EgressBlockedError):
            arkhe_preflight.fetch_transaction(
                f"{srv.base_url}/oversized-stream",
                "sig-big-stream",
                allow_loopback_http=True,
                max_response_bytes=512,
            )


@pytest.mark.parametrize(
    ("allowed_url", "allow_loopback_http"),
    [
        ("https://api.mainnet-beta.solana.com", False),
        ("http://127.0.0.1:8899", True),
        ("http://localhost:8899", True),
        ("http://[::1]:8899", True),
    ],
)
def test_fetch_transaction_allows_valid_rpc_url_with_hardened_options(
    monkeypatch: pytest.MonkeyPatch,
    allowed_url: str,
    allow_loopback_http: bool,
) -> None:
    """fetch_transaction aplica timeout explícito (5, 15), allow_redirects=False e stream=True."""
    captured: dict[str, object] = {}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"slot": 42}}).encode("utf-8")

    def _fake_request(method: str, url: str, **kwargs: object) -> _FakeResponse:
        captured["method"] = method
        captured["url"] = url
        captured["kwargs"] = kwargs
        return _FakeResponse(status_code=200, chunks=[body])

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(request=_fake_request))

    result = arkhe_preflight.fetch_transaction(
        allowed_url,
        "sig-ok",
        allow_loopback_http=allow_loopback_http,
    )
    assert result == {"slot": 42}
    assert captured["method"] == "POST"
    assert captured["url"] == allowed_url
    kwargs = captured["kwargs"]
    assert isinstance(kwargs, dict)
    assert kwargs["timeout"] == (5.0, 15.0)
    assert kwargs["allow_redirects"] is False
    assert kwargs["stream"] is True


def test_fetch_transaction_rejects_default_max_rpc_response_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """fetch_transaction rejeita resposta acima de MAX_RPC_RESPONSE_BYTES (header e stream)."""

    def _fake_request_header(method: str, url: str, **kwargs: object) -> _FakeResponse:
        return _FakeResponse(
            status_code=200,
            headers={"Content-Length": str(arkhe_preflight.MAX_RPC_RESPONSE_BYTES + 1)},
            chunks=[b"{}"],
        )

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(request=_fake_request_header))
    with pytest.raises(egress.EgressBlockedError, match="limite"):
        arkhe_preflight.fetch_transaction("https://api.mainnet-beta.solana.com", "sig-teste")

    oversized_chunk = b"a" * (1024 * 1024)
    chunks = [oversized_chunk] * ((arkhe_preflight.MAX_RPC_RESPONSE_BYTES // (1024 * 1024)) + 1)

    def _fake_request_stream(method: str, url: str, **kwargs: object) -> _FakeResponse:
        return _FakeResponse(status_code=200, chunks=chunks)

    monkeypatch.setattr(arkhe_preflight, "requests", SimpleNamespace(request=_fake_request_stream))
    with pytest.raises(egress.EgressBlockedError, match="limite"):
        arkhe_preflight.fetch_transaction("https://api.mainnet-beta.solana.com", "sig-teste")


def test_check_solana_anchor_marks_i5_fail_on_blocked_ssrf_url() -> None:
    """check_solana_anchor deve registrar falha I5 quando fetch_transaction bloqueia SSRF."""
    result = arkhe_preflight.PreflightResult()
    result.tx_signature = "5" * 88
    ledger = SimpleNamespace(
        anchor=SimpleNamespace(tx_signature=result.tx_signature, mmr_root=None),
        generated_at=None,
    )

    arkhe_preflight.check_solana_anchor(
        result,
        ledger,
        "https://169.254.169.254/latest/meta-data/",
        online=True,
    )

    i5_checks = [c for c in result.checks if c.id == "I5"]
    assert len(i5_checks) == 1
    assert i5_checks[0].result == arkhe_preflight.FAIL
    assert "FAIL_CLOSED" in i5_checks[0].detail


@pytest.mark.parametrize(
    "bad_payload",
    [
        '{"score": NaN}',
        '{"score": Infinity}',
        '{"score": -Infinity}',
        '{"a": 1, "a": 2}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        b'{"score": NaN}',
        b'{"a": 1, "a": 2}',
        b"\xff\xfe",
    ],
)
def test_strict_json_loads_rejects_non_finite_duplicates_and_invalid_utf8(
    bad_payload: str | bytes,
) -> None:
    """strict_json_loads deve rejeitar NaN/Infinity, chaves duplicadas (brutas/NFC) e UTF-8 inválido."""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        egress.strict_json_loads(bad_payload)


def test_strict_json_loads_accepts_valid_str_and_bytes() -> None:
    """strict_json_loads aceita JSON válido em str e bytes."""
    assert egress.strict_json_loads('{"ok": true, "n": 42}') == {"ok": True, "n": 42}
    assert egress.strict_json_loads(b'{"caf\xc3\xa9": 1}') == {"caf\u00e9": 1}


@pytest.mark.parametrize(
    "bad_body",
    [
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":NaN}}',
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":Infinity}}',
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":-Infinity}}',
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":1,"slot":2}}',
        b'{"jsonrpc":"2.0","id":1,"result":{"caf\\u00e9":1,"cafe\\u0301":2}}',
    ],
)
def test_guarded_post_json_rejects_nan_infinity_and_duplicate_keys(
    bad_body: bytes,
) -> None:
    """guarded_post_json deve falhar fechado quando a resposta HTTP traz NaN/Infinity ou chave duplicada."""
    fake_session = SimpleNamespace(
        request=lambda *_args, **_kwargs: _FakeResponse(status_code=200, chunks=[bad_body])
    )
    with pytest.raises(egress.EgressBlockedError, match="FAIL_CLOSED"):
        egress.guarded_post_json(
            "https://api.mainnet-beta.solana.com",
            {"jsonrpc": "2.0", "id": 1, "method": "getSlot"},
            session=fake_session,
        )


@pytest.mark.parametrize(
    "bad_ledger_json",
    [
        b'{"schema_version":"1.1","score":NaN}',
        b'{"schema_version":"1.1","score":Infinity}',
        b'{"schema_version":"1.1","score":-Infinity}',
        b'{"schema_version":"1.1","caf\\u00e9":1,"cafe\\u0301":2}',
    ],
)
def test_parse_and_validate_rejects_f01_non_finite_and_nfc_collisions(
    bad_ledger_json: bytes,
) -> None:
    """parse_and_validate deve rejeitar NaN/Infinity e colisões de chaves pós-NFC em modo fail-closed."""
    result = arkhe_preflight.PreflightResult()
    raw, ledger = arkhe_preflight.parse_and_validate(bad_ledger_json, result)
    assert raw is None
    assert ledger is None
    parse_checks = [c for c in result.checks if c.id == "PARSE"]
    assert len(parse_checks) == 1
    assert parse_checks[0].result == arkhe_preflight.FAIL
    assert "FAIL_CLOSED" in parse_checks[0].detail


@pytest.mark.parametrize(
    "non_finite_token",
    ["NaN", "Infinity", "-Infinity"],
)
def test_parse_and_validate_rejects_non_finite_json_constants_as_parse_failure(
    non_finite_token: str,
) -> None:
    """parse_and_validate deve registrar falha PARSE para NaN/Infinity/-Infinity (AACA/F0.1)."""
    payload = f'{{"schema_version":"1.1","score":{non_finite_token}}}'.encode()
    result = arkhe_preflight.PreflightResult()

    raw, ledger = arkhe_preflight.parse_and_validate(payload, result)

    assert raw is None
    assert ledger is None
    parse_checks = [c for c in result.checks if c.id == "PARSE"]
    assert len(parse_checks) == 1
    assert parse_checks[0].result == arkhe_preflight.FAIL
    assert "FAIL_CLOSED" in parse_checks[0].detail
    assert non_finite_token in parse_checks[0].detail


def test_parse_and_validate_rejects_post_nfc_duplicate_keys_as_parse_failure() -> None:
    """parse_and_validate deve registrar falha PARSE para colisão de chaves NFC vs NFD."""
    key_nfc = unicodedata.normalize("NFC", "caf\u00e9")
    key_nfd = unicodedata.normalize("NFD", "caf\u00e9")
    assert key_nfc != key_nfd
    payload = f'{{"{key_nfc}": 1, "{key_nfd}": 2}}'.encode()
    result = arkhe_preflight.PreflightResult()

    raw, ledger = arkhe_preflight.parse_and_validate(payload, result)

    assert raw is None
    assert ledger is None
    parse_checks = [c for c in result.checks if c.id == "PARSE"]
    assert len(parse_checks) == 1
    assert parse_checks[0].result == arkhe_preflight.FAIL
    assert "duplic" in parse_checks[0].detail.lower()


@pytest.mark.parametrize(
    "bad_obj",
    [
        {"value": float("nan")},
        {"value": float("inf")},
        {"value": float("-inf")},
        {"nested": [1, {"value": float("nan")}]},
    ],
)
def test_canonical_sha256_rejects_non_finite_floats(bad_obj: dict[str, object]) -> None:
    """canonical_sha256 deve rejeitar NaN/Infinity/-Infinity com ValueError (AACA/F0.1)."""
    with pytest.raises(ValueError):
        arkhe_preflight.canonical_sha256(bad_obj)


def test_canonical_sha256_produces_identical_digest_for_nfc_and_nfd() -> None:
    """canonical_sha256 deve produzir digest idêntico para strings NFC e NFD (UTF-8 -> NFC -> JCS)."""
    text_nfc = unicodedata.normalize("NFC", "A\u00e7\u00e3o Caf\u00e9 \u00e9pico")
    text_nfd = unicodedata.normalize("NFD", "A\u00e7\u00e3o Caf\u00e9 \u00e9pico")
    assert text_nfc != text_nfd

    key_nfc = unicodedata.normalize("NFC", "t\u00edtulo")
    key_nfd = unicodedata.normalize("NFD", "t\u00edtulo")
    assert key_nfc != key_nfd

    obj_nfc = {key_nfc: text_nfc, "nested": [text_nfc, {"k": text_nfc}]}
    obj_nfd = {key_nfd: text_nfd, "nested": [text_nfd, {"k": text_nfd}]}

    assert arkhe_preflight.canonical_sha256(obj_nfc) == arkhe_preflight.canonical_sha256(obj_nfd)


def test_canonical_sha256_nfc_nfd_parity_and_rejects_non_finite() -> None:
    """canonical_sha256 deve produzir digest idêntico para NFC/NFD e rejeitar NaN/Infinity e colisão NFC."""
    nfc_obj = {"caf\u00e9": "a\u00e7\u00e3o", "nested": [{"\u00e9": "\u00f4"}]}
    nfd_obj = {"cafe\u0301": "ac\u0327a\u0303o", "nested": [{"e\u0301": "o\u0302"}]}

    assert arkhe_preflight.canonical_sha256(nfc_obj) == arkhe_preflight.canonical_sha256(nfd_obj)
    assert arkhe_preflight.canonical_bytes(nfc_obj) == arkhe_preflight.canonical_bytes(nfd_obj)

    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            arkhe_preflight.canonical_sha256({"metric": bad_float})

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        arkhe_preflight.canonical_sha256({"caf\u00e9": 1, "cafe\u0301": 2})


def test_canonical_bytes_rfc8785_numbers_without_optional_pkg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """canonical_bytes deve formatar números conforme RFC 8785 §3.2.2.3 mesmo sem o pacote rfc8785."""
    monkeypatch.setattr(arkhe_preflight, "rfc8785", None)

    assert arkhe_preflight.canonical_bytes({"a": 1.0, "b": -0.0}) == b'{"a":1,"b":0}'
    # Vetor normativo compartilhado com arkhe-verify-core::rust_b22_jcs_number_formatting_matches_rfc8785
    assert (
        arkhe_preflight.canonical_bytes(
            {"a": 1.0, "b": -0.0, "c": 0.000001, "d": 0.0000001, "e": 1e21}
        )
        == b'{"a":1,"b":0,"c":0.000001,"d":1e-7,"e":1e+21}'
    )


def test_canonical_bytes_utf16_key_order_without_optional_pkg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """canonical_bytes deve ordenar chaves por code units UTF-16 (RFC 8785 §3.2.3) sem o pacote rfc8785."""
    monkeypatch.setattr(arkhe_preflight, "rfc8785", None)

    assert (
        arkhe_preflight.canonical_bytes({"\ue000": 1, "\U00010000": 2})
        == b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}'
    )


def test_canonical_sha256_parity_with_f01_jcs_core_and_fail_closed_unsafe_int(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """canonical_bytes e canonical_sha256 devem ter paridade byte-a-byte com f01_jcs_core e rejeitar inteiros inseguros."""
    payload = {
        "\ue000": (1.0, -0.0, "cafe\u0301"),
        "\U00010000": {"c": 0.000001, "d": 0.0000001, "e": 1e21},
        "cafe\u0301": "ac\u0327a\u0303o",
    }

    expected_bytes = f01_jcs_core.jcs_canonical_bytes(payload)
    expected_sha = f01_jcs_core.sha256_jcs_canonical(payload)

    # Caminho padrão (com rfc8785 se instalado, ou núcleo stdlib se ausente)
    assert arkhe_preflight.canonical_bytes(payload) == expected_bytes
    assert arkhe_preflight.canonical_sha256(payload) == expected_sha

    # Caminho estritamente stdlib (`rfc8785=None`)
    monkeypatch.setattr(arkhe_preflight, "rfc8785", None)
    assert arkhe_preflight.canonical_bytes(payload) == expected_bytes
    assert arkhe_preflight.canonical_sha256(payload) == expected_sha

    for unsafe_int in (
        f01_jcs_core.JCS_MAX_SAFE_INT + 1,
        -(f01_jcs_core.JCS_MAX_SAFE_INT + 1),
    ):
        with pytest.raises(ValueError):
            arkhe_preflight.canonical_sha256({"unsafe": unsafe_int})


def test_canonical_bytes_fails_closed_without_rfc8785(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """canonical_bytes deve falhar fechado com RuntimeError quando nenhum encoder RFC 8785 está disponível."""
    float_poc = {"a": 1.0, "b": -0.0}
    utf16_poc = {"\ue000": 1, "\U00010000": 2}

    # Com encoder RFC 8785 disponível (pacote rfc8785 ou núcleo stdlib f01_jcs_core), valida conformidade estrita.
    assert arkhe_preflight.canonical_bytes(float_poc) == b'{"a":1,"b":0}'
    assert arkhe_preflight.canonical_bytes(utf16_poc) == b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}'

    # Sem rfc8785 e sem f01_jcs_core, deve falhar fechado (nunca cair em json.dumps silencioso).
    monkeypatch.setattr(arkhe_preflight, "rfc8785", None)
    monkeypatch.setattr(arkhe_preflight, "_F01_JCS_CORE", None)
    for payload in ({"ok": 1}, float_poc, utf16_poc):
        with pytest.raises(RuntimeError, match="FAIL_CLOSED.*rfc8785"):
            arkhe_preflight.canonical_bytes(payload)
        with pytest.raises(RuntimeError, match="FAIL_CLOSED.*rfc8785"):
            arkhe_preflight.canonical_sha256(payload)

    # Consumidor: check_report_hash deve registrar I2 = FAIL quando nenhum encoder RFC 8785 está disponível.
    covered_fields = {
        field_name: "ok"
        for field_name in arkhe_preflight.CONTENT_FIELDS[arkhe_preflight.SCHEMA_VERSION]
    }
    ledger = SimpleNamespace(
        schema_version=arkhe_preflight.SCHEMA_VERSION,
        content_hash="a" * 64,
        model_dump=lambda: dict(covered_fields),
    )
    result = arkhe_preflight.PreflightResult()
    arkhe_preflight.check_report_hash(result, ledger)

    i2_checks = [c for c in result.checks if c.id == "I2"]
    assert len(i2_checks) == 1
    assert i2_checks[0].result == arkhe_preflight.FAIL
    assert "FAIL_CLOSED" in i2_checks[0].detail
    assert "rfc8785" in i2_checks[0].detail


@pytest.mark.parametrize(
    "malicious_body",
    [
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":1},"result":{"slot":999}}',
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":NaN}}',
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":Infinity}}',
        b'{"jsonrpc":"2.0","id":1,"result":{"slot":-Infinity}}',
        (
            '{"jsonrpc":"2.0","id":1,'
            f'"{unicodedata.normalize("NFC", "café")}":1,'
            f'"{unicodedata.normalize("NFD", "café")}":2}}'
        ).encode(),
    ],
)
def test_guarded_post_json_fails_closed_on_duplicate_keys_or_non_finite_constants(
    malicious_body: bytes,
) -> None:
    """guarded_post_json deve falhar fechado para chave JSON duplicada ou NaN/Infinity."""
    session = SimpleNamespace(
        request=lambda *_args, **_kwargs: _FakeResponse(status_code=200, chunks=[malicious_body])
    )

    with pytest.raises(egress.EgressBlockedError):
        egress.guarded_post_json(
            "https://api.mainnet-beta.solana.com",
            {"jsonrpc": "2.0", "id": 1, "method": "getTransaction", "params": []},
            session=session,
        )


def test_load_preflight_version_rejects_duplicate_keys_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """load_preflight_version deve rejeitar version.json com chave duplicada e usar fallback seguro."""
    fake_script = tmp_path / "arkhe_preflight.py"
    fake_script.write_text("# stub\n", encoding="utf-8")
    (tmp_path / "version.json").write_text(
        '{"version":"99","version":"100"}',
        encoding="utf-8",
    )
    monkeypatch.setattr(arkhe_preflight, "__file__", str(fake_script))

    assert arkhe_preflight.load_preflight_version() == arkhe_preflight.DEFAULT_PREFLIGHT_VERSION


_VALID_HEX64_A = "0123456789abcdef" * 4
_VALID_HEX64_B = "fedcba9876543210" * 4

_INVALID_HEX64_CASES: tuple[object, ...] = (
    _VALID_HEX64_A + "\n",
    _VALID_HEX64_A + "\r\n",
    "\n" + _VALID_HEX64_A,
    _VALID_HEX64_A[:32] + "\n" + _VALID_HEX64_A[32:],
    _VALID_HEX64_A[:32] + "\n" + _VALID_HEX64_A[33:],
    " " + _VALID_HEX64_A,
    _VALID_HEX64_A + " ",
    "aa " * 31 + "aa",
    _VALID_HEX64_A[:32] + " " + _VALID_HEX64_A[32:],
    _VALID_HEX64_A[:32] + "\t" + _VALID_HEX64_A[32:],
    _VALID_HEX64_A[:32] + "\r" + _VALID_HEX64_A[32:],
    _VALID_HEX64_A.upper(),
    _VALID_HEX64_A[:-1] + "F",
    _VALID_HEX64_A[:-2],
    _VALID_HEX64_A[:-1],
    _VALID_HEX64_A + "00",
    "0x" + _VALID_HEX64_A,
    "sha256:" + _VALID_HEX64_A,
    "",
    "z" * 64,
    None,
    1234,
    _VALID_HEX64_A.encode("ascii"),
)


@pytest.mark.parametrize("standalone", [False, True])
def test_parse_strict_hex_bytes_shared_and_standalone_parity(
    monkeypatch: pytest.MonkeyPatch,
    standalone: bool,
) -> None:
    """parse_strict_hex_bytes deve ter paridade entre f01_jcs_core e modo standalone fail-closed."""
    if standalone:
        monkeypatch.setattr(arkhe_preflight, "_F01_JCS_CORE", None)
    else:
        assert arkhe_preflight._F01_JCS_CORE is not None

    expected = f01_jcs_core.parse_strict_hex_bytes(_VALID_HEX64_A, expected_bytes=32)
    assert arkhe_preflight.parse_strict_hex_bytes(_VALID_HEX64_A, expected_bytes=32) == expected

    for bad in _INVALID_HEX64_CASES:
        with pytest.raises(ValueError):
            arkhe_preflight.parse_strict_hex_bytes(bad, expected_bytes=32)  # type: ignore[arg-type]

    for bad_expected_bytes in (0, -1, True, False, "32"):
        with pytest.raises(ValueError):
            arkhe_preflight.parse_strict_hex_bytes(
                _VALID_HEX64_A,
                expected_bytes=bad_expected_bytes,  # type: ignore[arg-type]
            )


@pytest.mark.parametrize("standalone", [False, True])
@pytest.mark.parametrize("bad_hex", _INVALID_HEX64_CASES)
def test_compute_anchor_commitment_and_expected_memo_reject_malformed_hex(
    monkeypatch: pytest.MonkeyPatch,
    standalone: bool,
    bad_hex: object,
) -> None:
    """compute_anchor_commitment e expected_memo devem rejeitar \\n, whitespace, maiúsculas e tamanho inválido."""
    if standalone:
        monkeypatch.setattr(arkhe_preflight, "_F01_JCS_CORE", None)

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        arkhe_preflight.compute_anchor_commitment(bad_hex, _VALID_HEX64_B)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        arkhe_preflight.compute_anchor_commitment(_VALID_HEX64_A, bad_hex)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        arkhe_preflight.expected_memo(bad_hex, _VALID_HEX64_B)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        arkhe_preflight.expected_memo(_VALID_HEX64_A, bad_hex)


@pytest.mark.parametrize("bad_hex", _INVALID_HEX64_CASES)
def test_preflight_consumers_reject_newline_whitespace_uppercase_and_wrong_length(
    bad_hex: object,
) -> None:
    """Consumidores de hex64 em arkhe_preflight devem rejeitar \\n, whitespace, maiúsculas e comprimento incorreto."""
    with pytest.raises(ValueError):
        arkhe_preflight.pair_id_canonical(bad_hex, _VALID_HEX64_B)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        arkhe_preflight.pair_id_canonical(_VALID_HEX64_A, bad_hex)  # type: ignore[arg-type]

    # check_report_hash deve registrar I2 FAIL (nunca aceitar \\n final).
    if bad_hex:
        result_i2 = arkhe_preflight.PreflightResult()
        ledger_i2 = SimpleNamespace(content_hash=bad_hex)
        arkhe_preflight.check_report_hash(result_i2, ledger_i2)
        i2_checks = [c for c in result_i2.checks if c.id == "I2"]
        assert len(i2_checks) == 1
        assert i2_checks[0].result == arkhe_preflight.FAIL

    # check_mmr deve registrar I8a FAIL para mmr_root inválido.
    result_i8 = arkhe_preflight.PreflightResult()
    ledger_i8 = SimpleNamespace(anchor=SimpleNamespace(mmr_root=bad_hex))
    arkhe_preflight.check_mmr(result_i8, ledger_i8)
    i8_checks = [c for c in result_i8.checks if c.id == "I8a"]
    assert len(i8_checks) == 1
    assert i8_checks[0].result == arkhe_preflight.FAIL
    assert "hex64" in i8_checks[0].detail

    # Validadores Pydantic devem rejeitar entradas hex inválidas (quando pydantic está disponível).
    if arkhe_preflight.PYDANTIC_AVAILABLE:
        assert arkhe_preflight.Peak(height=0, hash=_VALID_HEX64_A).hash == _VALID_HEX64_A
        assert (
            arkhe_preflight.PathStep(direction="L", sibling_hash=_VALID_HEX64_A).sibling_hash
            == _VALID_HEX64_A
        )
        with pytest.raises(arkhe_preflight.ValidationError):
            arkhe_preflight.Peak(height=0, hash=bad_hex)  # type: ignore[arg-type]
        with pytest.raises(arkhe_preflight.ValidationError):
            arkhe_preflight.PathStep(direction="L", sibling_hash=bad_hex)  # type: ignore[arg-type]


def test_arkhe_preflight_deleted_legacy_hex64_regex_and_raw_fromhex_in_commitment() -> None:
    """Guarda estrutural (Delete first, then add): remove _is_hex64, HEX64_RE e bytes.fromhex em compute_anchor_commitment."""
    import ast
    import inspect

    assert not hasattr(arkhe_preflight, "_is_hex64")
    assert not hasattr(arkhe_preflight, "HEX64_RE")

    src = inspect.getsource(arkhe_preflight.compute_anchor_commitment)
    tree = ast.parse(src)
    fromhex_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "fromhex"
    ]
    assert not fromhex_calls, "compute_anchor_commitment não deve chamar bytes.fromhex diretamente"


def test_compute_anchor_commitment_rejects_whitespace_and_uppercase_hex() -> None:
    """compute_anchor_commitment deve rejeitar whitespace, newline e hex maiúsculo (fail-closed)."""
    valid_content = "a" * 64
    valid_root = "b" * 64
    expected = arkhe_preflight.hashlib.sha256(
        arkhe_preflight.COMMITMENT_DOMAIN + bytes.fromhex(valid_content) + bytes.fromhex(valid_root)
    ).digest()
    assert arkhe_preflight.compute_anchor_commitment(valid_content, valid_root) == expected

    invalid_hex_inputs: list[object] = [
        "a" * 64 + "\n",
        "a" * 64 + "\r\n",
        " " + "a" * 64,
        "a" * 64 + " ",
        "aa " * 31 + "aa",
        "a" * 32 + "\t" + "a" * 32,
        "A" * 64,
        "a" * 63 + "F",
        "a" * 63,
        "a" * 65,
        None,
        b"a" * 64,
    ]

    for bad in invalid_hex_inputs:
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            arkhe_preflight.compute_anchor_commitment(bad, valid_root)  # type: ignore[arg-type]
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            arkhe_preflight.compute_anchor_commitment(valid_content, bad)  # type: ignore[arg-type]

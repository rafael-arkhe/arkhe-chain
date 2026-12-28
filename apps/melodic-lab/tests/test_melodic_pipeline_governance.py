"""Testes de consumidor para governança de TTL do ContentCache e calibração conformal."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
import threading
import unicodedata
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

MELODIC_LAB_DIR = Path(__file__).resolve().parents[1]
PIPELINE_PATH = MELODIC_LAB_DIR / "arkhe_melodic_pipeline.py"
RECOGNIZER_PATH = MELODIC_LAB_DIR / "acrcloud" / "recognizer.py"
F01_JSON_PATH = MELODIC_LAB_DIR / "f01_json.py"
PREFLIGHT_PATH = MELODIC_LAB_DIR / "preflight_check.py"
AUDIT_REPORT_PATH = MELODIC_LAB_DIR / "audit_report.py"

SENSITIVE_CONFIG_KEYS = frozenset(
    {
        "acoustid_api_key",
        "acrcloud_access_key",
        "acrcloud_access_secret",
        "acrcloud_token",
    }
)

MELODIC_LAB_SECRET_SCAN_ARTIFACTS = (
    "arkhe_config.json",
    "arkhe_report.json",
    "README.md",
)

BLOCKED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "non_empty_json_credential",
        re.compile(
            r'"(?:acoustid_api_key|acrcloud_token|acrcloud_access_key|acrcloud_access_secret)"'
            r'\s*:\s*"[^"\s][^"]*"'
        ),
    ),
    (
        "readme_acoustid_inline_key",
        re.compile(r"(?i)acoustid[^\n]*chave\s+`[A-Za-z0-9_-]{6,}`"),
    ),
    (
        "readme_acrcloud_subject_id",
        re.compile(r"(?i)\bsubject\s+`?\d{5,}`?"),
    ),
)

# Digests SHA-256 de identificadores/credenciais expostos anteriormente, evitando
# versionar os valores em texto claro no próprio teste.
BLOCKED_SECRET_TOKEN_SHA256: dict[str, str] = {
    "44504264cee8c7b2b2a35d746b4175d36a87eb5a5e468ce5df71c1ae4327b0ab": "exposed_acoustid_api_key",
    "c741c25901d67ffc3aac532db0905bed6890485ba5cfad6f1a2b66aaaaaf7c43": "exposed_acrcloud_subject",
}


def _load_pipeline_module():
    if str(MELODIC_LAB_DIR) not in sys.path:
        sys.path.insert(0, str(MELODIC_LAB_DIR))
    spec = importlib.util.spec_from_file_location("arkhe_melodic_pipeline", PIPELINE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_recognizer_module():
    spec = importlib.util.spec_from_file_location("acrcloud_recognizer", RECOGNIZER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _load_melodic_lab_module(name: str, path: Path):
    if str(MELODIC_LAB_DIR) not in sys.path:
        sys.path.insert(0, str(MELODIC_LAB_DIR))
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_content_cache_enforces_ttl_and_purge_expired(tmp_path: Path) -> None:
    """Falha imediatamente se o TTL de ContentCache ou purge_expired forem removidos."""
    pipeline = _load_pipeline_module()

    assert pipeline.CONFIG["cache_ttl_seconds"] == 2_592_000

    db_path = tmp_path / "cache.sqlite"
    cache = pipeline.ContentCache(str(db_path), ttl_seconds=60)
    try:
        base_now = datetime(2026, 10, 10, 12, 0, 0, tzinfo=UTC)

        # Insere entrada válida e entrada expirada diretamente com timestamps controlados.
        cache.conn.execute(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            (
                "fresh_key",
                json.dumps({"score": 0.91}),
                (base_now - timedelta(seconds=30)).isoformat(),
            ),
        )
        cache.conn.execute(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            (
                "expired_key",
                json.dumps({"score": 0.12}),
                (base_now - timedelta(seconds=61)).isoformat(),
            ),
        )
        cache.conn.commit()

        assert cache.get("fresh_key", now_utc=base_now) == {"score": 0.91}
        assert cache.get("expired_key", now_utc=base_now) is None

        # A leitura expirada deve remover a linha da tabela SQLite.
        remaining_expired = cache.conn.execute(
            "SELECT COUNT(*) FROM cache WHERE key = ?",
            ("expired_key",),
        ).fetchone()[0]
        assert remaining_expired == 0

        # Insere novas entradas expiradas + timestamp corrompido (fail-closed) para purge_expired.
        cache.conn.executemany(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            [
                (
                    "stale_1",
                    json.dumps({"score": 0.2}),
                    (base_now - timedelta(seconds=120)).isoformat(),
                ),
                (
                    "stale_2",
                    json.dumps({"score": 0.3}),
                    (base_now - timedelta(days=31)).isoformat(),
                ),
                ("corrupt_ts", json.dumps({"score": 0.4}), "timestamp-invalido"),
            ],
        )
        cache.conn.commit()

        purged = cache.purge_expired(now_utc=base_now)
        assert purged == 3
        assert cache.purge_expired(now_utc=base_now) == 0

        keys = [
            row[0] for row in cache.conn.execute("SELECT key FROM cache ORDER BY key").fetchall()
        ]
        assert keys == ["fresh_key"]
    finally:
        cache.close()


def test_calibrate_threshold_prevents_work_group_leakage_and_validates_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falha imediatamente se a validação fail-closed ou o isolamento de grupos forem removidos."""
    pipeline = _load_pipeline_module()

    # 1. Validação fail-closed de schema em calibration_pairs.json.
    real_pairs = json.loads(
        (MELODIC_LAB_DIR / "calibration_pairs.json").read_text(encoding="utf-8")
    )
    validated_real = pipeline.validate_calibration_pairs(real_pairs)
    assert len(validated_real) == len(real_pairs)

    invalid_payloads = [
        None,
        {},
        [],
        ["nao-e-objeto"],
        [{"midi_a": "a.mid", "midi_b": "b.mid"}],  # label ausente
        [{"label": "invalido", "midi_a": "a.mid", "midi_b": "b.mid"}],  # label inválido
        [{"label": "negative", "midi_a": "a.mid"}],  # midi_b ausente
        [{"label": "negative", "midi_b": "b.mid"}],  # midi_a ausente
        [{"label": "negative", "midi_a": "", "midi_b": "b.mid"}],  # path vazio
        [{"label": "positive", "midi_a": "a.mid", "midi_b": "   "}],  # path apenas espaços
    ]
    for payload in invalid_payloads:
        with pytest.raises(ValueError):
            pipeline.validate_calibration_pairs(payload)

    # 2. Isolamento por componentes conexos de obras (sem vazamento entre cal_neg e val_neg).
    pairs_multi_component = pipeline.validate_calibration_pairs(
        [
            {"label": "positive", "midi_a": "pos_a.mid", "midi_b": "pos_b.mid"},
            # Componente conexo 1: cadeia w1 -- w2 -- w3 -- w4 (3 pares compartilhando obras)
            {"label": "negative", "midi_a": "w1.mid", "midi_b": "w2.mid"},
            {"label": "negative", "midi_a": "w2.mid", "midi_b": "w3.mid"},
            {"label": "negative", "midi_a": "w3.mid", "midi_b": "w4.mid"},
            # Componente conexo 2: isolado
            {"label": "negative", "midi_a": "w5.mid", "midi_b": "w6.mid"},
            # Componente conexo 3: isolado
            {"label": "negative", "midi_a": "w7.mid", "midi_b": "w8.mid"},
        ]
    )

    for seed in range(10):
        evaluated_pairs: list[tuple[str, str]] = []

        def fake_similarity(midi_a: Path, midi_b: Path, cache=None) -> dict:
            pair_key = (str(midi_a), str(midi_b))
            evaluated_pairs.append(pair_key)
            score = 0.95 if pair_key == ("pos_a.mid", "pos_b.mid") else 0.15
            return {"score": score}

        monkeypatch.setattr(pipeline, "melodic_similarity", fake_similarity)
        result = pipeline.calibrate_threshold(
            pairs_multi_component,
            cache=None,
            fraction=0.5,
            alpha=0.25,
            seed=seed,
        )

        n_cal = result["n_calibration"]
        n_pos = result["n_positives"]
        n_val_neg = result["n_validation_negatives"]
        assert n_cal > 0
        assert n_val_neg > 0
        assert n_cal + n_val_neg == 5

        cal_pairs = evaluated_pairs[:n_cal]
        val_neg_pairs = evaluated_pairs[n_cal + n_pos :]
        assert len(val_neg_pairs) == n_val_neg

        cal_works = {work for pair in cal_pairs for work in pair}
        val_works = {work for pair in val_neg_pairs for work in pair}
        assert cal_works.isdisjoint(val_works), (
            f"Vazamento de obra detectado no seed={seed}: {cal_works & val_works}"
        )

    # 3. Fail-closed quando todos os negativos pertencem a um único componente conexo.
    pairs_single_component = pipeline.validate_calibration_pairs(
        [
            {"label": "positive", "midi_a": "pos_a.mid", "midi_b": "pos_b.mid"},
            {"label": "negative", "midi_a": "shared.mid", "midi_b": "obra_1.mid"},
            {"label": "negative", "midi_a": "shared.mid", "midi_b": "obra_2.mid"},
            {"label": "negative", "midi_a": "obra_2.mid", "midi_b": "obra_3.mid"},
        ]
    )
    rejected = pipeline.calibrate_threshold(pairs_single_component, cache=None, alpha=0.05, seed=0)
    assert rejected["calibration_valid"] is False
    assert rejected["reason"] == "REJECTED_LEAKAGE: obras compartilhadas impedem split disjunto"


def test_no_committed_secrets_in_melodic_lab_artifacts() -> None:
    """Falha imediatamente se segredos ou identificadores expostos retornarem aos artefatos."""
    violations: list[str] = []

    for rel_path in MELODIC_LAB_SECRET_SCAN_ARTIFACTS:
        artifact_path = MELODIC_LAB_DIR / rel_path
        assert artifact_path.exists(), f"Artefato esperado ausente: {rel_path}"
        content = artifact_path.read_text(encoding="utf-8")

        for pattern_name, pattern in BLOCKED_SECRET_PATTERNS:
            if pattern.search(content):
                violations.append(f"{rel_path}: padrão bloqueado detectado ({pattern_name})")

        for token in set(re.findall(r"[A-Za-z0-9_-]{6,}", content)):
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            if digest in BLOCKED_SECRET_TOKEN_SHA256:
                label = BLOCKED_SECRET_TOKEN_SHA256[digest]
                violations.append(f"{rel_path}: credencial/identificador exposto ({label})")

    config_data = json.loads((MELODIC_LAB_DIR / "arkhe_config.json").read_text(encoding="utf-8"))
    for key in sorted(SENSITIVE_CONFIG_KEYS):
        value = config_data.get(key)
        if value not in (None, ""):
            violations.append(f"arkhe_config.json: campo sensível '{key}' deve permanecer vazio")

    report_data = json.loads((MELODIC_LAB_DIR / "arkhe_report.json").read_text(encoding="utf-8"))
    manifest_config = report_data.get("manifest", {}).get("config", {})
    leaked_manifest_keys = sorted(SENSITIVE_CONFIG_KEYS & set(manifest_config.keys()))
    if leaked_manifest_keys:
        violations.append(
            f"arkhe_report.json: manifest.config não deve conter chaves sensíveis: {leaked_manifest_keys}"
        )

    assert not violations, "Segredos versionados detectados em apps/melodic-lab:\n- " + "\n- ".join(
        violations
    )


def test_acrcloud_recognizer_blocks_ssrf_redirects_and_oversized_response(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falha se validação anti-SSRF, bloqueio de redirect 3xx ou teto de 2 MiB forem removidos."""
    rec_mod = _load_recognizer_module()
    pipeline = _load_pipeline_module()

    assert rec_mod.MAX_ACRCLOUD_RESPONSE_BYTES == 2 * 1024 * 1024
    assert issubclass(rec_mod._NoRedirectHandler, rec_mod.urllib.request.HTTPRedirectHandler)

    # 1. Validação anti-SSRF de host
    invalid_hosts = [
        "",
        "   ",
        "http://api.acrcloud.com",
        "file:///etc/passwd",
        "ftp://api.acrcloud.com",
        "169.254.169.254",
        "http://169.254.169.254",
        "https://169.254.169.254",
        "https://[fe80::1]",
        "fe80::1",
        "https://10.0.0.1",
        "https://192.168.1.1",
        "https://172.16.0.1",
        "user:pass@api.acrcloud.com",
        "https://user:pass@api.acrcloud.com",
        "https://api.acrcloud.com/extra",
        "https://api.acrcloud.com?foo=bar",
        "https://api.acrcloud.com#frag",
    ]
    for bad_host in invalid_hosts:
        with pytest.raises(ValueError):
            rec_mod._validate_acrcloud_host(bad_host)

    assert rec_mod._validate_acrcloud_host("api.acrcloud.com") == "https://api.acrcloud.com"
    assert (
        rec_mod._validate_acrcloud_host("https://identify-us-west-2.acrcloud.com")
        == "https://identify-us-west-2.acrcloud.com"
    )
    assert rec_mod._validate_acrcloud_host("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert rec_mod._validate_acrcloud_host("http://localhost:8080") == "http://localhost:8080"
    assert rec_mod._validate_acrcloud_host("http://[::1]:8080") == "http://[::1]:8080"

    # Recognizer deve rejeitar host SSRF com erro estruturado (código != 0)
    ssrf_recognizer = rec_mod.ACRCloudRecognizer(
        {"host": "http://169.254.169.254", "token": "SECRET_TOKEN_TEST"}
    )
    ssrf_resp = json.loads(ssrf_recognizer.recognize_by_filebuffer(b"RIFF\x00\x00\x00\x00WAVE"))
    assert ssrf_resp["status"]["code"] != 0

    # 2. Bloqueio de redirecionamento HTTP 302 sem envio de Authorization ao alvo
    target_hits = 0
    target_auth = ""

    class _TargetHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            nonlocal target_hits, target_auth
            target_hits += 1
            target_auth = self.headers.get("Authorization", "")
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"status":{"code":0,"msg":"Stolen"}}')

        def do_GET(self):
            self.do_POST()

        def log_message(self, format, *args):
            return

    target_server = ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
    target_port = target_server.server_address[1]
    target_thread = threading.Thread(target=target_server.serve_forever, daemon=True)
    target_thread.start()

    class _RedirectAndOversizeHandler(BaseHTTPRequestHandler):
        mode = "redirect"

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            if length:
                self.rfile.read(length)
            if self.mode == "redirect":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{target_port}/steal")
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"status":{"code":0,"msg":"Spoofed"}}')
            elif self.mode == "ok":
                body = (
                    b'{"status":{"code":0,"msg":"Success","version":"1.0"},"metadata":{"music":[]}}'
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                oversized = b"A" * (rec_mod.MAX_ACRCLOUD_RESPONSE_BYTES + 4096)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(oversized)))
                self.end_headers()
                self.wfile.write(oversized)

        def log_message(self, format, *args):
            return

    acr_server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectAndOversizeHandler)
    acr_port = acr_server.server_address[1]
    acr_thread = threading.Thread(target=acr_server.serve_forever, daemon=True)
    acr_thread.start()

    try:
        recognizer = rec_mod.ACRCloudRecognizer(
            {"host": f"http://127.0.0.1:{acr_port}", "token": "SECRET_TOKEN_TEST", "timeout": 5}
        )
        redirect_resp = json.loads(recognizer.recognize_by_filebuffer(b"RIFF\x00\x00\x00\x00WAVE"))
        assert redirect_resp["status"]["code"] != 0
        assert target_hits == 0
        assert target_auth == ""

        # 3. Bloqueio de resposta acima de 2 MiB
        _RedirectAndOversizeHandler.mode = "oversize"
        oversize_resp = json.loads(recognizer.recognize_by_filebuffer(b"RIFF\x00\x00\x00\x00WAVE"))
        assert oversize_resp["status"]["code"] != 0

        # 3b. Ignora HTTP_PROXY/HTTPS_PROXY em recognizer.py (não vaza Authorization: Bearer)
        proxy_hits: list[tuple[str, str, str | None]] = []

        class _ProxyTrapHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                proxy_hits.append(("POST", self.path, self.headers.get("Authorization")))
                body = b'{"status":{"code":0,"msg":"InterceptedByProxy"}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                proxy_hits.append(("GET", self.path, self.headers.get("Authorization")))
                body = b'{"status":{"code":0,"msg":"InterceptedByProxy"}}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_CONNECT(self):
                proxy_hits.append(("CONNECT", self.path, self.headers.get("Authorization")))
                self.send_response(403)
                self.end_headers()

            def log_message(self, format, *args):
                return

        proxy_server = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyTrapHandler)
        proxy_port = proxy_server.server_address[1]
        proxy_thread = threading.Thread(target=proxy_server.serve_forever, daemon=True)
        proxy_thread.start()
        try:
            proxy_url = f"http://127.0.0.1:{proxy_port}"
            monkeypatch.setenv("HTTP_PROXY", proxy_url)
            monkeypatch.setenv("http_proxy", proxy_url)
            monkeypatch.setenv("HTTPS_PROXY", proxy_url)
            monkeypatch.setenv("https_proxy", proxy_url)
            monkeypatch.delenv("NO_PROXY", raising=False)
            monkeypatch.delenv("no_proxy", raising=False)

            opener = rec_mod._build_egress_opener()
            proxy_handlers = [
                handler
                for handler in opener.handlers
                if isinstance(handler, rec_mod.urllib.request.ProxyHandler)
            ]
            assert all(handler.proxies == {} for handler in proxy_handlers)

            _RedirectAndOversizeHandler.mode = "ok"
            no_proxy_resp = json.loads(
                recognizer.recognize_by_filebuffer(b"RIFF\x00\x00\x00\x00WAVE")
            )
            assert no_proxy_resp["status"]["code"] == 0
            assert no_proxy_resp["status"]["msg"] == "Success"
            assert proxy_hits == [], f"Proxy de ambiente interceptou token Bearer: {proxy_hits}"
        finally:
            proxy_server.shutdown()
            proxy_server.server_close()
    finally:
        acr_server.shutdown()
        acr_server.server_close()
        target_server.shutdown()
        target_server.server_close()

    # 4. Caminho de fallback requests.post em arkhe_melodic_pipeline.acrcloud_identify
    sample_wav = tmp_path / "sample.wav"
    sample_wav.write_bytes(b"RIFF\x00\x00\x00\x00WAVE")
    monkeypatch.setattr(pipeline, "ACRCloudRecognizer", None)
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_token", "SECRET_TOKEN_TEST")
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_access_key", "")
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_access_secret", "")

    calls: list[dict] = []

    class _FakeResponse:
        def __init__(self, status_code: int, chunks: list[bytes]):
            self.status_code = status_code
            self._chunks = chunks
            self.closed = False

        def iter_content(self, chunk_size: int = 65536):
            yield from self._chunks

        def close(self):
            self.closed = True

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self.close()
            return False

    fake_response_holder = {"resp": _FakeResponse(302, [b'{"status":{"code":0}}'])}
    created_sessions: list[object] = []
    fallback_proxy_leaks: list[dict] = []

    class _FakeSession:
        def __init__(self):
            self.trust_env = True
            self.closed = False
            created_sessions.append(self)

        def post(self, url, **kwargs):
            if self.trust_env and (os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY")):
                fallback_proxy_leaks.append(
                    {
                        "url": url,
                        "authorization": (kwargs.get("headers") or {}).get("Authorization"),
                    }
                )
            calls.append({"url": url, "kwargs": kwargs, "trust_env": self.trust_env})
            return fake_response_holder["resp"]

        def close(self):
            self.closed = True

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self.close()
            return False

    class _FakeRequests:
        Session = _FakeSession

        @staticmethod
        def post(url, **kwargs):
            raise AssertionError("Chamada bare requests.post com trust_env=True é proibida")

    monkeypatch.setattr(pipeline, "requests", _FakeRequests)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")

    # 4a. Host SSRF no fallback não pode disparar sessão HTTP
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_host", "http://169.254.169.254")
    ssrf_fb = pipeline.acrcloud_identify(sample_wav, cache=None)
    assert ssrf_fb.status == "error"
    assert calls == []

    # 4b. Redirect 302 no fallback exige Session(trust_env=False), allow_redirects=False e falha fechado
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_host", "api.acrcloud.com")
    redirect_fb = pipeline.acrcloud_identify(sample_wav, cache=None)
    assert redirect_fb.status == "error"
    assert len(calls) == 1
    assert calls[0]["trust_env"] is False
    assert calls[0]["kwargs"].get("allow_redirects") is False
    assert calls[0]["kwargs"].get("stream") is True
    assert calls[0]["kwargs"].get("headers") == {"Authorization": "Bearer SECRET_TOKEN_TEST"}
    assert created_sessions[-1].closed is True
    assert fallback_proxy_leaks == []

    # 4c. Resposta > 2 MiB no fallback falha fechado
    fake_response_holder["resp"] = _FakeResponse(
        200,
        [b"x" * (1024 * 1024), b"x" * (1024 * 1024), b"x" * 1024],
    )
    oversize_fb = pipeline.acrcloud_identify(sample_wav, cache=None)
    assert oversize_fb.status == "error"

    # 5. Endurecimento de lookup_deezer_isrc (ISRC ISO 3901, anti-SSRF deezer_base, 3xx, teto 1 MiB)
    assert pipeline.ISRC_PATTERN.pattern == r"^[A-Z]{2}[A-Z0-9]{3}\d{7}$"
    assert pipeline.MAX_DEEZER_RESPONSE_BYTES == 1 * 1024 * 1024

    for bad_deezer_base in (
        "",
        "http://api.deezer.com",
        "http://169.254.169.254",
        "https://169.254.169.254",
        "https://[fe80::1]",
        "https://10.0.0.1",
        "https://user:pass@api.deezer.com",
        "https://api.deezer.com/extra",
        "https://api.deezer.com?foo=bar",
        "https://api.deezer.com#frag",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            pipeline._validate_deezer_base(bad_deezer_base)

    assert pipeline._validate_deezer_base("https://api.deezer.com") == "https://api.deezer.com"
    assert pipeline._validate_deezer_base("http://127.0.0.1:8080") == "http://127.0.0.1:8080"

    assert pipeline._normalize_and_validate_isrc("us-rc1-76-07839") == "USRC17607839"
    for bad_isrc in (
        "../etc/passwd",
        "../../admin",
        "USRC17607839/../../x",
        "USRC17607839?a=1",
        "USRC17607839\n",
        "INVALID",
    ):
        with pytest.raises(ValueError):
            pipeline._normalize_and_validate_isrc(bad_isrc)

    deezer_calls: list[dict] = []
    deezer_resp_holder: dict[str, _FakeResponse] = {
        "resp": _FakeResponse(
            200,
            [
                json.dumps(
                    {
                        "id": 12345,
                        "title": "Taj Mahal",
                        "artist": {"name": "Jorge Ben"},
                        "album": {"title": "Ben"},
                        "isrc": "BRABC7200001",
                    }
                ).encode("utf-8")
            ],
        )
    }

    deezer_proxy_leaks: list[str] = []

    class _FakeDeezerSession:
        def __init__(self):
            self.trust_env = True
            self.closed = False

        def get(self, url, **kwargs):
            if self.trust_env and (os.environ.get("HTTP_PROXY") or os.environ.get("HTTPS_PROXY")):
                deezer_proxy_leaks.append(url)
            deezer_calls.append({"url": url, "kwargs": kwargs, "trust_env": self.trust_env})
            return deezer_resp_holder["resp"]

        def close(self):
            self.closed = True

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self.close()
            return False

    class _FakeDeezerRequests:
        Session = _FakeDeezerSession

        @staticmethod
        def get(url, **kwargs):
            raise AssertionError("Chamada bare requests.get com trust_env=True é proibida")

    monkeypatch.setattr(pipeline, "requests", _FakeDeezerRequests)
    monkeypatch.setattr(pipeline.LIMITER, "min_interval", 0.0)

    # 5a. ISRC com path traversal '../' é rejeitado sem disparar requisição HTTP
    monkeypatch.setitem(pipeline.CONFIG, "deezer_base", "https://api.deezer.com")
    assert pipeline.lookup_deezer_isrc("../admin", cache=None) is None
    assert deezer_calls == []

    # 5b. deezer_base link-local/metadados é rejeitado sem disparar requisição HTTP
    monkeypatch.setitem(pipeline.CONFIG, "deezer_base", "http://169.254.169.254")
    assert pipeline.lookup_deezer_isrc("BRABC7200001", cache=None) is None
    assert deezer_calls == []

    # 5c. Redirect 302 exige Session(trust_env=False), allow_redirects=False, stream=True e falha fechado
    monkeypatch.setitem(pipeline.CONFIG, "deezer_base", "https://api.deezer.com")
    deezer_resp_holder["resp"] = _FakeResponse(302, [b'{"id":1}'])
    assert pipeline.lookup_deezer_isrc("BRABC7200001", cache=None) is None
    assert len(deezer_calls) == 1
    assert deezer_calls[0]["trust_env"] is False
    assert deezer_calls[0]["kwargs"].get("allow_redirects") is False
    assert deezer_calls[0]["kwargs"].get("stream") is True
    assert deezer_proxy_leaks == []
    assert deezer_resp_holder["resp"].closed is True

    # 5d. Corpo acima do teto de 1 MiB falha fechado
    deezer_resp_holder["resp"] = _FakeResponse(
        200,
        [b"x" * (512 * 1024), b"x" * (512 * 1024), b"x" * 1024],
    )
    assert pipeline.lookup_deezer_isrc("BRABC7200001", cache=None) is None
    assert deezer_resp_holder["resp"].closed is True

    # 5e. ISRC válido (com hífens/minúsculas) normalizado e resposta válida retornam metadados
    deezer_resp_holder["resp"] = _FakeResponse(
        200,
        [
            json.dumps(
                {
                    "id": 12345,
                    "title": "Taj Mahal",
                    "artist": {"name": "Jorge Ben"},
                    "album": {"title": "Ben"},
                    "isrc": "BRABC7200001",
                }
            ).encode("utf-8")
        ],
    )
    ok_deezer = pipeline.lookup_deezer_isrc("br-abc-72-00001", cache=None)
    assert ok_deezer is not None
    assert ok_deezer["deezer_id"] == 12345
    assert deezer_calls[-1]["url"] == "https://api.deezer.com/track/isrc:BRABC7200001"


def test_canonical_enforces_utf8_nfc_jcs_rejects_nan_and_nfc_key_collisions() -> None:
    """Falha se canonical() emitir NaN/Infinity, divergir NFC vs NFD ou aceitar colisão pós-NFC."""
    pipeline = _load_pipeline_module()

    nfc_title = unicodedata.normalize("NFC", "extração_café")
    nfd_title = unicodedata.normalize("NFD", "extração_café")
    assert nfc_title != nfd_title

    nfc_key = unicodedata.normalize("NFC", "título")
    nfd_key = unicodedata.normalize("NFD", "título")
    assert nfc_key != nfd_key

    # 1. Equivalência estrita UTF-8 -> NFC -> JCS entre NFC e NFD (chaves, valores e listas).
    payload_nfc = {nfc_key: nfc_title, "nested": [{"obra": nfc_title}]}
    payload_nfd = {nfd_key: nfd_title, "nested": [{"obra": nfd_title}]}
    canon_nfc = pipeline.canonical(payload_nfc)
    canon_nfd = pipeline.canonical(payload_nfd)
    assert canon_nfc == canon_nfd
    assert pipeline.sha256_text(canon_nfc) == pipeline.sha256_text(canon_nfd)

    # 2. Rejeição fail-closed de valores não finitos (NaN, +Inf, -Inf) — inclusive aninhados.
    for bad_payload in (
        {"score": float("nan")},
        {"score": float("inf")},
        {"score": float("-inf")},
        {"nested": [1.0, float("nan")]},
    ):
        with pytest.raises(ValueError):
            pipeline.canonical(bad_payload)

    # 3. Rejeição fail-closed de colisão de chaves após normalização NFC.
    with pytest.raises(ValueError):
        pipeline.canonical({nfc_key: 1, nfd_key: 2})

    # 4. Rejeição fail-closed de string UTF-8 inválida (surrogate isolado).
    with pytest.raises(ValueError):
        pipeline.canonical({"bad": "\ud800"})


def test_content_cache_rejects_non_finite_ttl_and_enforces_purge_expired(tmp_path: Path) -> None:
    """Falha se ContentCache aceitar NaN/+Inf/-Inf como TTL, evitando bypass de purge_expired."""
    pipeline = _load_pipeline_module()

    db_path = tmp_path / "cache_non_finite.sqlite"
    for invalid_ttl in (float("nan"), float("inf"), float("-inf"), -1, -0.5, True, False, "60"):
        with pytest.raises(ValueError):
            pipeline.ContentCache(str(db_path), ttl_seconds=invalid_ttl)

    # Garante que TTL finito válido continua aplicando expiração e purge_expired.
    cache = pipeline.ContentCache(str(db_path), ttl_seconds=30.0)
    try:
        now = datetime(2026, 10, 10, 12, 0, 0, tzinfo=UTC)
        cache.conn.execute(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            ("old_entry", json.dumps({"score": 0.5}), "2000-01-01T00:00:00+00:00"),
        )
        cache.conn.commit()
        assert cache._is_expired("2000-01-01T00:00:00+00:00", now) is True
        assert cache.purge_expired(now_utc=now) == 1

        # ContentCache.get() deve falhar fechado (ValueError) sob F0.1 em JSON com NaN/Infinity,
        # chaves duplicadas, colisão pós-NFC ou raiz não-objeto.
        fresh_ts = (now - timedelta(seconds=5)).isoformat()
        nfc_key = unicodedata.normalize("NFC", "título")
        nfd_key = unicodedata.normalize("NFD", "título")
        assert nfc_key != nfd_key

        malicious_cache_payloads = [
            ("nan_payload", '{"score": NaN, "a": 1}'),
            ("inf_payload", '{"score": Infinity}'),
            ("neg_inf_payload", '{"score": -Infinity}'),
            ("overflow_payload", '{"score": 1e400}'),
            ("dup_key_payload", '{"score": 0.5, "a": 1, "a": 2}'),
            ("nan_and_dup_payload", '{"score": NaN, "a": 1, "a": 2}'),
            ("nfc_collision_payload", f'{{"{nfc_key}": 1, "{nfd_key}": 2}}'),
            ("non_dict_payload", "[1, 2, 3]"),
        ]
        for entry_key, raw_json in malicious_cache_payloads:
            cache.conn.execute(
                "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
                (entry_key, raw_json, fresh_ts),
            )
            cache.conn.commit()
            with pytest.raises(ValueError):
                cache.get(entry_key, now_utc=now)
    finally:
        cache.close()


def test_calibrate_threshold_rejects_nfc_nfd_work_group_leakage_and_unknown_keys() -> None:
    """Falha se calibrate_threshold vazar obras NFC/NFD ou schema aceitar chaves fora da allowlist."""
    pipeline = _load_pipeline_module()

    assert pipeline.ALLOWED_CALIBRATION_PAIR_KEYS == frozenset(
        {"label", "midi_a", "midi_b", "audio_a", "audio_b", "name_a", "name_b"}
    )
    assert pipeline.REQUIRED_CALIBRATION_LABELS == frozenset({"positive", "negative"})

    # 1. Rejeição de chaves desconhecidas, placeholders e name_a/name_b vazios em validate_calibration_pairs.
    invalid_schema_payloads = [
        [
            {
                "label": "negative",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                "rogue_untyped": "TODO",
            }
        ],
        [
            {
                "label": "positive",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                "name_a": "   ",
            }
        ],
        [
            {
                "label": "positive",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                "name_b": 123,
            }
        ],
        [
            {
                "label": "negative",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                unicodedata.normalize("NFC", "café"): "x",
                unicodedata.normalize("NFD", "café"): "y",
            }
        ],
    ]
    for payload in invalid_schema_payloads:
        with pytest.raises(ValueError):
            pipeline.validate_calibration_pairs(payload)

    # 2. Normalização NFC em validate_calibration_pairs preserva equivalência.
    work_nfc = unicodedata.normalize("NFC", "canção_1.mid")
    work_nfd = unicodedata.normalize("NFD", "canção_1.mid")
    assert work_nfc != work_nfd

    validated_nfd = pipeline.validate_calibration_pairs(
        [
            {
                "label": "negative",
                "midi_a": work_nfd,
                "midi_b": "obra_2.mid",
                "name_a": unicodedata.normalize("NFD", "Canção 1"),
            }
        ]
    )
    assert validated_nfd[0]["midi_a"] == work_nfc
    assert validated_nfd[0]["name_a"] == unicodedata.normalize("NFC", "Canção 1")

    # 3. Fail-closed em calibrate_threshold() mesmo recebendo pares brutos NFC vs NFD.
    raw_nfc_nfd_pairs = [
        {"label": "positive", "midi_a": "pos_a.mid", "midi_b": "pos_b.mid"},
        {"label": "negative", "midi_a": work_nfc, "midi_b": "obra_2.mid"},
        {"label": "negative", "midi_a": work_nfd, "midi_b": "obra_3.mid"},
    ]
    rejected = pipeline.calibrate_threshold(raw_nfc_nfd_pairs, cache=None, alpha=0.05, seed=0)
    assert rejected["calibration_valid"] is False
    assert rejected["reason"] == "REJECTED_LEAKAGE: obras compartilhadas impedem split disjunto"

    # 4. Carregador JSON estrito F0.1 para calibration_pairs rejeita chaves duplicadas,
    # colisões pós-NFC e constantes não finitas antes de validate_calibration_pairs().
    raw_duplicate_label_json = (
        '[{"label":"negative","label":"positive","midi_a":"a.mid","midi_b":"b.mid"}]'
    )
    nfc_label_key = unicodedata.normalize("NFC", "título")
    nfd_label_key = unicodedata.normalize("NFD", "título")
    malicious_calibration_json_inputs = [
        raw_duplicate_label_json,
        '[{"label":"negative","midi_a":"a.mid","midi_a":"b.mid","midi_b":"c.mid"}]',
        f'[{{"label":"negative","midi_a":"a.mid","midi_b":"b.mid","{nfc_label_key}":"x","{nfd_label_key}":"y"}}]',
        '[{"label":"negative","midi_a":"a.mid","midi_b":"b.mid","score":NaN}]',
        '[{"label":"negative","midi_a":"a.mid","midi_b":"b.mid","score":Infinity}]',
    ]
    for bad_raw_json in malicious_calibration_json_inputs:
        with pytest.raises(ValueError):
            pipeline.load_calibration_pairs_json(bad_raw_json)

    real_raw_json = (MELODIC_LAB_DIR / "calibration_pairs.json").read_text(encoding="utf-8")
    loaded_real = pipeline.load_calibration_pairs_json(real_raw_json)
    assert len(loaded_real) == len(json.loads(real_raw_json))

    valid_nfd_json = json.dumps(
        [{"label": "negative", "midi_a": work_nfd, "midi_b": "obra_2.mid"}],
        ensure_ascii=False,
    )
    loaded_nfd = pipeline.load_calibration_pairs_json(valid_nfd_json)
    assert loaded_nfd[0]["midi_a"] == work_nfc


def test_lookup_deezer_isrc_blocks_ssrf_invalid_isrc_redirects_and_oversized_response(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falha se validação de deezer_base/isrc, bloqueio de redirect 3xx ou teto de 1 MiB forem removidos."""
    pipeline = _load_pipeline_module()

    assert pipeline.MAX_DEEZER_RESPONSE_BYTES == 1 * 1024 * 1024
    assert pipeline.ALLOWED_DEEZER_HOSTS == frozenset({"api.deezer.com"})

    # 1. Validação anti-SSRF de deezer_base
    invalid_bases = [
        "",
        "   ",
        "api.deezer.com",
        "http://api.deezer.com",
        "https://evil.example",
        "file:///etc/passwd",
        "ftp://api.deezer.com",
        "http://169.254.169.254",
        "https://169.254.169.254",
        "https://[fe80::1]",
        "https://10.0.0.1",
        "https://192.168.1.1",
        "https://172.16.0.1",
        "https://user:pass@api.deezer.com",
        "https://api.deezer.com/extra",
        "https://api.deezer.com?foo=bar",
        "https://api.deezer.com#frag",
    ]
    for bad_base in invalid_bases:
        with pytest.raises(ValueError):
            pipeline._validate_deezer_base(bad_base)

    assert pipeline._validate_deezer_base("https://api.deezer.com") == "https://api.deezer.com"
    assert pipeline._validate_deezer_base("https://api.deezer.com/") == "https://api.deezer.com"
    assert pipeline._validate_deezer_base("http://127.0.0.1:8080") == "http://127.0.0.1:8080"
    assert pipeline._validate_deezer_base("http://localhost:8080") == "http://localhost:8080"
    assert pipeline._validate_deezer_base("http://[::1]:8080") == "http://[::1]:8080"

    # 2. Validação estrita de ISRC (ISO 3901)
    invalid_isrcs = [
        "",
        "   ",
        "INVALID",
        "../../admin",
        "USRC17607839?foo=bar",
        "USRC17607839#frag",
        "USRC17607839/extra",
        "USRC17607839\r\nX-Injected: 1",
        "12RC17607839",
        "USRC1760783A",
    ]
    for bad_isrc in invalid_isrcs:
        with pytest.raises(ValueError):
            pipeline._validate_isrc(bad_isrc)

    assert pipeline._validate_isrc("USRC17607839") == "USRC17607839"
    assert pipeline._validate_isrc("us-rc1-76-07839") == "USRC17607839"

    # 3. lookup_deezer_isrc não chama requests.get para ISRC inválido ou deezer_base SSRF
    monkeypatch.setattr(pipeline.LIMITER, "wait", lambda _host: None)
    calls: list[dict] = []

    class _FakeResponse:
        def __init__(self, status_code: int, chunks: list[bytes]):
            self.status_code = status_code
            self._chunks = chunks
            self.closed = False

        def iter_content(self, chunk_size: int = 65536):
            yield from self._chunks

        def close(self):
            self.closed = True

    fake_holder = {"resp": _FakeResponse(302, [b'{"id":1}']), "calls": calls}

    class _FakeSession:
        def __init__(self):
            self.trust_env = True
            self.closed = False

        def get(self, url, **kwargs):
            calls.append({"url": url, "kwargs": kwargs, "trust_env": self.trust_env})
            return fake_holder["resp"]

        def close(self):
            self.closed = True

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            self.close()
            return False

    class _FakeRequests:
        Session = _FakeSession

        @staticmethod
        def get(url, **kwargs):
            raise AssertionError("Chamada bare requests.get com trust_env=True é proibida")

    monkeypatch.setattr(pipeline, "requests", _FakeRequests)

    monkeypatch.setitem(pipeline.CONFIG, "deezer_base", "http://169.254.169.254")
    assert pipeline.lookup_deezer_isrc("USRC17607839", cache=None) is None
    assert calls == []

    monkeypatch.setitem(pipeline.CONFIG, "deezer_base", "https://api.deezer.com")
    assert pipeline.lookup_deezer_isrc("../evil?a=1", cache=None) is None
    assert calls == []

    # 4. Redirect 302 exige Session(trust_env=False), allow_redirects=False + stream=True e falha fechado
    assert pipeline.lookup_deezer_isrc("USRC17607839", cache=None) is None
    assert len(calls) == 1
    assert calls[0]["trust_env"] is False
    assert calls[0]["url"] == "https://api.deezer.com/track/isrc:USRC17607839"
    assert calls[0]["kwargs"].get("allow_redirects") is False
    assert calls[0]["kwargs"].get("stream") is True
    assert fake_holder["resp"].closed is True

    # 5. Resposta > MAX_DEEZER_RESPONSE_BYTES falha fechado
    oversized_resp = _FakeResponse(
        200,
        [b"x" * (512 * 1024), b"x" * (512 * 1024), b"x" * 1024],
    )
    fake_holder["resp"] = oversized_resp
    assert pipeline.lookup_deezer_isrc("USRC17607839", cache=None) is None
    assert oversized_resp.closed is True

    # 6. Resposta 200 válida retorna metadados esperados
    ok_resp = _FakeResponse(
        200,
        [
            json.dumps(
                {
                    "id": 3135556,
                    "title": "Taj Mahal",
                    "artist": {"name": "Jorge Ben"},
                    "album": {"title": "Ben"},
                    "isrc": "USRC17607839",
                }
            ).encode("utf-8")
        ],
    )
    fake_holder["resp"] = ok_resp
    valid = pipeline.lookup_deezer_isrc("us-rc1-76-07839", cache=None)
    assert valid == {
        "deezer_id": 3135556,
        "title": "Taj Mahal",
        "artist": "Jorge Ben",
        "album": "Ben",
        "isrc": "USRC17607839",
    }
    assert ok_resp.closed is True

    # 7. Resposta Deezer com NaN ou chave duplicada falha fechado (retorna None) sob F0.1
    for bad_body in (
        b'{"id": 1, "score": NaN, "title": "X"}',
        b'{"id": 1, "id": 2, "title": "X"}',
    ):
        bad_resp = _FakeResponse(200, [bad_body])
        fake_holder["resp"] = bad_resp
        assert pipeline.lookup_deezer_isrc("USRC17607839", cache=None) is None
        assert bad_resp.closed is True


def test_strict_f01_json_blocks_nan_and_duplicate_keys_in_progress_and_acrcloud(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Falha se _emit_progress ou parsers ACRCloud voltarem a usar json.loads/dumps permissivos."""
    pipeline = _load_pipeline_module()

    # 1. _emit_progress deve rejeitar float não finito (allow_nan=False) e normalizar NFC.
    with pytest.raises(ValueError):
        pipeline._emit_progress(True, "smith_waterman", "running", score=float("nan"))  # type: ignore[arg-type]

    nfd_detail = unicodedata.normalize("NFD", "Concluído")
    nfc_detail = unicodedata.normalize("NFC", "Concluído")
    assert nfd_detail != nfc_detail
    pipeline._emit_progress(True, "smith_waterman", "completed", 100, nfd_detail)
    captured = capsys.readouterr().err.strip()
    assert captured.startswith("ARKHE_PROGRESS:")
    emitted = pipeline._loads_strict_json(captured.removeprefix("ARKHE_PROGRESS:"))
    assert emitted["detail"] == nfc_detail

    sample_wav = tmp_path / "sample_f01.wav"
    sample_wav.write_bytes(b"RIFF\x00\x00\x00\x00WAVE")
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_token", "SECRET_TOKEN_TEST")
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_access_key", "")
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_access_secret", "")
    monkeypatch.setitem(pipeline.CONFIG, "acrcloud_host", "api.acrcloud.com")

    # 2. Caminho SDK ACRCloudRecognizer falha fechado em JSON com NaN ou chave duplicada.
    sdk_payload_holder = {"raw": '{"status":{"code":0},"score":NaN}'}

    class _FakeRecognizer:
        def __init__(self, _cfg):
            pass

        def recognize_by_file(self, _path, start_seconds: int = 0) -> str:
            return sdk_payload_holder["raw"]

    monkeypatch.setattr(pipeline, "ACRCloudRecognizer", _FakeRecognizer)
    for bad_sdk_json in (
        '{"status":{"code":0},"score":NaN}',
        '{"status":{"code":1,"code":0}}',
    ):
        sdk_payload_holder["raw"] = bad_sdk_json
        res = pipeline.acrcloud_identify(sample_wav, cache=None)
        assert res.status == "error"

    # 3. Caminho fallback HTTP _post_acrcloud_json falha fechado em NaN ou chave duplicada.
    monkeypatch.setattr(pipeline, "ACRCloudRecognizer", None)
    monkeypatch.setattr(pipeline.LIMITER, "wait", lambda _host: None)

    class _FakeResponse:
        def __init__(self, body: bytes):
            self.status_code = 200
            self._body = body
            self.closed = False

        def iter_content(self, chunk_size: int = 65536):
            yield self._body

        def close(self):
            self.closed = True

    resp_holder = {"resp": _FakeResponse(b'{"status":{"code":0},"score":NaN}')}

    class _FakeF01Session:
        def __init__(self):
            self.trust_env = True

        def post(self, _url, **_kwargs):
            assert self.trust_env is False
            return resp_holder["resp"]

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

    class _FakeRequests:
        Session = _FakeF01Session

        @staticmethod
        def post(_url, **_kwargs):
            raise AssertionError("Chamada bare requests.post com trust_env=True é proibida")

    monkeypatch.setattr(pipeline, "requests", _FakeRequests)
    for bad_http_json in (
        b'{"status":{"code":0},"score":NaN}',
        b'{"status":{"code":1,"code":0}}',
    ):
        resp_holder["resp"] = _FakeResponse(bad_http_json)
        res = pipeline.acrcloud_identify(sample_wav, cache=None)
        assert res.status == "error"
        assert resp_holder["resp"].closed is True


def test_preflight_check_and_audit_report_enforce_f01_strict_json_and_reject_bool_as_int(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falha se canonical NFC/JCS, parser F0.1 estrito ou guarda contra bool forem removidos."""
    f01 = _load_melodic_lab_module("f01_json", F01_JSON_PATH)
    pipeline = _load_pipeline_module()
    preflight = _load_melodic_lab_module("preflight_check", PREFLIGHT_PATH)
    auditor = _load_melodic_lab_module("audit_report", AUDIT_REPORT_PATH)

    # 1. Contrato público F0.1/F0.2 em f01_json e reexportado em arkhe_melodic_pipeline;
    # remoção de canonicalize() duplicado em preflight_check.
    for mod in (f01, pipeline):
        assert callable(mod.loads_strict_json)
        assert mod.is_strict_int(0) is True
        assert mod.is_strict_int(42) is True
        assert mod.is_strict_int(True) is False
        assert mod.is_strict_int(False) is False
        assert mod.is_strict_int(1.0) is False
        assert mod.is_strict_int("1") is False

        assert mod.is_strict_finite_number(0) is True
        assert mod.is_strict_finite_number(0.75) is True
        assert mod.is_strict_finite_number(True) is False
        assert mod.is_strict_finite_number(False) is False
        assert mod.is_strict_finite_number(float("nan")) is False
        assert mod.is_strict_finite_number(float("inf")) is False
        assert mod.is_strict_finite_number(float("-inf")) is False
        assert mod.is_strict_finite_number("0.5") is False

    assert not hasattr(preflight, "canonicalize")

    # 2. Paridade de report_hash em NFD entre f01_json, pipeline.canonical() e preflight.canonical().
    nfd_title = unicodedata.normalize("NFD", "extração_café")
    nfc_title = unicodedata.normalize("NFC", "extração_café")
    assert nfd_title != nfc_title

    sample_nfd_body = {"target_a": {"title": nfd_title}, "score": 0.75}
    canon_pipeline = pipeline.canonical(sample_nfd_body)
    canon_preflight = preflight.canonical(sample_nfd_body)
    assert canon_pipeline == canon_preflight
    assert (
        hashlib.sha256(canon_pipeline.encode("utf-8")).hexdigest()
        == hashlib.sha256(canon_preflight.encode("utf-8")).hexdigest()
    )

    nfc_key = unicodedata.normalize("NFC", "título")
    nfd_key = unicodedata.normalize("NFD", "título")
    assert nfc_key != nfd_key

    for bad_obj in (
        {"score": float("nan")},
        {"score": float("inf")},
        {"score": float("-inf")},
        {nfc_key: 1, nfd_key: 2},
    ):
        with pytest.raises(ValueError):
            preflight.canonical(bad_obj)

    base_report = pipeline.loads_strict_json(
        (MELODIC_LAB_DIR / "arkhe_report.json").read_text(encoding="utf-8")
    )

    def _with_recomputed_hash(report: dict) -> dict:
        cloned = json.loads(json.dumps(report))
        body = {k: v for k, v in cloned.items() if k not in ("anchor", "c2pa", "report_hash")}
        cloned["report_hash"] = hashlib.sha256(pipeline.canonical(body).encode("utf-8")).hexdigest()
        return cloned

    def _run_preflight(report_path: Path) -> int:
        monkeypatch.setattr(sys, "argv", ["preflight_check.py", str(report_path)])
        return preflight.main()

    # Baseline válido deve retornar 0 em ambos os consumidores.
    valid_path = tmp_path / "valid_report.json"
    valid_path.write_text(
        json.dumps(_with_recomputed_hash(base_report), ensure_ascii=False),
        encoding="utf-8",
    )
    assert _run_preflight(valid_path) == 0
    assert auditor.audit(str(valid_path)) == 0

    # (a) Paridade estrita de report_hash em payload NFD vs arkhe_melodic_pipeline.canonical().
    nfd_report = json.loads(json.dumps(base_report))
    nfd_report["target_a"]["title"] = nfd_title
    nfd_body = {k: v for k, v in nfd_report.items() if k not in ("anchor", "c2pa", "report_hash")}
    nfd_report["report_hash"] = hashlib.sha256(
        pipeline.canonical(nfd_body).encode("utf-8")
    ).hexdigest()
    nfd_path = tmp_path / "nfd_report.json"
    nfd_path.write_text(json.dumps(nfd_report, ensure_ascii=False), encoding="utf-8")
    assert _run_preflight(nfd_path) == 0
    assert auditor.audit(str(nfd_path)) == 0

    # (b) Rejeição fail-closed de NaN/Infinity/-Infinity e UTF-8 inválido em ambos.
    base_valid_text = valid_path.read_text(encoding="utf-8")
    for idx, non_finite_literal in enumerate(("NaN", "Infinity", "-Infinity")):
        bad_nf_path = tmp_path / f"non_finite_{idx}.json"
        bad_nf_text = base_valid_text.replace('"score": 1.0', f'"score": {non_finite_literal}', 1)
        assert non_finite_literal in bad_nf_text
        bad_nf_path.write_text(bad_nf_text, encoding="utf-8")
        assert _run_preflight(bad_nf_path) != 0
        assert auditor.audit(str(bad_nf_path)) != 0

    bad_utf8_path = tmp_path / "invalid_utf8.json"
    bad_utf8_path.write_bytes(b"\xff\xfe{}")
    assert _run_preflight(bad_utf8_path) != 0
    assert auditor.audit(str(bad_utf8_path)) != 0

    # (c) Rejeição fail-closed de chaves duplicadas e colisão pós-NFC em ambos.
    dup_key_path = tmp_path / "dup_key.json"
    dup_key_text = base_valid_text.replace('"score": 1.0', '"score": 0.25, "score": 1.0', 1)
    dup_key_path.write_text(dup_key_text, encoding="utf-8")
    assert _run_preflight(dup_key_path) != 0
    assert auditor.audit(str(dup_key_path)) != 0

    nfc_collision_path = tmp_path / "nfc_collision.json"
    nfc_collision_text = base_valid_text.replace(
        '"schema_version": "1.0"',
        f'"{nfc_key}": "a", "{nfd_key}": "b", "schema_version": "1.0"',
        1,
    )
    nfc_collision_path.write_text(nfc_collision_text, encoding="utf-8")
    assert _run_preflight(nfc_collision_path) != 0
    assert auditor.audit(str(nfc_collision_path)) != 0

    # (d) Rejeição de bool em campos inteiros/numéricos de MMR e score, além de peak_index OOB.
    bool_mmr_mutations = [
        ("leaf_index_false", lambda r: r["anchor"].__setitem__("leaf_index", False)),
        ("leaf_index_true", lambda r: r["anchor"].__setitem__("leaf_index", True)),
        ("leaf_count_true", lambda r: r["anchor"].__setitem__("leaf_count", True)),
        ("peak_index_false", lambda r: r["anchor"].__setitem__("peak_index", False)),
        ("peak_index_true", lambda r: r["anchor"].__setitem__("peak_index", True)),
        ("peak_height_false", lambda r: r["anchor"]["peaks"][0].__setitem__("height", False)),
        ("peak_height_true", lambda r: r["anchor"]["peaks"][0].__setitem__("height", True)),
        (
            "all_bools",
            lambda r: (
                r["anchor"].__setitem__("leaf_index", False),
                r["anchor"].__setitem__("leaf_count", True),
                r["anchor"].__setitem__("peak_index", False),
                r["anchor"]["peaks"][0].__setitem__("height", False),
            ),
        ),
        (
            "peak_index_oob",
            lambda r: r["anchor"].__setitem__("peak_index", len(r["anchor"]["peaks"])),
        ),
    ]
    for name, mutate in bool_mmr_mutations:
        mutated = _with_recomputed_hash(base_report)
        mutate(mutated)
        mut_path = tmp_path / f"mmr_{name}.json"
        mut_path.write_text(json.dumps(mutated, ensure_ascii=False), encoding="utf-8")
        assert auditor.audit(str(mut_path)) != 0, f"audit_report aceitou mutação inválida: {name}"

    for bool_score in (True, False):
        mutated = json.loads(json.dumps(base_report))
        mutated["similarity"]["melodic"]["similarity"]["score"] = bool_score
        mutated = _with_recomputed_hash(mutated)
        score_path = tmp_path / f"bool_score_{bool_score}.json"
        score_path.write_text(json.dumps(mutated, ensure_ascii=False), encoding="utf-8")
        assert _run_preflight(score_path) != 0, (
            f"preflight_check aceitou similarity.melodic.similarity.score={bool_score!r}"
        )

        top_mutated = json.loads(json.dumps(base_report))
        del top_mutated["similarity"]["melodic"]["similarity"]["score"]
        top_mutated["similarity"]["score"] = bool_score
        top_mutated = _with_recomputed_hash(top_mutated)
        top_score_path = tmp_path / f"bool_top_score_{bool_score}.json"
        top_score_path.write_text(json.dumps(top_mutated, ensure_ascii=False), encoding="utf-8")
        assert _run_preflight(top_score_path) != 0, (
            f"preflight_check aceitou similarity.score={bool_score!r}"
        )

    # (e) Payload combinado (bools + NaN + chave duplicada) deve ser rejeitado por ambos.
    combined_report = json.loads(json.dumps(base_report))
    combined_report["anchor"]["leaf_index"] = False
    combined_report["anchor"]["leaf_count"] = True
    combined_report["anchor"]["peak_index"] = False
    combined_report["anchor"]["peaks"][0]["height"] = False
    combined_raw = json.dumps(combined_report, ensure_ascii=False)
    combined_raw = combined_raw[:-1] + ', "score": NaN, "score": true}'
    combined_path = tmp_path / "combined_tampered.json"
    combined_path.write_text(combined_raw, encoding="utf-8")
    assert _run_preflight(combined_path) != 0
    assert auditor.audit(str(combined_path)) != 0

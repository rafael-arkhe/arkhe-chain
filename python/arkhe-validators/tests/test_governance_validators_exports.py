"""Testes de exportação de pacote e resolução de biblioteca de `arkhe_validators`."""

from __future__ import annotations

import math
import statistics
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import arkhe_validators
from arkhe_validators import (
    cluster_client,
    governance_validators,
    likelihood_analysis,
    thermodynamics_simulator,
    toon_ledger,
)


def test_arkhe_validators_exports_governance_modules() -> None:
    for name in (
        "agi_validators",
        "cluster_client",
        "governance_validators",
        "likelihood_analysis",
        "thermodynamics_simulator",
        "toon_ledger",
    ):
        assert name in arkhe_validators.__all__
        assert hasattr(arkhe_validators, name)

    assert toon_ledger.governance_validators is governance_validators
    assert cluster_client.governance_validators is governance_validators
    assert likelihood_analysis.governance_validators is governance_validators
    assert hasattr(thermodynamics_simulator, "ThermodynamicsLedger")

    for symbol in (
        "Event",
        "Result",
        "Xorshift64Star",
        "analyze",
        "chi2_pvalue_1dof",
        "look_elsewhere_toy",
        "norm_ppf",
        "pdf_er",
        "pdf_nr",
    ):
        assert hasattr(likelihood_analysis, symbol)


def test_likelihood_norm_ppf_accuracy_clamps_and_symmetry() -> None:
    assert likelihood_analysis.norm_ppf(0.0) == -8.0
    assert likelihood_analysis.norm_ppf(-0.5) == -8.0
    assert likelihood_analysis.norm_ppf(1.0) == 8.0
    assert likelihood_analysis.norm_ppf(1.5) == 8.0
    assert likelihood_analysis.norm_ppf(0.5) == 0.0
    assert math.isnan(likelihood_analysis.norm_ppf(math.nan))

    nd = statistics.NormalDist()
    grid = (
        1e-12,
        1e-9,
        1e-6,
        0.001,
        0.01,
        0.02424,
        0.02425,
        0.02426,
        0.05,
        0.08,
        0.1,
        0.25,
        0.5,
        0.75,
        0.9,
        0.92,
        0.95,
        0.97574,
        0.97575,
        0.97576,
        0.99,
        0.999,
        1.0 - 1e-6,
        1.0 - 1e-9,
        1.0 - 1e-12,
    )
    prev = -math.inf
    for p in grid:
        got = likelihood_analysis.norm_ppf(p)
        expected = max(-8.0, min(8.0, nd.inv_cdf(p)))
        assert abs(got - expected) < 1e-8, f"norm_ppf({p})={got} != {expected}"
        assert got > prev, f"norm_ppf não monotônico em p={p}"
        prev = got

    for p in (1e-6, 0.001, 0.01, 0.05, 0.08, 0.25, 0.42):
        assert math.isclose(
            likelihood_analysis.norm_ppf(1.0 - p),
            -likelihood_analysis.norm_ppf(p),
            rel_tol=0.0,
            abs_tol=1e-10,
        )


def test_likelihood_pdf_er_clamps_negative_s1() -> None:
    phi_c = 0.85
    log_s2 = 3.785
    clamped = likelihood_analysis.pdf_er(-10.0, log_s2, phi_c)
    at_zero = likelihood_analysis.pdf_er(0.0, log_s2, phi_c)
    assert clamped == at_zero
    assert likelihood_analysis.pdf_er(-0.001, log_s2, phi_c) == at_zero
    assert clamped != likelihood_analysis.pdf_er(10.0, log_s2, phi_c)


def test_likelihood_xorshift64star_golden_vectors_and_distribution() -> None:
    rng = likelihood_analysis.Xorshift64Star(0xCACA)
    got_caca = [rng.next_u64() for _ in range(4)]
    assert got_caca == [
        0x371ACC4A3DCEE07B,
        0x3F97ABE791319004,
        0x8F9FE6E415157832,
        0xF4324384EEEDD01D,
    ]

    rng_zero = likelihood_analysis.Xorshift64Star(0)
    got_zero = [rng_zero.next_u64() for _ in range(4)]
    assert got_zero == [
        0xA7217D2B5A8C33B1,
        0xE5AFD929C23594E7,
        0x10480497498A7073,
        0x5B33DAEE4309ECAC,
    ]

    # Garante que unit() usa os 53 bits mais significativos em [0, 1) e não máscara de 48 bits.
    rng_u = likelihood_analysis.Xorshift64Star(0xCACA)
    units = [rng_u.unit() for _ in range(2048)]
    assert all(0.0 <= u < 1.0 for u in units)
    assert min(units) < 0.05
    assert max(units) > 0.95
    assert 0.45 < statistics.fmean(units) < 0.55

    # Garante que gauss() produz distribuição simétrica em torno de 0 (positivos e negativos).
    rng_g = likelihood_analysis.Xorshift64Star(0xCACA)
    gaussians = [rng_g.gauss() for _ in range(2048)]
    assert min(gaussians) < -2.0
    assert max(gaussians) > 2.0
    assert abs(statistics.fmean(gaussians)) < 0.1
    assert 0.85 < statistics.pstdev(gaussians) < 1.15


def test_likelihood_analyze_with_deterministic_xorshift(monkeypatch) -> None:
    monkeypatch.setattr(
        governance_validators,
        "validate_likelihood_report",
        lambda mu_ppm, p_loc_ppm, p_glob_ppm, _chi2_th, n: (
            n > 0 and p_loc_ppm <= p_glob_ppm <= 1_000_000 and mu_ppm <= 1_000_000
        ),
    )
    monkeypatch.setattr(
        governance_validators,
        "likelihood_is_signal",
        lambda sig_th, mu_ppm: sig_th > 2_500 and mu_ppm > 100_000,
    )

    r_bg = likelihood_analysis.analyze(likelihood_analysis._fill(False), 0.85, toy_seed=0xCACA)
    assert not r_bg.is_signal
    assert r_bg.chi2 == 0.0
    assert r_bg.significance_local == 0.0
    assert r_bg.significance_global == 0.0

    r_sig = likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA)
    assert r_sig.is_signal
    assert 0.0 < r_sig.mu_hat <= 1.0
    assert r_sig.p_value_local <= r_sig.p_global <= 1.0
    assert r_sig.significance_global <= r_sig.significance_local + 1e-12
    assert r_sig.significance_local <= 8.0
    assert r_sig.significance_global > 2.5
    assert r_sig == likelihood_analysis.analyze(
        likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA
    )


def test_default_library_path_prefers_env_then_cwd(monkeypatch, tmp_path: Path) -> None:
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    env_lib = tmp_path / f"custom_gov{ext}"
    env_lib.write_bytes(b"")

    monkeypatch.setenv("ARKHE_GOVERNANCE_LIB", str(env_lib))
    assert governance_validators._default_library_path() == env_lib

    monkeypatch.delenv("ARKHE_GOVERNANCE_LIB", raising=False)
    monkeypatch.chdir(tmp_path)
    expected_cwd_lib = (
        tmp_path
        / "src"
        / "Governance"
        / ".lake"
        / "build"
        / "lib"
        / f"libgovernance__proofs_Governance{ext}"
    )
    assert governance_validators._default_library_path() == expected_cwd_lib

    expected_cwd_lib.parent.mkdir(parents=True, exist_ok=True)
    expected_cwd_lib.write_bytes(b"")
    assert governance_validators._default_library_path() == expected_cwd_lib


def test_likelihood_norm_ppf_parity_and_signal_gate(monkeypatch) -> None:
    # Fronteiras HEP: p <= 0.0 -> -8.0, p >= 1.0 -> +8.0
    assert likelihood_analysis.norm_ppf(0.0) == -8.0
    assert likelihood_analysis.norm_ppf(-0.25) == -8.0
    assert likelihood_analysis.norm_ppf(1.0) == 8.0
    assert likelihood_analysis.norm_ppf(1.25) == 8.0

    # Vetores de referência (região central e caudas) com precisão < 1e-6
    reference_vectors = (
        (1e-6, -4.753424308822899),
        (0.001, -3.090232306167813),
        (0.01, -2.326347874040841),
        (0.05, -1.6448536269514722),
        (0.08, -1.4050715603096329),
        (0.5, 0.0),
        (0.92, 1.4050715603096329),
        (0.95, 1.6448536269514722),
        (0.99, 2.326347874040841),
        (0.999, 3.090232306167813),
        (1.0 - 1e-6, 4.753424308822899),
    )
    for p, expected in reference_vectors:
        actual = likelihood_analysis.norm_ppf(p)
        assert abs(actual - expected) < 1e-6, f"norm_ppf({p})={actual} != {expected}"

    # Sem falso positivo no signal gate para p_global = 0.08 (z ≈ 1.405 <= 2.5)
    z_p008 = likelihood_analysis.norm_ppf(1.0 - 0.08)
    assert abs(z_p008 - 1.4050715603096329) < 1e-6
    assert round(z_p008 * 1_000) <= 2_500

    # Validação ponta a ponta do signal gate em analyze() com p_global = 0.08
    monkeypatch.setattr(
        governance_validators,
        "validate_likelihood_report",
        lambda mu_ppm, pl_ppm, pg_ppm, _chi2, n: (
            n > 0 and pl_ppm <= pg_ppm <= 1_000_000 and mu_ppm <= 1_000_000
        ),
    )
    monkeypatch.setattr(
        governance_validators,
        "likelihood_is_signal",
        lambda sig_th, mu_ppm: sig_th > 2_500 and mu_ppm > 100_000,
    )
    monkeypatch.setattr(
        likelihood_analysis,
        "look_elsewhere_toy",
        lambda _events, _phi_c, _ts_obs, _seed: 0.08,
    )
    res_p008 = likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA)
    assert res_p008.p_global == 0.08
    assert not res_p008.is_signal
    monkeypatch.undo()

    # Clamp s1 >= 0 em pdf_er
    phi_c = 0.85
    log_s2 = likelihood_analysis.ER_LOG10S2_MEAN0 - 0.1 * (1.0 - phi_c)
    assert (
        abs(
            likelihood_analysis.pdf_er(-25.0, log_s2, phi_c)
            - likelihood_analysis.pdf_er(0.0, log_s2, phi_c)
        )
        < 1e-12
    )

    # Paridade xorshift64* (53 bits superiores via >> 11) em look_elsewhere_toy com o kernel Rust (arkhe-likelihood-kernel)
    ev_slice = likelihood_analysis._fill(False)[:8]
    p_caca = likelihood_analysis.look_elsewhere_toy(ev_slice, 0.85, 0.1, 0xCACA)
    p_zero = likelihood_analysis.look_elsewhere_toy(ev_slice, 0.85, 0.1, 0)
    p_default = likelihood_analysis.look_elsewhere_toy(ev_slice, 0.85, 0.1, 0xCACA_1234_5678)
    assert p_zero == p_default
    assert abs(p_caca - (15.0 / (likelihood_analysis.LEE_TOYS + 1))) < 1e-12
    assert abs(p_zero - (17.0 / (likelihood_analysis.LEE_TOYS + 1))) < 1e-12


def test_cluster_config_rejects_insecure_scheme_userinfo_and_imds_or_private_ips() -> None:
    valid = cluster_client.ClusterConfig(base_url="https://api.clusterprotocol.ai/")
    assert valid.base_url == "https://api.clusterprotocol.ai"
    assert valid.max_response_bytes == cluster_client.DEFAULT_MAX_RESPONSE_BYTES

    invalid_urls = (
        "http://169.254.169.254",
        "https://169.254.169.254",
        "https://[fd00:ec2::254]",
        "https://[::ffff:169.254.169.254]",
        "https://10.0.0.1",
        "https://127.0.0.1",
        "https://[::1]",
        "http://api.clusterprotocol.ai",
        "https://user:pass@api.clusterprotocol.ai",
        "https://user@api.clusterprotocol.ai",
        "https://metadata.google.internal",
        "https://localhost",
    )
    for bad_url in invalid_urls:
        with pytest.raises(cluster_client.ClusterConfigError):
            cluster_client.ClusterConfig(base_url=bad_url)

    for bad_limit in (0, -1, True):
        with pytest.raises(cluster_client.ClusterConfigError):
            cluster_client.ClusterConfig(max_response_bytes=bad_limit)


def test_cluster_client_transport_hardening_trust_env_redirects_and_content_length(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    post_calls: list[dict[str, object]] = []
    queued_responses: list[object] = []

    class _FakeResponse:
        def __init__(
            self,
            status_code: int,
            *,
            headers: dict[str, str] | None = None,
            text: str = "",
            json_body: dict[str, object] | None = None,
            lines: list[str] | None = None,
        ) -> None:
            self.status_code = status_code
            self.headers = headers or {}
            self.text = text
            self._json_body = json_body
            self._lines = lines or []
            self.json_called = False

        def json(self) -> dict[str, object]:
            self.json_called = True
            if self._json_body is None:
                raise ValueError("not json")
            return self._json_body

        def iter_lines(self, decode_unicode: bool = True):
            del decode_unicode
            yield from self._lines

        def __enter__(self) -> _FakeResponse:
            return self

        def __exit__(self, exc_type, exc, tb) -> None:
            del exc_type, exc, tb

    class _FakeSession:
        def __init__(self) -> None:
            self.trust_env = True
            self.headers: dict[str, str] = {}

        def post(self, url: str, **kwargs: object) -> object:
            post_calls.append({"url": url, **kwargs})
            return queued_responses.pop(0)

    class _FakeRequestException(Exception):
        pass

    fake_requests = SimpleNamespace(
        Session=_FakeSession,
        exceptions=SimpleNamespace(RequestException=_FakeRequestException),
    )
    monkeypatch.setattr(cluster_client, "requests", fake_requests)

    cfg = cluster_client.ClusterConfig(
        base_url="https://api.clusterprotocol.ai",
        api_key="test-key",
        max_retries=1,
        max_response_bytes=128,
    )
    client = cluster_client.ClusterClient(cfg)

    # 1. Sessão deve desabilitar trust_env (ignora HTTP_PROXY/HTTPS_PROXY/NO_PROXY)
    assert client.session is not None
    assert client.session.trust_env is False

    # 2. HTTP 302 bloqueado em _chat_with_api_key com allow_redirects=False
    queued_responses.append(
        _FakeResponse(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            text="Found",
        )
    )
    redirect_result = client.chat_completion([{"role": "user", "content": "ping"}])
    assert redirect_result["error"] == "HTTP_302"
    assert post_calls[-1].get("allow_redirects") is False

    # 3. HTTP 302 bloqueado em _chat_with_x402 com allow_redirects=False
    x402_cfg = cluster_client.ClusterConfig(
        base_url="https://api.clusterprotocol.ai",
        use_x402=True,
        x402_payment_header="signed-test-payment",
        max_response_bytes=128,
    )
    x402_client = cluster_client.ClusterClient(x402_cfg)
    assert x402_client.session is not None
    assert x402_client.session.trust_env is False
    queued_responses.append(
        _FakeResponse(
            302,
            headers={"Location": "https://[fd00:ec2::254]/latest/meta-data/"},
            text="Found",
        )
    )
    x402_redirect = x402_client.chat_completion([{"role": "user", "content": "ping"}])
    assert x402_redirect["error"] == "HTTP_302"
    assert post_calls[-1].get("allow_redirects") is False

    # 4. HTTP 302 bloqueado em stream_chunks com allow_redirects=False
    queued_responses.append(
        _FakeResponse(302, headers={"Location": "http://169.254.169.254/"}, text="Found")
    )
    with pytest.raises(cluster_client.ClusterError) as exc_info:
        list(client.stream_chunks([{"role": "user", "content": "ping"}]))
    assert exc_info.value.status_code == 302
    assert post_calls[-1].get("allow_redirects") is False

    # 5. Content-Length acima de max_response_bytes rejeitado antes de parsear o corpo
    oversized = _FakeResponse(
        200,
        headers={"Content-Length": "256"},
        json_body={"choices": [{"message": {"content": "ok"}}], "usage": {"total_tokens": 1}},
    )
    queued_responses.append(oversized)
    oversized_result = client.chat_completion([{"role": "user", "content": "ping"}])
    assert oversized_result["error"] == "HTTP_413"
    assert oversized.json_called is False

    # 6. Content-Length acima de max_response_bytes rejeitado em stream_chunks
    queued_responses.append(
        _FakeResponse(
            200,
            headers={"content-length": "512"},
            lines=['data: {"choices":[{"delta":{"content":"oi"}}]}', "data: [DONE]"],
        )
    )
    with pytest.raises(cluster_client.ClusterError) as stream_exc:
        list(client.stream_chunks([{"role": "user", "content": "ping"}]))
    assert stream_exc.value.status_code == 413


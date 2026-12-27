"""============================================================================
likelihood_analysis.py — BLOCO 501 v61 — Catedral OS
Implementação Python canônica (`arkhe-validators`) com paridade 1:1 com o
núcleo Rust `arkhe-likelihood-kernel`:
  perfil de verossimilhança -> chi2 (Wilks, SPEC) -> p-value local ->
  correção look-elsewhere (Gross-Vitells) via toy MC determinístico.

REVISÃO VETADA (vs. proposta v61):
  * Sem dependência de tpr_kernel/aqec_kernel/TrustGraphs (não existem no
    repositório — ground-truth verificado). A coerência entra como escalar.
  * Toy MC SORTEIA da hipótese nula (banda ER) — corrige o vazamento de
    sinal para os toys presente na proposta (que somava ruído ao observado).
  * PRNG determinístico (xorshift64*), não srand(time(NULL)).
  * Mistura normalizada mu + (1-mu) = 1 (a proposta somava +0.01 e não
    normalizava).
  * Wilks/Gross-Vitells: assintóticos -> SPEC (axiomas no contrato Lean).

Hermético: stdlib apenas. Selftest default.
============================================================================
"""

from __future__ import annotations

import math
from dataclasses import dataclass

from . import governance_validators

ER_LOG10S2_MEAN0 = 3.80
ER_LOG10S2_SIGMA0 = 0.05
ER_S1_GAIN = 0.002
NR_LOG10S2_MEAN0 = 3.60
NR_LOG10S2_SIGMA0 = 0.08
NR_S1_GAIN = 0.0015

GRID_STEPS = 101
LEE_TOYS = 256

_MASK64 = 0xFFFFFFFFFFFFFFFF
_XORSHIFT64_STAR_MULT = 2_685_821_657_736_338_717
_DEFAULT_TOY_SEED = 0xCACA_1234_5678
_UNIT_SCALE = 9_007_199_254_740_992.0


class Xorshift64Star:
    """PRNG determinístico xorshift64* em paridade bit-a-bit com `arkhe-likelihood-kernel`."""

    __slots__ = ("state",)

    def __init__(self, seed: int) -> None:
        masked = seed & _MASK64
        self.state = masked if masked != 0 else _DEFAULT_TOY_SEED

    def next_u64(self) -> int:
        x = self.state
        x ^= (x >> 12) & _MASK64
        x ^= (x << 25) & _MASK64
        x ^= (x >> 27) & _MASK64
        self.state = x
        return (x * _XORSHIFT64_STAR_MULT) & _MASK64

    def unit(self) -> float:
        return (self.next_u64() >> 11) / _UNIT_SCALE

    def gauss(self) -> float:
        u1 = self.unit()
        u2 = self.unit()
        if u1 < 1e-15:
            u1 = 1e-15
        return math.sqrt(-2.0 * math.log(u1)) * math.cos(2.0 * math.pi * u2)


@dataclass(frozen=True)
class Event:
    S1c: float
    log10_S2c: float


@dataclass
class Result:
    mu_hat: float
    chi2: float
    p_value_local: float
    p_global: float
    significance_local: float
    significance_global: float
    is_signal: bool
    num_events: int


def pdf_nr(s1: float, log_s2: float, phi_c: float) -> float:
    mean = NR_LOG10S2_MEAN0 + NR_S1_GAIN * s1 + 0.05 * (phi_c - 0.85)
    sigma = NR_LOG10S2_SIGMA0 * (0.9 if phi_c > 0.9 else 1.0)
    z = (log_s2 - mean) / (sigma + 1e-12)
    return math.exp(-0.5 * z * z) / (sigma * math.sqrt(2.0 * math.pi))


def pdf_er(s1: float, log_s2: float, phi_c: float) -> float:
    mean = ER_LOG10S2_MEAN0 + ER_S1_GAIN * max(0.0, s1) - 0.1 * (1.0 - phi_c)
    sigma = ER_LOG10S2_SIGMA0 + 0.02 * (1.0 - phi_c)
    z = (log_s2 - mean) / (sigma + 1e-12)
    return math.exp(-0.5 * z * z) / (sigma * math.sqrt(2.0 * math.pi))


def loglik(events: list[Event], mu: float, phi_c: float) -> float:
    total = 0.0
    for ev in events:
        prob = mu * pdf_nr(ev.S1c, ev.log10_S2c, phi_c) + (1.0 - mu) * pdf_er(
            ev.S1c, ev.log10_S2c, phi_c
        )
        total += math.log(max(prob, 1e-300))
    return total


def profile(events: list[Event], phi_c: float) -> tuple[float, float]:
    best_ll, best_mu = -math.inf, 0.0
    for k in range(GRID_STEPS):
        mu = k / (GRID_STEPS - 1)
        ll = loglik(events, mu, phi_c)
        if ll > best_ll:
            best_ll, best_mu = ll, mu
    return best_mu, best_ll


def chi2_pvalue_1dof(ts: float) -> float:
    if ts < 0:
        return 1.0
    return 1.0 - math.erf(math.sqrt(ts / 2.0))


def norm_ppf(p: float) -> float:
    """Quantil da normal padrão (aproximação racional de Acklam + refinamento de Halley), clamps HEP [-8, +8]."""
    if p <= 0.0:
        return -8.0
    if p >= 1.0:
        return 8.0
    a = (
        -3.969683028665376e01,
        2.209460984245205e02,
        -2.759285104469687e02,
        1.383577518672690e02,
        -3.066479806614716e01,
        2.506628277459239e00,
    )
    b = (
        -5.447609879822406e01,
        1.615858368580409e02,
        -1.556989798598866e02,
        6.680131188771972e01,
        -1.328068155288572e01,
    )
    c = (
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e00,
        -2.549732539343734e00,
        4.374664141464968e00,
        2.938163982698783e00,
    )
    d = (
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e00,
        3.754408661907416e00,
    )
    p_low = 0.02425
    p_high = 1.0 - p_low
    if p < p_low:
        q = math.sqrt(-2.0 * math.log(p))
        z = (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    elif p <= p_high:
        q = p - 0.5
        r = q * q
        z = (
            (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5])
            * q
            / (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0)
        )
    else:
        q = math.sqrt(-2.0 * math.log(1.0 - p))
        z = -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )

    if z <= -8.0:
        return -8.0
    if z >= 8.0:
        return 8.0

    if p <= 0.5:
        e = 0.5 * math.erfc(-z / math.sqrt(2.0)) - p
    else:
        e = (1.0 - p) - 0.5 * math.erfc(z / math.sqrt(2.0))
    u = e * math.sqrt(2.0 * math.pi) * math.exp(0.5 * z * z)
    return max(-8.0, min(8.0, z - u / (1.0 + 0.5 * z * u)))


def look_elsewhere_toy(events: list[Event], phi_c: float, ts_obs: float, seed: int) -> float:
    rng = Xorshift64Star(seed)
    n_extreme = 0
    for _ in range(LEE_TOYS):
        toy = []
        for ev in events:
            sigma = ER_LOG10S2_SIGMA0 + 0.02 * (1.0 - phi_c)
            mean = ER_LOG10S2_MEAN0 + ER_S1_GAIN * max(0.0, ev.S1c) - 0.1 * (1.0 - phi_c)
            toy.append(Event(ev.S1c, mean + sigma * rng.gauss()))
        _, ll_max = profile(toy, phi_c)
        ts_t = max(0.0, -2.0 * (loglik(toy, 0.0, phi_c) - ll_max))
        if ts_t >= ts_obs:
            n_extreme += 1
    return (n_extreme + 1.0) / (LEE_TOYS + 1.0)


def analyze(events: list[Event], phi_c: float, toy_seed: int = 0xCACA) -> Result:
    if not events:
        return Result(0.0, 0.0, 1.0, 1.0, 0.0, 0.0, False, 0)
    mu_hat, ll_max = profile(events, phi_c)
    ll_0 = loglik(events, 0.0, phi_c)
    chi2 = max(0.0, -2.0 * (ll_0 - ll_max))
    p_local = chi2_pvalue_1dof(chi2)
    z_local = norm_ppf(1.0 - p_local)
    p_global = look_elsewhere_toy(events, phi_c, chi2, toy_seed)
    p_global = min(1.0, max(p_global, p_local))
    z_global = norm_ppf(1.0 - p_global)
    if p_local > 0.5:
        z_local = 0.0
    if p_global > 0.5:
        z_global = 0.0

    mu_hat_ppm = round(mu_hat * 1_000_000) if mu_hat > 0.0 else 0
    p_local_ppm = round(p_local * 1_000_000) if p_local > 0.0 else 0
    p_global_ppm = round(p_global * 1_000_000) if p_global > 0.0 else 0
    chi2_thousandths = round(chi2 * 1_000) if chi2 > 0.0 else 0
    sig_global_thousandths = round(z_global * 1_000) if z_global > 0.0 else 0

    report_valid = governance_validators.validate_likelihood_report(
        mu_hat_ppm, p_local_ppm, p_global_ppm, chi2_thousandths, len(events)
    )
    is_signal = report_valid and governance_validators.likelihood_is_signal(
        sig_global_thousandths, mu_hat_ppm
    )
    return Result(mu_hat, chi2, p_local, p_global, z_local, z_global, is_signal, len(events))


def _fill(with_signal: bool) -> list[Event]:
    s1 = [12, 15, 18, 21, 24, 27, 30, 34]
    phi_c = 0.85
    events = []
    for _ in range(5):
        for j in s1:
            events.append(Event(j, ER_LOG10S2_MEAN0 + ER_S1_GAIN * j - 0.1 * (1.0 - phi_c)))
    if with_signal:
        for j in s1:
            events.append(Event(j, NR_LOG10S2_MEAN0 + NR_S1_GAIN * j + 0.05 * (phi_c - 0.85)))
    return events


def _selftest() -> int:
    print("=== LIKELIHOOD SELFTEST (BLOCO 501 v61) ===")
    seed = 0xCACA

    r_bg = analyze(_fill(False), 0.85, toy_seed=seed)
    assert not r_bg.is_signal
    assert r_bg.chi2 == 0.0
    assert r_bg.p_global >= r_bg.p_value_local - 1e-12
    assert r_bg.significance_global == 0.0

    r_sig = analyze(_fill(True), 0.85, toy_seed=seed)
    assert 0.0 <= r_sig.mu_hat <= 1.0
    assert r_sig.p_value_local <= r_sig.p_global + 1e-12
    assert r_sig.p_global >= 1.0 / (LEE_TOYS + 1)
    assert r_sig.chi2 > r_bg.chi2

    r_sig2 = analyze(_fill(True), 0.85, toy_seed=seed)
    assert r_sig2 == r_sig or (r_sig2.mu_hat == r_sig.mu_hat and r_sig2.p_global == r_sig.p_global)

    for test_seed in (0x1, 0x42, 0xCACA, 0xF00D, 0xDEAD, 0xBEEF):
        r_s = analyze(_fill(True), 0.85, toy_seed=test_seed)
        assert r_s.p_global >= r_s.p_value_local
        assert r_s.p_global <= 1.0
        assert r_s.significance_global <= r_s.significance_local + 1e-9

    print(f"[LIK] bg:  Z_g={r_bg.significance_global:.2f}σ ts=0.00  (sacado da banda ER)")
    print(
        f"[LIK] sig: mu_hat={r_sig.mu_hat:.3f} chi2={r_sig.chi2:.2f} "
        f"p_local={r_sig.p_value_local:.3e} p_global={r_sig.p_global:.3e} "
        f"Z_l={r_sig.significance_local:.2f}σ Z_g={r_sig.significance_global:.2f}σ "
        f"{'SINAL' if r_sig.is_signal else 'fundo'}"
    )
    print("=== LIKELIHOOD SELFTEST PASSED ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())

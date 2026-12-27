# python/core/spectral.py
"""
Estrutura Espectral da Coerência — Invariantes I157.I160
(mirror Python puro do crate Rust arkhe-catedral-v152).

  I157  Φ_irr = (3/2) log2(ln N), saturado em 1.0
  I158  Φ_crit = 1/log2(N), normalizado em 1.0
  I159  Anti-flatness A_alpha
  I160  Cascas diadicas (niveis floor(log2 i))
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field


def irreducible_coherence(n: int) -> float:
    """I157: coerencia irreduzivel, saturada em 1.0."""
    if n <= 2:
        return 0.0
    return min(1.0, 1.5 * math.log2(math.log(n)))


def godel_threshold(n: int) -> float:
    """I158: limiar de Goedel normalizado."""
    if n <= 2:
        return 0.0
    return min(1.0, 1.0 / math.log2(n))


def _validate_spectrum(spectrum: list[float]) -> None:
    """Valida finitude e não-negatividade de todos os elementos do espectro."""
    for idx, x in enumerate(spectrum):
        if not math.isfinite(x) or x < 0.0:
            raise ValueError(
                f"Elemento inválido no espectro no índice {idx}: {x!r} "
                "(esperado valor finito e >= 0.0)"
            )


def compute_phi_irr(spectrum: list[float]) -> float:
    """Rényi-2 do espectro normalizado, limitado pelo universal (I157).

    Requer todos os elementos finitos e >= 0.0 (lança ``ValueError`` caso contrário).
    """
    _validate_spectrum(spectrum)
    n = len(spectrum)
    if n <= 2:
        return 0.0
    total = sum(spectrum)
    if not math.isfinite(total) or total <= 0.0:
        return 0.0
    p = [x / total for x in spectrum]
    sum_sq = sum(x * x for x in p)
    renyi_2 = max(0.0, -math.log2(sum_sq))
    return min(renyi_2, irreducible_coherence(n))


def is_godel_threshold_reached(spectrum: list[float]) -> bool:
    """I158: o espectro ja cruzou o limiar de Goedel?"""
    n = len(spectrum)
    if n <= 2:
        return False
    return compute_phi_irr(spectrum) >= godel_threshold(n)


def compute_anti_flatness(phi: list[float], alpha: float = 1.5, max_samples: int = 100) -> float:
    """I159: anti-flatness A_alpha exata do espectro em O(n).

    Usa a identidade algébrica exata sobre o espectro normalizado (sum p_i = 1):
      A_alpha = sum_{i < j} p_i p_j (p_i^(a-1) - p_j^(a-1))^2
              = (sum_i p_i * q_i^2) - (sum_i p_i * q_i)^2
    onde q_i = p_i^(alpha - 1) se p_i > 1e-12, senão 0.0.

    Requer todos os elementos de ``phi`` finitos e >= 0.0 e ``alpha`` finito
    (lança ``ValueError`` caso contrário).
    O parâmetro ``max_samples`` é mantido apenas como legado por compatibilidade
    de assinatura e não trunca o espectro.
    """
    _validate_spectrum(phi)
    if not math.isfinite(alpha):
        raise ValueError(f"Parâmetro alpha inválido: {alpha!r} (esperado valor finito)")
    _ = max_samples
    n = len(phi)
    if n < 2:
        return 0.0
    total = sum(phi)
    if not math.isfinite(total) or total <= 0.0:
        return 0.0
    exp = alpha - 1.0
    s1 = 0.0
    s2 = 0.0
    for x in phi:
        pi = x / total
        p_pow_i = pi**exp if pi > 1e-12 else 0.0
        s1 += pi * p_pow_i * p_pow_i
        s2 += pi * p_pow_i
    val = s1 - s2 * s2
    return max(0.0, val) if math.isfinite(val) else 0.0


def handover_level(idx: int) -> int:
    """I160: nivel da casca diadica do i-esimo handover (1-based)."""
    if idx <= 0:
        return 0
    return int(math.floor(math.log2(idx)))


def organize_in_shells(spectrum: list[float]) -> dict[int, list[float]]:
    """I160: distribui o espectro em cascas diadicas por nivel."""
    shells: dict[int, list[float]] = {}
    for i, val in enumerate(spectrum, start=1):
        shells.setdefault(handover_level(i), []).append(val)
    return shells


@dataclass
class SpectralHandover:
    """Handover espectral completo (I157.I160)."""

    phi_irr: float
    phi_crit: float
    anti_flatness: float
    shells: dict[int, list[float]] = field(default_factory=dict)
    source: str = "TCameraS3"

    @classmethod
    def extract(cls, spectrum: list[float], source: str = "TCameraS3") -> SpectralHandover:
        return cls(
            phi_irr=compute_phi_irr(spectrum),
            phi_crit=godel_threshold(len(spectrum)),
            anti_flatness=compute_anti_flatness(spectrum),
            shells=organize_in_shells(spectrum),
            source=source,
        )

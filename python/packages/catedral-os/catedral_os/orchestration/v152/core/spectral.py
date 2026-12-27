# python/core/spectral.py
"""
Estrutura Espectral da Coerência — Invariantes I157.I160.

Wrappers finos sobre o crate Rust canônico `arkhe-catedral-v152` exposto via
`arkhe_native` (PyO3), eliminando o espelho manual em Python:

  I157  Φ_irr = (3/2) log2(ln N), saturado em 1.0
  I158  Φ_crit = 1/log2(N), normalizado em 1.0
  I159  Anti-flatness A_alpha (identidade exata O(n) em Rust)
  I160  Cascas diádicas (níveis floor(log2 i))
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

import arkhe_native


def irreducible_coherence(n: int) -> float:
    """I157: coerência irredutível, saturada em 1.0 (delegado ao crate Rust)."""
    return float(arkhe_native.v152_irreducible_coherence(n))


def godel_threshold(n: int) -> float:
    """I158: limiar de Gödel normalizado (delegado ao crate Rust)."""
    return float(arkhe_native.v152_godel_threshold(n))


def compute_phi_irr(spectrum: Sequence[float]) -> float:
    """Rényi-2 do espectro normalizado, limitado pelo universal (I157)."""
    return float(arkhe_native.v152_compute_phi_irr(list(spectrum)))


def is_godel_threshold_reached(spectrum: Sequence[float]) -> bool:
    """I158: o espectro já cruzou o limiar de Gödel?"""
    return bool(arkhe_native.v152_is_godel_threshold_reached(list(spectrum)))


def compute_anti_flatness(
    phi: Sequence[float], alpha: float = 1.5, max_samples: int | None = None
) -> float:
    """I159: anti-flatness A_alpha exata em O(n) via `arkhe-catedral-v152`.

    O parâmetro `max_samples` é aceito apenas por compatibilidade de assinatura e
    ignorado porque o núcleo Rust calcula a identidade exata O(n) sobre todo o espectro.
    """
    del max_samples
    return float(arkhe_native.v152_compute_anti_flatness(list(phi), alpha))


def handover_level(idx: int) -> int:
    """I160: nível da casca diádica do i-ésimo handover (1-based)."""
    return int(arkhe_native.v152_handover_level(idx))


def organize_in_shells(spectrum: Sequence[float]) -> dict[int, list[float]]:
    """I160: distribui o espectro em cascas diádicas por nível."""
    return dict(arkhe_native.v152_organize_in_shells(list(spectrum)))


@dataclass
class SpectralHandover:
    """Handover espectral completo (I157.I160)."""

    phi_irr: float
    phi_crit: float
    anti_flatness: float
    shells: dict[int, list[float]] = field(default_factory=dict)
    source: str = "TCameraS3"

    @classmethod
    def extract(cls, spectrum: Sequence[float], source: str = "TCameraS3") -> SpectralHandover:
        return cls(
            phi_irr=compute_phi_irr(spectrum),
            phi_crit=godel_threshold(len(spectrum)),
            anti_flatness=compute_anti_flatness(spectrum),
            shells=organize_in_shells(spectrum),
            source=source,
        )

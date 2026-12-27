# python/core/entropy.py
"""
Entropia Construtiva — I167.

Wrappers finos sobre o crate Rust canônico `arkhe-catedral-v152` exposto via
`arkhe_native` (PyO3), eliminando o espelho manual em Python:
  S~ = -sum p log2 p + log2 N        (entropia espectral)
  A  = anti-flatness exata O(n)      (I159)
  Phi_crit = limiar de Gödel         (I158)
  custo = ceil(log2 n_handovers)
  V~ = S~ + A - Phi_crit - custo
"""

from __future__ import annotations

from collections.abc import Sequence

import arkhe_native


def log2_ceil(n: int) -> int:
    """Teto inteiro exato de log2(n) (delegado ao crate Rust)."""
    return int(arkhe_native.v152_log2_ceil(n))


def spectral_entropy(spectrum: Sequence[float], n_total: int) -> float:
    """S~ = -sum p log2 p + log2 N (delegado ao crate Rust)."""
    return float(arkhe_native.v152_spectral_entropy(list(spectrum), n_total))


def constructive_entropy(
    spectrum: Sequence[float], n_total: int, n_handovers: int, alpha: float = 1.5
) -> float:
    """I167: entropia construtiva do espectro (delegado ao crate Rust)."""
    return float(
        arkhe_native.v152_constructive_entropy(list(spectrum), n_total, n_handovers, alpha)
    )

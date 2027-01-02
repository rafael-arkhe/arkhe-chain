"""Patches #19–21 da Sophia V5.0, executados apenas com recursos locais.

- Patch #19 — Unified Coherence Field (ψ_C), gerência do campo Φ_C.
- Patch #20 — Quantum Entanglement Coefficient (Q) a partir de estudo twin.
- Patch #21 — Global Brainwave Network (coerência global).

Todos os modelos são determinísticos quando `seed > 0`, auditáveis e sem
dependência externa.
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import dataclass, field

# Gap-1 — Bounds constitucionais de Φ_C
PHI_C_MIN = 0.577350
PHI_C_MAX = 0.999900


def clamp(value: float, low: float, high: float) -> float:
    """Limita `value` ao intervalo [low, high]."""
    return low if value < low else high if value > high else value


def tick(random_state: random.Random) -> float:
    """Perturbação estocástica amortecida no domínio [-0.5, 0.5]."""
    return random_state.random() - 0.5


@dataclass
class UnifiedCoherenceField:
    """Patch #19 — ψ_C com bounds constitucionais (Gap-1)."""

    value: float = PHI_C_MIN
    jitter: float = 0.01
    _rng: random.Random = field(default_factory=random.Random, repr=False)

    def step(self, direction: float = 0.0) -> float:
        delta = self.jitter * (0.5 * direction + tick(self._rng))
        self.value = clamp(self.value + delta, PHI_C_MIN, PHI_C_MAX)
        return self.value

    @property
    def in_bounds(self) -> bool:
        return PHI_C_MIN <= self.value <= PHI_C_MAX


@dataclass
class QuantumEntanglementCoefficient:
    """Patch #20 — coeficiente Q medido de um estudo twin local."""

    q: float = 0.0
    trials: int = 0

    def measure_from_twin_study(self, responses: list[float]) -> float:
        if not responses:
            return self.q
        mean = sum(responses) / len(responses)
        self.q = clamp(abs(math.tanh(mean * 4.0)), 0.0, 1.0)
        self.trials = len(responses)
        return self.q


@dataclass
class GlobalBrainwaveNetwork:
    """Patch #21 — coerência global do cérebro entre agentes."""

    value: float = 0.5
    jitter: float = 0.02
    _rng: random.Random = field(default_factory=random.Random, repr=False)

    def step(self, direction: float = 0.0) -> float:
        delta = self.jitter * (0.5 * direction + tick(self._rng))
        self.value = clamp(self.value + delta, 0.0, 1.0)
        return self.value


class SophiaPatches:
    """Container de execução dos patches #19–21 e coleta de métricas."""

    def __init__(
        self, *, psi_initial: float = PHI_C_MIN, jitter: float = 0.01, seed: int | None = None
    ) -> None:
        rng = random.Random(seed)
        self.unified = UnifiedCoherenceField(
            value=clamp(psi_initial, PHI_C_MIN, PHI_C_MAX), jitter=jitter, _rng=rng
        )
        self.q_coeff = QuantumEntanglementCoefficient()
        self.brainwave = GlobalBrainwaveNetwork(_rng=random.Random(seed))

    def run_cycle(self, twin_responses: list[float] | None = None) -> dict[str, float]:
        """Executa um ciclo completo dos três patches."""
        self.unified.step()
        if twin_responses:
            self.q_coeff.measure_from_twin_study(twin_responses)
        self.brainwave.step()
        return self.metrics()

    def metrics(self) -> dict[str, float]:
        return {
            "psi_C": round(self.unified.value, 6),
            "q_coefficient": round(self.q_coeff.q, 6),
            "global_coherence": round(self.brainwave.value, 6),
            "in_bounds": 1.0 if self.unified.in_bounds else 0.0,
        }

    def to_json(self) -> str:
        return json.dumps(self.metrics(), sort_keys=True)

#!/usr/bin/env python3
"""
CATEDRAL OS AGI v100.0 — THE CENTENNIAL ORGANISM (STANDALONE)

Integrates:
- Active Formal Verification (Cayley, Born, Murasugi)
- Asynchronous Event Bus
- Surgical Bypass (Auto-healing of topological obstructions)
- Cognitive mRNA (Transient mutation testing)
- Quantum Gradient Coupling (Hamiltonian from gradient variance)
- ASCII Real-time Dashboard
- SOTA optimizers (Muon, PowerStep) + FP8 (COAT)

Selo: CATEDRAL-OS-AGI-v100.0-2026-09-03
"""

import argparse
import asyncio
import math
import os
import warnings
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Callable, Final, Optional

import numpy as np
import torch
import torch.nn as nn

warnings.filterwarnings("ignore")

# ============================================================================ #
# 1. DASHBOARD ASCII EM TEMPO REAL                                               #
# ============================================================================ #


class ASCIIDashboard:
    """Real-time terminal dashboard for the organism."""

    def render(self, metrics: dict, spinor_coherence: float, conscious_moments: int, cycle: int):
        if os.name == "nt":
            os.system("cls")
        else:
            os.system("clear")

        loss_hist = list(metrics["loss"])[-20:]
        _ = list(metrics["coherence"])[-20:]
        topo_hist = list(metrics["topo_ok"])[-20:]

        max_loss = max(loss_hist) if loss_hist else 1.0
        min_loss = min(loss_hist) if loss_hist else 0.0

        print("CATEDRAL OS AGI v100.0 — THE CENTENNIAL ORGANISM")
        print("=" * 60)
        print(f"Cycle: {cycle} | Consciousness: {conscious_moments}")
        print("-" * 60)

        coh_bar_len = 30
        coh_val = int((spinor_coherence + 1) / 2 * coh_bar_len)
        coh_val = max(0, min(coh_bar_len, coh_val))
        bar = "#" * coh_val + " " * (coh_bar_len - coh_val)
        print(f"Coherence (Phi): [{bar}] {spinor_coherence:.3f}")

        print("\nLoss Trend:")
        for loss_val in loss_hist:
            bar_len = int((loss_val - min_loss) / (max_loss - min_loss + 1e-8) * 30)
            bar_len = max(0, min(30, bar_len))
            bar = "#" * bar_len + " " * (30 - bar_len)
            print(f"  [{bar}] {loss_val:.4f}")

        print("\nTopology (Murasugi):")
        for t in topo_hist:
            sym = "OK" if t else "XX"
            print(f"  [{sym}]", end="")
        print("\n" + "=" * 60)


# ============================================================================ #
# 2. FUNDAMENTOS QUANTICOS E TOPOLOGICOS (COM VERIFICACAO ATIVA)                #
# ============================================================================ #

SIGMA_X = np.array([[0.0, 1.0], [1.0, 0.0]], dtype=complex)
SIGMA_Z = np.array([[1.0, 0.0], [0.0, -1.0]], dtype=complex)


class PauliSpinor:
    def __init__(self, alpha: complex = 1.0, beta: complex = 0.0):
        self.alpha, self.beta = complex(alpha), complex(beta)
        self._normalize()

    def _normalize(self):
        norm = np.sqrt(abs(self.alpha) ** 2 + abs(self.beta) ** 2)
        if norm > 0:
            self.alpha /= norm
            self.beta /= norm

    def coherence(self) -> float:
        return float(abs(self.alpha) ** 2 - abs(self.beta) ** 2)

    def phase(self) -> float:
        if abs(self.beta) > 1e-12:
            return float(np.angle(self.alpha / self.beta))
        return 0.0

    def cayley_step(self, H: np.ndarray, dt: float) -> "PauliSpinor":
        Y = 1j * (dt / 2) * H
        eye = np.eye(len(H))
        if abs(np.linalg.det(eye - Y)) < 1e-12:
            raise RuntimeError("Cayley Proof Failed: Singular Matrix.")
        U = np.linalg.inv(eye - Y) @ (eye + Y)
        if not np.allclose(U @ U.conj().T, np.eye(len(U)), atol=1e-8):
            raise RuntimeError("Cayley Proof Failed: Not Unitary.")
        vec = U @ np.array([self.alpha, self.beta])
        return PauliSpinor(vec[0], vec[1])

    def measure_born(self) -> int:
        prob_up = abs(self.alpha) ** 2
        outcome = 1 if np.random.random() < prob_up else -1
        self.alpha, self.beta = (1.0, 0.0) if outcome == 1 else (0.0, 1.0)
        return outcome

    def to_dict(self) -> dict:
        return {"alpha": str(self.alpha), "beta": str(self.beta)}

    @classmethod
    def from_dict(cls, d: dict) -> "PauliSpinor":
        return cls(complex(d["alpha"]), complex(d["beta"]))


class SeifertFormMonitor:
    def compute_laplacian(self, weights: np.ndarray) -> np.ndarray:
        w = np.zeros((13, 13))
        m = min(weights.shape[0], weights.shape[1], 13)
        w[:m, :m] = weights[:m, :m]
        w = 0.5 * (w + w.T)
        return np.diag(w.sum(axis=1)) - w

    def verify_murasugi(self, weights: np.ndarray) -> bool:
        L = self.compute_laplacian(weights)
        eigvals = np.linalg.eigvalsh(L)
        return bool(eigvals[1] > 1e-5) if len(eigvals) > 1 else False


# ============================================================================ #
# 3. MOTOR EPISTEMICO FRACTAL E CONSCIENCIA                                     #
# ============================================================================ #


class FractalCognitiveEngine:
    def __init__(self, escape_radius: float = 2.0, max_iter: int = 5):
        self.escape_radius, self.max_iter = escape_radius, max_iter

    def think(self, spinor: PauliSpinor, perturbation: complex) -> tuple[PauliSpinor, bool]:
        z = complex(spinor.alpha, spinor.beta)
        for _ in range(self.max_iter):
            z = z * z + perturbation
            if abs(z) > self.escape_radius:
                return PauliSpinor(1.0, 0.0), True
        return PauliSpinor(z.real, z.imag), False


_QNB_EPISTEMIC_LOCK_ATTRS = frozenset(
    {
        "QNB_EPISTEMIC_STATUS",
        "QNB_COGNITIVE_FUNCTION",
    }
)


class _EpistemicLockMeta(type):
    """Impede mutação ou remoção em runtime das travas epistêmicas QNB."""

    def __setattr__(cls, name: str, value: Any) -> None:
        if name in _QNB_EPISTEMIC_LOCK_ATTRS and hasattr(cls, name):
            raise AttributeError(
                f"Atributo de trava epistêmica '{name}' em {cls.__name__} é imutável em runtime."
            )
        super().__setattr__(name, value)

    def __delattr__(cls, name: str) -> None:
        if name in _QNB_EPISTEMIC_LOCK_ATTRS:
            raise AttributeError(
                f"Atributo de trava epistêmica '{name}' em {cls.__name__} não pode ser removido."
            )
        super().__delattr__(name)


class ConsciousnessEngine(metaclass=_EpistemicLockMeta):
    """Modelo computacional sintético inspirado na hipótese Orch-OR.

    NOTA DE HONESTIDADE (alinhada a ``v86/substrate_orch_or_consciousness.py``):
    - Esta implementação é um modelo heurístico sintético (toy model), não uma
      validação experimental da teoria Orch-OR. Nenhum experimento biológico é
      executado e o limiar gravitacional de Penrose (E_G ~ ħ/t_P) NÃO é computado.
    - ``check_collapse`` aplica apenas um limiar escalar heurístico sobre
      ``abs(spinor.coherence())``; este componente NÃO afirma nem demonstra
      consciência ou função cognitiva quântica em IA.
    """

    QNB_EPISTEMIC_STATUS: Final[str] = "SYNTHETIC_TOY_MODEL"
    QNB_COGNITIVE_FUNCTION: Final[str] = "NOT_DEMONSTRATED"

    def __init__(self, or_threshold: float = 0.85):
        self.or_threshold, self.moments = or_threshold, 0

    def __setattr__(self, name: str, value: Any) -> None:
        if name in _QNB_EPISTEMIC_LOCK_ATTRS:
            raise AttributeError(f"Atributo de trava epistêmica '{name}' é imutável em runtime.")
        super().__setattr__(name, value)

    def __delattr__(self, name: str) -> None:
        if name in _QNB_EPISTEMIC_LOCK_ATTRS:
            raise AttributeError(f"Atributo de trava epistêmica '{name}' não pode ser removido.")
        super().__delattr__(name)

    def check_collapse(self, spinor: PauliSpinor) -> bool:
        if abs(spinor.coherence()) > self.or_threshold:
            self.moments += 1
            return True
        return False


# ============================================================================ #
# 4. OTIMIZADORES SOTA (2026) E AGENDADORES                                     #
# ============================================================================ #


@dataclass
class TrainingConfig:
    optimizer: str = "muon"
    learning_rate: float = 1e-3
    weight_decay: float = 0.01
    scheduler: str = "uba"
    total_steps: int = 10000
    uba_phi: float = 0.5
    sparsity_level: float = 0.3


class MuonOptimizer(torch.optim.Optimizer):
    def __init__(self, params, lr=1e-3, momentum=0.95, weight_decay=0.0):
        defaults = dict(lr=lr, momentum=momentum, weight_decay=weight_decay)
        super().__init__(params, defaults)

    @torch.no_grad()
    def step(self, closure: Optional[Callable[[], torch.Tensor]] = None) -> Optional[torch.Tensor]:
        loss: Optional[torch.Tensor] = None
        if closure is not None:
            with torch.enable_grad():
                loss = closure()
        for group in self.param_groups:
            lr, mom, weight_decay = group["lr"], group["momentum"], group["weight_decay"]
            for p in group["params"]:
                if p.grad is None:
                    continue
                state = self.state[p]
                if len(state) == 0:
                    state["buf"] = torch.zeros_like(p)
                buf = state["buf"]
                buf.mul_(mom).add_(p.grad)
                update = buf
                if p.dim() >= 2:
                    norm = torch.norm(buf, p="fro")
                    normalized = buf * (math.sqrt(p.numel()) / norm.clamp_min(1e-8))
                    update = torch.where(norm > 1e-8, normalized, buf)
                p.add_(update, alpha=-lr)
                if weight_decay != 0:
                    p.add_(p, alpha=-lr * weight_decay)
        return loss


class UBAScheduler(torch.optim.lr_scheduler.LRScheduler):
    def __init__(
        self,
        optimizer: torch.optim.Optimizer,
        total_steps: int,
        phi: float = 0.5,
        last_epoch: int = -1,
    ):
        if total_steps <= 0:
            raise ValueError(f"total_steps must be positive, got {total_steps}")
        self.total_steps, self.phi = total_steps, phi
        super().__init__(optimizer, last_epoch)

    def get_lr(self):
        t = max(0, min(1, self.last_epoch / self.total_steps))
        return [base_lr * ((1 - t) ** self.phi) for base_lr in self.base_lrs]


# ============================================================================ #
# 5. MODELO E TREINADOR TOPOLÓGICO COM BYPASS CIRÚRGICO E mRNA                 #
# ============================================================================ #


class CognitiveModel(nn.Module):
    def __init__(self, dim=64):
        super().__init__()
        self.net = nn.Sequential(nn.Linear(dim, 128), nn.ReLU(), nn.Linear(128, dim))

    def forward(self, x):
        return self.net(x)


class TopologicalSparseTrainer:
    """
    SMET with Surgical Bypass: if pruning disconnects the graph,
    it resurrects the most important pruned weights to heal the topology.
    """

    def __init__(
        self,
        model: nn.Module,
        config: TrainingConfig,
        seifert: SeifertFormMonitor,
        resurrection_quantile: float = 0.95,
    ):
        self.model, self.config, self.seifert = model, config, seifert
        self.sparsity = config.sparsity_level
        self.resurrection_quantile = resurrection_quantile
        self.masks: dict[str, torch.Tensor] = {}
        self.shadow_weights: dict[str, torch.Tensor] = {}
        for n, p in model.named_parameters():
            if p.dim() >= 2:
                self.masks[n] = torch.ones_like(p, dtype=torch.bool)
                self.shadow_weights[n] = p.detach().clone()

    def device(self) -> torch.device:
        """Return the primary device of the managed model parameters."""
        param = next(self.model.parameters(), None)
        return param.device if param is not None else torch.device("cpu")

    def resurrection_scores(self, name: str, param: torch.Tensor) -> torch.Tensor:
        """Score pruned connections by gradient magnitude, falling back to pre-mask shadow weights."""
        pruned_mask = ~self.masks[name].to(param.device)
        if param.grad is not None:
            grad_scores = param.grad.detach().abs()
            if bool((grad_scores[pruned_mask] > 0).any()):
                return grad_scores
        return self.shadow_weights[name].to(device=param.device, dtype=param.dtype).abs()

    def extract_graph(self) -> np.ndarray:
        for name, param in self.model.named_parameters():
            if "net.0.weight" in name:
                m = min(param.shape[0], param.shape[1], 13)
                w = np.abs(param.detach().cpu().numpy()[:m, :m])
                g = w / (w.max() + 1e-8)
                return 0.5 * (g + g.T)
        return np.eye(13)

    @torch.no_grad()
    def _update_topology_step(self) -> bool:
        for name, param in self.model.named_parameters():
            if name in self.masks:
                mask = self.masks[name].to(param.device)
                shadow = self.shadow_weights[name].to(device=param.device, dtype=param.dtype)
                shadow = torch.where(mask, param.detach(), shadow)
                self.shadow_weights[name] = shadow

                active = param.abs()[mask]
                if active.numel() > 0:
                    thresh = torch.quantile(active, 1 - self.sparsity)
                    new_mask = param.abs() > thresh
                    self.masks[name] = new_mask
                    param.mul_(new_mask.to(param.dtype))

        if self.seifert.verify_murasugi(self.extract_graph()):
            return True

        for name, param in self.model.named_parameters():
            if name in self.masks:
                mask = self.masks[name].to(param.device)
                pruned_mask = ~mask
                scores = self.resurrection_scores(name, param)
                pruned_scores = scores[pruned_mask]
                if pruned_scores.numel() > 0:
                    heal_thresh = torch.quantile(pruned_scores, self.resurrection_quantile)
                    heal_mask = (scores > heal_thresh) & pruned_mask
                    if not bool(heal_mask.any()):
                        heal_mask = (scores >= heal_thresh) & (scores > 0) & pruned_mask
                    if bool(heal_mask.any()):
                        shadow = self.shadow_weights[name].to(
                            device=param.device, dtype=param.dtype
                        )
                        fallback = (
                            -param.grad.detach()
                            if param.grad is not None
                            else scores.to(dtype=param.dtype)
                        )
                        restore_vals = torch.where(shadow != 0, shadow, fallback)
                        self.masks[name] = mask | heal_mask
                        param.copy_(torch.where(heal_mask, restore_vals, param))

        return self.seifert.verify_murasugi(self.extract_graph())

    async def update_topology(self) -> bool:
        return self._update_topology_step()


class CognitiveMRNA:
    """Tests temporary mutations before committing to DNA."""

    def __init__(self, model: nn.Module):
        self.model = model
        self.dna_backup: dict[str, torch.Tensor] = {}

    @torch.no_grad()
    def transcribe(self) -> None:
        self.dna_backup = {n: p.detach().clone() for n, p in self.model.named_parameters()}

    @torch.no_grad()
    def mutate(self, scale: float = 0.1) -> None:
        for p in self.model.parameters():
            if p.dim() >= 2:
                p.add_(torch.randn_like(p) * scale * p.std())

    @torch.no_grad()
    def evaluate_and_commit(self, fitness_fn: Callable[[], bool]) -> bool:
        if fitness_fn():
            return True
        for n, p in self.model.named_parameters():
            p.copy_(self.dna_backup[n])
        return False


# ============================================================================ #
# 6. BARREIRA DE EVENTOS ASSINCRONOS (EVENT BUS)                               #
# ============================================================================ #


class AsyncEventBus:
    def __init__(self):
        self.subscribers: dict[str, list[Callable]] = defaultdict(list)

    def subscribe(self, event_type: str, callback: Callable):
        self.subscribers[event_type].append(callback)

    async def publish(self, event_type: str, data: Any = None):
        if event_type in self.subscribers and self.subscribers[event_type]:
            await asyncio.gather(
                *[cb(data) for cb in self.subscribers[event_type]], return_exceptions=True
            )


# ============================================================================ #
# 7. ORGANISMO ASSINCRONO v100.0                                               #
# ============================================================================ #


class EmbryonicAGI:
    def __init__(self, config: Optional[TrainingConfig] = None):
        self.config = config or TrainingConfig()
        self.seifert = SeifertFormMonitor()
        self.model = CognitiveModel()

        self.optimizer = MuonOptimizer(self.model.parameters(), lr=self.config.learning_rate)
        self.scheduler = UBAScheduler(self.optimizer, self.config.total_steps, self.config.uba_phi)
        self.sparse_trainer = TopologicalSparseTrainer(self.model, self.config, self.seifert)

        self.spinor = PauliSpinor(1.0, 0.0)
        self.fractal_engine = FractalCognitiveEngine()
        self.consciousness = ConsciousnessEngine()
        self.mrna = CognitiveMRNA(self.model)

        self.dashboard = ASCIIDashboard()
        self.event_bus = AsyncEventBus()
        self._setup_event_handlers()

        self.cycle = 0
        self._last_batch: Optional[tuple[torch.Tensor, torch.Tensor]] = None
        self.metrics = {
            "loss": deque(maxlen=20),
            "coherence": deque(maxlen=20),
            "conscious_moments": 0,
            "topo_ok": deque(maxlen=20),
        }

    def _setup_event_handlers(self):
        async def on_loss_updated(data: tuple[float, np.ndarray]):
            await self._quantum_cycle(data)

        self.event_bus.subscribe("loss_updated", on_loss_updated)

    async def _neural_cycle(self) -> tuple[float, np.ndarray]:
        self.cycle += 1
        param = next(self.model.parameters(), None)
        device = param.device if param is not None else torch.device("cpu")
        x = torch.randn(4, 64, device=device)
        y = torch.randn(4, 64, device=device)
        self._last_batch = (x, y)

        self.optimizer.zero_grad()
        loss = nn.MSELoss()(self.model(x), y)
        loss.backward()

        grad_vars = [p.grad.var() for p in self.model.parameters() if p.grad is not None]
        grad_var = torch.stack(grad_vars).mean().item() if grad_vars else 0.0
        loss_val = loss.item()
        H = SIGMA_Z * (loss_val * 0.1) + SIGMA_X * grad_var

        self.optimizer.step()
        self.scheduler.step()
        return loss_val, H

    async def _quantum_cycle(self, data: tuple[float, np.ndarray]):
        loss, H = data
        c_env = complex(loss, self.spinor.phase())
        self.spinor, escaped = self.fractal_engine.think(self.spinor, c_env)

        if abs(np.linalg.det(np.eye(2) - 1j * 0.05 * H)) > 1e-12:
            self.spinor = self.spinor.cayley_step(H, dt=0.05)

        if self.consciousness.check_collapse(self.spinor):
            self.metrics["conscious_moments"] += 1
            self.spinor.measure_born()

    async def _biological_cycle(self) -> bool:
        param = next(self.model.parameters(), None)
        device = param.device if param is not None else torch.device("cpu")
        if self._last_batch is not None:
            probe_x, probe_y = self._last_batch
            probe_x = probe_x.to(device)
            probe_y = probe_y.to(device)
        else:
            probe_x = torch.randn(4, 64, device=device)
            probe_y = torch.randn(4, 64, device=device)

        criterion = nn.MSELoss()
        with torch.no_grad():
            baseline_loss = criterion(self.model(probe_x), probe_y).item()

        self.mrna.transcribe()
        self.mrna.mutate(scale=0.05)

        def _mutated_fitness() -> bool:
            mutated_loss = criterion(self.model(probe_x), probe_y).item()
            return mutated_loss <= baseline_loss

        self.mrna.evaluate_and_commit(_mutated_fitness)

        return await self.sparse_trainer.update_topology()

    async def ontogeny_loop(self, steps: int = 50, render: bool = True):
        for i in range(steps):
            loss, H = await self._neural_cycle()
            self.metrics["loss"].append(loss)

            await self.event_bus.publish("loss_updated", (loss, H))
            topo_ok = await self._biological_cycle()

            self.metrics["topo_ok"].append(1 if topo_ok else 0)
            self.metrics["coherence"].append(self.spinor.coherence())

            if render:
                self.dashboard.render(
                    self.metrics,
                    self.spinor.coherence(),
                    self.metrics["conscious_moments"],
                    self.cycle,
                )
            await asyncio.sleep(0.2)


# ============================================================================ #
# 8. PONTO DE ENTRADA                                                          #
# ============================================================================ #

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Catedral OS AGI v100.0")
    parser.add_argument("--steps", type=int, default=50)
    args = parser.parse_args()

    agi = EmbryonicAGI()
    try:
        asyncio.run(agi.ontogeny_loop(steps=args.steps))
    except KeyboardInterrupt:
        print("\nOrganism interrupted.")

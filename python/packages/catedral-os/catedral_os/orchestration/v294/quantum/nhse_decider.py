# quantum/nhse_decider.py
"""
Decisor CQFI — Double DQN com camada de atenção para o fator de
aprimoramento NHSE (v294.0).

A política aprende a maximizar a recompensa R = phi * E(N), onde phi é a
coerência pós-NHSE e E(N) é o fator de aprimoramento topológico
(I319). A ação escolhida regula kappa (taxa de decaimento não-Bloch,
raio da GBZ) e/ou phi, guiando o sistema para o regime de amplificação
mais alto sob o limite de Cramér-Rao (I320).

Ações (4):
  0  increase_kappa  — aumenta kappa (raio da GBZ e aprimoramento);
  1  decrease_kappa  — reduz kappa (estabilização);
  2  increase_phi    — aumenta a coerência basal;
  3  decrease_phi    — reduz a coerência basal.
"""

from __future__ import annotations

import logging
import math
import random
from collections import deque
from typing import Any

import numpy as np

try:
    import torch
    import torch.nn as nn

    TORCH_AVAILABLE = True
except ImportError:  # pragma: no cover - ambiente sem torch
    TORCH_AVAILABLE = False
    torch = None  # type: ignore[assignment]
    nn = None  # type: ignore[assignment]

from catedral_os.orchestration.v294.quantum.nhse_engine import NHSEngine

logger = logging.getLogger(__name__)

_BaseModule: Any = nn.Module if TORCH_AVAILABLE else object


def _init_module_weights(module: nn.Module, generator: torch.Generator) -> None:
    """Inicializa camadas lineares de forma determinística via torch.Generator local."""
    for submodule in module.modules():
        if isinstance(submodule, nn.Linear):
            nn.init.kaiming_uniform_(submodule.weight, a=math.sqrt(5), generator=generator)
            if submodule.bias is not None:
                fan_in, _ = nn.init._calculate_fan_in_and_fan_out(submodule.weight)
                bound = 1.0 / math.sqrt(fan_in) if fan_in > 0 else 0.0
                nn.init.uniform_(submodule.bias, -bound, bound, generator=generator)


class NHSE_DQN(_BaseModule):
    """Rede Q com gate de atenção sobre o estado NHSE."""

    def __init__(self, state_dim: int = 6, hidden_dim: int = 64, output_dim: int = 4):
        if not TORCH_AVAILABLE:
            raise RuntimeError(
                "torch é obrigatório para instanciar NHSE_DQN; instale o extra opcional de PyTorch."
            )
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(state_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, hidden_dim),
            nn.ReLU(),
            nn.Linear(hidden_dim, output_dim),
        )
        self.attention = nn.Linear(state_dim, 1)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        att = torch.sigmoid(self.attention(x))
        return self.net(x) * att


class NHSEDecider:
    """Decisor que otimiza a amplificação topológica da coerência (CQFI)."""

    def __init__(
        self,
        nhse_engine: NHSEngine | None = None,
        state_dim: int = 6,
        action_dim: int = 4,
        lr: float = 1e-3,
        gamma: float = 0.99,
        buffer_size: int = 10000,
        batch_size: int = 64,
        epsilon: float = 0.1,
        update_target_every: int = 100,
        seed: int | None = None,
        device: str | None = None,
    ):
        if not TORCH_AVAILABLE:
            raise RuntimeError(
                "torch é obrigatório para instanciar NHSEDecider; "
                "instale o extra opcional de PyTorch."
            )
        if action_dim < 1:
            raise ValueError(f"action_dim deve ser >= 1, recebido: {action_dim}")
        if state_dim < 1:
            raise ValueError(f"state_dim deve ser >= 1, recebido: {state_dim}")

        self.nhse = nhse_engine or NHSEngine()
        self.state_dim = int(state_dim)
        self.action_dim = int(action_dim)
        self.device = (
            torch.device(device)
            if device is not None
            else torch.device("cuda" if torch.cuda.is_available() else "cpu")
        )

        self.torch_generator: torch.Generator | None = None
        q_net = NHSE_DQN(self.state_dim, 64, self.action_dim)
        if seed is not None:
            self.torch_generator = torch.Generator(device="cpu")
            self.torch_generator.manual_seed(int(seed))
            _init_module_weights(q_net, self.torch_generator)
        self.q_net = q_net.to(self.device)
        self.target_net = NHSE_DQN(self.state_dim, 64, self.action_dim).to(self.device)
        self.target_net.load_state_dict(self.q_net.state_dict())
        self.target_net.eval()

        self.optimizer = torch.optim.Adam(self.q_net.parameters(), lr=lr)
        self.loss_fn = nn.MSELoss()
        self.gamma = gamma
        self.batch_size = batch_size
        self.buffer: deque[tuple] = deque(maxlen=buffer_size)
        self.steps = 0
        self.update_target_every = update_target_every
        self.epsilon = epsilon
        self.rng = random.Random(seed)

    # ------------------------------------------------------------------ #
    def act(self, state: np.ndarray, epsilon: float | None = None) -> int:
        """Seleção epsilon-greedy da ação (0..action_dim - 1)."""
        eps = self.epsilon if epsilon is None else epsilon
        if self.rng.random() < eps:
            return self.rng.randrange(0, self.action_dim)
        state_t = torch.as_tensor(
            np.asarray(state, dtype=np.float32),
            dtype=torch.float32,
            device=self.device,
        ).unsqueeze(0)
        self.q_net.eval()
        with torch.inference_mode():
            q_values = self.q_net(state_t)
        return int(q_values.argmax(dim=1).item())

    def remember(
        self, state: np.ndarray, action: int, reward: float, next_state: np.ndarray, done: bool
    ) -> None:
        self.buffer.append(
            (
                np.asarray(state, dtype=np.float32),
                int(action),
                float(reward),
                np.asarray(next_state, dtype=np.float32),
                bool(done),
            )
        )

    def learn(self) -> float:
        """Um passo de Double DQN; retorna o TD médio absoluto."""
        if len(self.buffer) < self.batch_size:
            return 0.0
        batch = self.rng.sample(self.buffer, self.batch_size)
        states, actions, rewards, next_states, dones = zip(*batch)

        states_t = torch.as_tensor(
            np.asarray(states, dtype=np.float32),
            dtype=torch.float32,
            device=self.device,
        )
        actions_t = torch.as_tensor(
            np.asarray(actions, dtype=np.int64),
            dtype=torch.int64,
            device=self.device,
        )
        rewards_t = torch.as_tensor(
            np.asarray(rewards, dtype=np.float32),
            dtype=torch.float32,
            device=self.device,
        )
        next_states_t = torch.as_tensor(
            np.asarray(next_states, dtype=np.float32),
            dtype=torch.float32,
            device=self.device,
        )
        dones_t = torch.as_tensor(
            np.asarray(dones, dtype=np.float32),
            dtype=torch.float32,
            device=self.device,
        )

        self.q_net.train()
        self.target_net.eval()
        with torch.no_grad():
            next_actions = self.q_net(next_states_t).argmax(dim=1)
            next_q = self.target_net(next_states_t).gather(1, next_actions.unsqueeze(1)).squeeze(1)
        target = rewards_t + self.gamma * next_q * (1.0 - dones_t)

        current_q = self.q_net(states_t).gather(1, actions_t.unsqueeze(1)).squeeze(1)
        loss = self.loss_fn(current_q, target.detach())

        self.optimizer.zero_grad()
        loss.backward()
        self.optimizer.step()
        self.steps += 1

        if self.steps % self.update_target_every == 0:
            self.target_net.load_state_dict(self.q_net.state_dict())
            self.target_net.eval()

        return float(loss.item())

    def get_reward(self, phi: float, enhancement: float) -> float:
        """I319: R = Φ * E(N) — maximiza a amplificação topológica."""
        return float(phi * enhancement)


if not TORCH_AVAILABLE:  # pragma: no cover - declara tipo antes do runtime
    logger.warning("torch ausente — NHSEDecider indisponível até a instalação do requisito.")

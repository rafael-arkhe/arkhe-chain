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


if TORCH_AVAILABLE:

    class NHSE_DQN(nn.Module):
        """Rede Q com gate de atenção sobre o estado NHSE."""

        def __init__(self, state_dim: int = 6, hidden_dim: int = 64, output_dim: int = 4):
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

else:

    class NHSE_DQN:  # type: ignore[no-redef]
        """Stub de NHSE_DQN quando PyTorch não está disponível."""

        def __init__(self, *args: object, **kwargs: object) -> None:
            raise ImportError("PyTorch (torch) é necessário para instanciar NHSE_DQN.")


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
        allow_numpy_fallback: bool = False,
    ):
        self.nhse = nhse_engine or NHSEngine()
        self.state_dim = int(state_dim)
        self.action_dim = int(action_dim)
        if self.state_dim < 1:
            raise ValueError(f"state_dim deve ser >= 1, recebido {self.state_dim}")
        if self.action_dim < 1:
            raise ValueError(f"action_dim deve ser >= 1, recebido {self.action_dim}")
        if lr <= 0.0:
            raise ValueError(f"lr deve ser > 0, recebido {lr}")
        if not (0.0 <= gamma <= 1.0):
            raise ValueError(f"gamma deve estar em [0, 1], recebido {gamma}")
        if buffer_size < 1:
            raise ValueError(f"buffer_size deve ser >= 1, recebido {buffer_size}")
        if batch_size < 1:
            raise ValueError(f"batch_size deve ser >= 1, recebido {batch_size}")
        if not (0.0 <= epsilon <= 1.0):
            raise ValueError(f"epsilon deve estar em [0, 1], recebido {epsilon}")
        if update_target_every < 1:
            raise ValueError(f"update_target_every deve ser >= 1, recebido {update_target_every}")

        self.allow_numpy_fallback = bool(allow_numpy_fallback)
        self.gamma = float(gamma)
        self.batch_size = int(batch_size)
        self.buffer: deque[tuple[np.ndarray, int, float, np.ndarray, bool]] = deque(
            maxlen=int(buffer_size)
        )
        self.steps = 0
        self.update_target_every = int(update_target_every)
        self.epsilon = float(epsilon)
        self.seed = seed
        self.rng = random.Random(seed)

        if not TORCH_AVAILABLE:
            if not self.allow_numpy_fallback:
                raise ImportError(
                    "PyTorch (torch) não está instalado. Instale `torch` ou informe "
                    "`allow_numpy_fallback=True` para operar com a política determinística em NumPy."
                )
            if device is not None and device != "cpu":
                logger.warning(
                    "Dispositivo %r ignorado no modo numpy_fallback; usando CPU.",
                    device,
                )
            self.backend = "numpy_fallback"
            self.device: object = "cpu"
            self.q_net: Any = None
            self.target_net: Any = None
            self.optimizer: Any = None
            self.loss_fn: Any = None
            logger.warning(
                "NHSEDecider operando em modo explícito numpy_fallback "
                "(política determinística sem treino Double DQN)."
            )
            return

        self.backend = "torch"
        self.device = (
            torch.device(device)
            if device is not None
            else torch.device("cuda" if torch.cuda.is_available() else "cpu")
        )

        if seed is not None:
            with torch.random.fork_rng(devices=[]):
                torch.manual_seed(int(seed))
                self.q_net = NHSE_DQN(self.state_dim, 64, self.action_dim).to(self.device)
                self.target_net = NHSE_DQN(self.state_dim, 64, self.action_dim).to(self.device)
        else:
            self.q_net = NHSE_DQN(self.state_dim, 64, self.action_dim).to(self.device)
            self.target_net = NHSE_DQN(self.state_dim, 64, self.action_dim).to(self.device)
        self.target_net.load_state_dict(self.q_net.state_dict())
        self.target_net.eval()

        self.optimizer = torch.optim.Adam(self.q_net.parameters(), lr=lr)
        self.loss_fn = nn.MSELoss()

    # ------------------------------------------------------------------ #
    def _coerce_state(self, state: np.ndarray) -> np.ndarray:
        """Valida e converte o vetor de estado para float32 1D de tamanho state_dim."""
        arr = np.asarray(state, dtype=np.float32)
        if arr.ndim != 1 or arr.shape[0] != self.state_dim:
            raise ValueError(f"Estado deve ter formato ({self.state_dim},), recebido {arr.shape}")
        return arr

    def _act_numpy_fallback(self, state_arr: np.ndarray) -> int:
        """Política determinística em NumPy quando torch não está disponível."""
        if self.action_dim == 1:
            return 0
        phi = float(state_arr[0])
        enhancement = float(state_arr[3]) if self.state_dim >= 4 else float(np.mean(state_arr))
        kappa = float(self.nhse.kappa)

        if kappa < 0.7 and enhancement <= 1.0:
            action = 0
        elif kappa > 0.9:
            action = 1
        elif phi < 0.9 and self.action_dim > 2:
            action = 2
        elif phi > 0.98 and self.action_dim > 3:
            action = 3
        else:
            action = 0 if kappa < 1.0 else 1

        return int(action % self.action_dim)

    def act(self, state: np.ndarray, epsilon: float | None = None) -> int:
        """Seleção epsilon-greedy da ação em [0, action_dim)."""
        eps = self.epsilon if epsilon is None else float(epsilon)
        if not (0.0 <= eps <= 1.0):
            raise ValueError(f"epsilon deve estar em [0, 1], recebido {eps}")
        state_arr = self._coerce_state(state)
        if self.rng.random() < eps:
            return self.rng.randrange(0, self.action_dim)
        if self.backend == "numpy_fallback":
            return self._act_numpy_fallback(state_arr)

        state_t = torch.as_tensor(state_arr, dtype=torch.float32, device=self.device).unsqueeze(0)
        self.q_net.eval()
        with torch.inference_mode():
            q_values = self.q_net(state_t)
        return int(q_values.argmax(dim=1).item())

    def remember(
        self, state: np.ndarray, action: int, reward: float, next_state: np.ndarray, done: bool
    ) -> None:
        state_arr = self._coerce_state(state)
        next_state_arr = self._coerce_state(next_state)
        action_int = int(action)
        if not (0 <= action_int < self.action_dim):
            raise ValueError(f"action deve estar em [0, {self.action_dim}), recebido {action_int}")
        self.buffer.append(
            (
                state_arr,
                action_int,
                float(reward),
                next_state_arr,
                bool(done),
            )
        )

    def learn(self) -> float:
        """Um passo de Double DQN; retorna a perda MSE (ou 0.0 em numpy_fallback)."""
        if self.backend == "numpy_fallback":
            return 0.0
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
        loss = self.loss_fn(current_q, target)

        self.optimizer.zero_grad(set_to_none=True)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(self.q_net.parameters(), max_norm=10.0)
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

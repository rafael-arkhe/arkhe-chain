"""Backend opcional de física diferenciável 2D massa-mola acoplado a PyTorch (RC-M08).

Implementa ``DiffPhysicsBackendProtocol`` definido em
``reality_compiler.compiler_engine`` com importação estritamente lazy de ``torch``:
- O núcleo stdlib-only do ``reality_compiler`` permanece intacto quando ``torch`` não está
  instalado; qualquer invocação sem PyTorch falha fechado com
  ``DiffPhysicsBackendUnavailableError``.
- Executa simulação diferenciável 2D massa-mola (Euler semi-implícito) acoplada a um
  renderizador diferenciável de frames sintéticos 2D (blobs gaussianos) e otimização real
  por gradiente (PyTorch autograd / Adam) para recuperar rigidez, conectividade e parâmetros
  de tamanho (comprimento de repouso e raio das partículas).
- Quando ``freeze_size=True``, os tensores de tamanho são congelados (``requires_grad=False``),
  evidenciando falha fail-closed sob congelamento de tamanho incompatível.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import math
from collections.abc import Sequence
from typing import Any

from reality_compiler.compiler_engine import (
    DiffPhysicsBackendUnavailableError,
    DiffPhysicsConvergenceError,
    DiffPhysicsDiscoveryConfig,
    DiffPhysicsDiscoveryError,
    DiffPhysicsDiscoveryResult,
    EpistemicCategory,
    MassSpringFrame,
    MassSpringSpringEstimate,
    MassSpringTrajectorySpec,
    ReproducibilityMetadata,
)

_SOFTPLUS_EPS = 1e-6
_DIST_EPS = 1e-8
_BACKEND_MODEL_VERSION = "diff-physics-mass-spring-2d/v1"


def _inverse_softplus(value: float) -> float:
    """Inversa numericamente estável de ``softplus(x) = log(1 + exp(x))`` para ``value >= 0``."""
    clamped = max(float(value), _SOFTPLUS_EPS)
    if clamped > 20.0:
        return clamped
    return math.log(math.expm1(clamped))


def _compute_input_digest(
    spec: MassSpringTrajectorySpec,
    config: DiffPhysicsDiscoveryConfig,
) -> str:
    payload = {
        "num_frames": len(spec.frames),
        "frame_shape": list(spec.frame_shape),
        "initial_positions": [[float(x), float(y)] for x, y in spec.initial_positions],
        "initial_velocities": [[float(vx), float(vy)] for vx, vy in spec.initial_velocities],
        "masses": [float(m) for m in spec.masses],
        "dt": float(spec.dt),
        "damping": float(spec.damping),
        "grid_min": float(spec.grid_min),
        "grid_max": float(spec.grid_max),
        "frames_checksum": [
            round(sum(sum(row) for row in frame.pixels), 8) for frame in spec.frames
        ],
        "config": {
            "steps": config.steps,
            "learning_rate": float(config.learning_rate),
            "l1_sparsity": float(config.l1_sparsity),
            "connectivity_threshold": float(config.connectivity_threshold),
            "max_frame_mse": float(config.max_frame_mse),
            "initial_stiffness": float(config.initial_stiffness),
            "initial_rest_length": float(config.initial_rest_length),
            "initial_particle_radius": float(config.initial_particle_radius),
            "freeze_size": bool(config.freeze_size),
            "seed": config.seed,
        },
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class TorchDiffPhysicsBackend:
    """Backend opcional baseado em PyTorch para otimização diferenciável 2D massa-mola."""

    BACKEND_NAME = "pytorch_diff_physics"

    def is_available(self) -> bool:
        """Retorna ``True`` se o pacote opcional ``torch`` estiver disponível para importação."""
        return importlib.util.find_spec("torch") is not None

    @property
    def backend_name(self) -> str:
        return self.BACKEND_NAME

    def _require_torch(self) -> Any:
        if not self.is_available():
            raise DiffPhysicsBackendUnavailableError(
                "FAIL_CLOSED: backend opcional PyTorch não está instalado no ambiente atual; "
                "execute com o extra opcional de ML / job CI uv dedicado."
            )
        import torch  # type: ignore[import-not-found]

        return torch

    @staticmethod
    def _build_spatial_grid(
        torch: Any,
        *,
        height: int,
        width: int,
        grid_min: float,
        grid_max: float,
    ) -> tuple[Any, Any]:
        ys = torch.linspace(grid_min, grid_max, steps=height, dtype=torch.float64)
        xs = torch.linspace(grid_min, grid_max, steps=width, dtype=torch.float64)
        grid_y, grid_x = torch.meshgrid(ys, xs, indexing="ij")
        return grid_x, grid_y

    @staticmethod
    def _simulate_and_render(
        torch: Any,
        *,
        pos0: Any,
        vel0: Any,
        masses: Any,
        stiffness_matrix: Any,
        rest_length: Any,
        particle_radius: Any,
        num_frames: int,
        dt: float,
        damping: float,
        grid_x: Any,
        grid_y: Any,
    ) -> Any:
        """Executa rollout Euler semi-implícito 2D e renderiza sequência de frames sintéticos."""
        pos = pos0
        vel = vel0
        inv_two_r2 = 1.0 / (2.0 * particle_radius * particle_radius + _DIST_EPS)
        n_particles = pos.shape[0]
        off_diag_mask = 1.0 - torch.eye(n_particles, dtype=torch.float64)
        frames: list[Any] = []

        for step in range(num_frames):
            # Renderização diferenciável 2D: soma de blobs gaussianos centrados nas partículas
            dx_grid = grid_x.unsqueeze(0) - pos[:, 0].view(n_particles, 1, 1)
            dy_grid = grid_y.unsqueeze(0) - pos[:, 1].view(n_particles, 1, 1)
            dist_sq_grid = dx_grid * dx_grid + dy_grid * dy_grid
            frame = torch.exp(-dist_sq_grid * inv_two_r2).sum(dim=0)
            frames.append(frame)

            if step + 1 < num_frames:
                # Vetores entre pares: diff[i, j] = pos[j] - pos[i]
                diff = pos.unsqueeze(0) - pos.unsqueeze(1)
                dist = torch.sqrt((diff * diff).sum(dim=-1) + _DIST_EPS)
                direction = diff / dist.unsqueeze(-1)
                extension = dist - rest_length
                spring_forces = (
                    (stiffness_matrix * off_diag_mask * extension).unsqueeze(-1) * direction
                ).sum(dim=1)
                total_force = spring_forces - damping * vel
                acc = total_force / masses.unsqueeze(-1)
                vel = vel + dt * acc
                pos = pos + dt * vel

        return torch.stack(frames, dim=0)

    def render_synthetic_frames(
        self,
        *,
        initial_positions: Sequence[tuple[float, float]],
        initial_velocities: Sequence[tuple[float, float]],
        masses: Sequence[float],
        stiffness_matrix: Sequence[Sequence[float]],
        rest_length: float,
        particle_radius: float,
        num_frames: int,
        dt: float,
        damping: float = 0.05,
        frame_size: int = 16,
        grid_min: float = -2.0,
        grid_max: float = 2.0,
    ) -> MassSpringTrajectorySpec:
        """Gera sequência determinística de frames sintéticos 2D massa-mola (``is_synthetic=True``)."""
        torch = self._require_torch()

        n_particles = len(initial_positions)
        if n_particles < 2:
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: render_synthetic_frames exige ao menos 2 partículas."
            )
        if len(stiffness_matrix) != n_particles or any(
            len(row) != n_particles for row in stiffness_matrix
        ):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: stiffness_matrix deve ter dimensão (N, N) compatível com initial_positions."
            )
        if isinstance(num_frames, bool) or not isinstance(num_frames, int) or num_frames < 3:
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: num_frames deve ser inteiro >= 3.")
        if isinstance(frame_size, bool) or not isinstance(frame_size, int) or frame_size < 4:
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: frame_size deve ser inteiro >= 4.")
        if not math.isfinite(float(rest_length)) or float(rest_length) <= 0.0:
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: rest_length deve ser finito e > 0.")
        if not math.isfinite(float(particle_radius)) or float(particle_radius) <= 0.0:
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: particle_radius deve ser finito e > 0.")

        with torch.no_grad():
            pos0 = torch.tensor(
                [[float(x), float(y)] for x, y in initial_positions], dtype=torch.float64
            )
            vel0 = torch.tensor(
                [[float(vx), float(vy)] for vx, vy in initial_velocities], dtype=torch.float64
            )
            mass_t = torch.tensor([float(m) for m in masses], dtype=torch.float64)
            k_t = torch.tensor(
                [[float(val) for val in row] for row in stiffness_matrix], dtype=torch.float64
            )
            k_sym = 0.5 * (k_t + k_t.T)
            k_sym.fill_diagonal_(0.0)
            if bool((k_sym < 0.0).any().item()):
                raise DiffPhysicsDiscoveryError(
                    "FAIL_CLOSED: stiffness_matrix não pode conter rigidez negativa."
                )

            grid_x, grid_y = self._build_spatial_grid(
                torch,
                height=frame_size,
                width=frame_size,
                grid_min=float(grid_min),
                grid_max=float(grid_max),
            )
            rendered = self._simulate_and_render(
                torch,
                pos0=pos0,
                vel0=vel0,
                masses=mass_t,
                stiffness_matrix=k_sym,
                rest_length=torch.tensor(float(rest_length), dtype=torch.float64),
                particle_radius=torch.tensor(float(particle_radius), dtype=torch.float64),
                num_frames=num_frames,
                dt=float(dt),
                damping=float(damping),
                grid_x=grid_x,
                grid_y=grid_y,
            )

        rendered_list = rendered.tolist()
        frames = tuple(
            MassSpringFrame(
                time_step=t,
                pixels=tuple(tuple(float(v) for v in row) for row in rendered_list[t]),
            )
            for t in range(num_frames)
        )
        return MassSpringTrajectorySpec(
            frames=frames,
            initial_positions=tuple((float(x), float(y)) for x, y in initial_positions),
            initial_velocities=tuple((float(vx), float(vy)) for vx, vy in initial_velocities),
            masses=tuple(float(m) for m in masses),
            dt=float(dt),
            damping=float(damping),
            grid_min=float(grid_min),
            grid_max=float(grid_max),
            is_synthetic=True,
        )

    def discover_mass_spring(
        self,
        spec: MassSpringTrajectorySpec,
        config: DiffPhysicsDiscoveryConfig | None = None,
    ) -> DiffPhysicsDiscoveryResult:
        """Otimiza rigidez, conectividade e tamanho via gradiente real (PyTorch autograd)."""
        torch = self._require_torch()
        if not isinstance(spec, MassSpringTrajectorySpec):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: spec deve ser uma instância válida de MassSpringTrajectorySpec."
            )
        cfg = config if config is not None else DiffPhysicsDiscoveryConfig()
        if not isinstance(cfg, DiffPhysicsDiscoveryConfig):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: config deve ser uma instância válida de DiffPhysicsDiscoveryConfig."
            )

        torch.manual_seed(cfg.seed)
        n_particles = spec.num_particles
        height, width = spec.frame_shape
        num_frames = len(spec.frames)

        target_frames = torch.tensor(
            [[[float(px) for px in row] for row in frame.pixels] for frame in spec.frames],
            dtype=torch.float64,
        )
        pos0 = torch.tensor(
            [[float(x), float(y)] for x, y in spec.initial_positions], dtype=torch.float64
        )
        vel0 = torch.tensor(
            [[float(vx), float(vy)] for vx, vy in spec.initial_velocities], dtype=torch.float64
        )
        masses = torch.tensor([float(m) for m in spec.masses], dtype=torch.float64)
        grid_x, grid_y = self._build_spatial_grid(
            torch,
            height=height,
            width=width,
            grid_min=float(spec.grid_min),
            grid_max=float(spec.grid_max),
        )

        tri_i, tri_j = torch.triu_indices(n_particles, n_particles, offset=1)
        num_pairs = int(tri_i.numel())
        raw_init = _inverse_softplus(cfg.initial_stiffness)
        raw_stiffness = torch.full(
            (num_pairs,),
            raw_init,
            dtype=torch.float64,
            requires_grad=True,
        )
        log_rest_length = torch.tensor(
            math.log(float(cfg.initial_rest_length)),
            dtype=torch.float64,
            requires_grad=not cfg.freeze_size,
        )
        log_particle_radius = torch.tensor(
            math.log(float(cfg.initial_particle_radius)),
            dtype=torch.float64,
            requires_grad=not cfg.freeze_size,
        )

        param_groups: list[dict[str, Any]] = [
            {"params": [raw_stiffness], "lr": float(cfg.learning_rate)}
        ]
        all_params: list[Any] = [raw_stiffness]
        if not cfg.freeze_size:
            param_groups.append(
                {
                    "params": [log_rest_length, log_particle_radius],
                    "lr": float(cfg.learning_rate) * 0.25,
                }
            )
            all_params.extend([log_rest_length, log_particle_radius])
        optimizer = torch.optim.Adam(param_groups)

        def _assemble_stiffness() -> tuple[Any, Any]:
            pair_k = torch.nn.functional.softplus(raw_stiffness)
            mat = torch.zeros((n_particles, n_particles), dtype=torch.float64)
            mat[tri_i, tri_j] = pair_k
            mat[tri_j, tri_i] = pair_k
            return pair_k, mat

        with torch.no_grad():
            _, init_k_mat = _assemble_stiffness()
            init_pred = self._simulate_and_render(
                torch,
                pos0=pos0,
                vel0=vel0,
                masses=masses,
                stiffness_matrix=init_k_mat,
                rest_length=torch.exp(log_rest_length),
                particle_radius=torch.exp(log_particle_radius),
                num_frames=num_frames,
                dt=float(spec.dt),
                damping=float(spec.damping),
                grid_x=grid_x,
                grid_y=grid_y,
            )
            initial_frame_mse = float(torch.mean((init_pred - target_frames) ** 2).item())

        max_size_grad_norm = 0.0

        def _compute_loss_and_backward(horizon: int) -> Any:
            nonlocal max_size_grad_norm
            pair_k, k_mat = _assemble_stiffness()
            rest_len_t = torch.exp(log_rest_length)
            radius_t = torch.exp(log_particle_radius)
            pred_frames = self._simulate_and_render(
                torch,
                pos0=pos0,
                vel0=vel0,
                masses=masses,
                stiffness_matrix=k_mat,
                rest_length=rest_len_t,
                particle_radius=radius_t,
                num_frames=horizon,
                dt=float(spec.dt),
                damping=float(spec.damping),
                grid_x=grid_x,
                grid_y=grid_y,
            )
            frame_mse = torch.mean((pred_frames - target_frames[:horizon]) ** 2)
            loss = frame_mse + float(cfg.l1_sparsity) * pair_k.sum()
            if not bool(torch.isfinite(loss).item()):
                raise DiffPhysicsConvergenceError(
                    "FAIL_CLOSED: perda não finita detectada durante otimização diferenciável 2D."
                )
            loss.backward()
            if not cfg.freeze_size:
                g_rest = (
                    float(log_rest_length.grad.abs().item())
                    if log_rest_length.grad is not None
                    else 0.0
                )
                g_rad = (
                    float(log_particle_radius.grad.abs().item())
                    if log_particle_radius.grad is not None
                    else 0.0
                )
                grad_norm = math.hypot(g_rest, g_rad)
                if grad_norm > max_size_grad_norm:
                    max_size_grad_norm = grad_norm
            return loss

        adam_steps = cfg.steps if cfg.steps < 20 else max(1, int(cfg.steps * 0.75))
        lbfgs_steps = cfg.steps - adam_steps

        # Currículo temporal (horizonte curto -> médio -> completo) para evitar mínimos locais
        # de separação de blobs gaussianos no espaço de pixels.
        stage1_end = max(1, adam_steps // 4)
        stage2_end = max(stage1_end, adam_steps // 2)
        short_horizon = max(3, min(num_frames, max(5, num_frames // 2)))
        med_horizon = max(short_horizon, min(num_frames, (3 * num_frames) // 4))

        for step_idx in range(adam_steps):
            if step_idx < stage1_end:
                horizon = short_horizon
            elif step_idx < stage2_end:
                horizon = med_horizon
            else:
                horizon = num_frames
            optimizer.zero_grad()
            _compute_loss_and_backward(horizon)
            optimizer.step()

        if lbfgs_steps > 0:
            lbfgs = torch.optim.LBFGS(
                all_params,
                lr=0.8,
                max_iter=1,
                history_size=20,
                line_search_fn="strong_wolfe",
            )

            def _closure() -> Any:
                lbfgs.zero_grad()
                return _compute_loss_and_backward(num_frames)

            for _ in range(lbfgs_steps):
                lbfgs.step(_closure)

        with torch.no_grad():
            final_pair_k, final_k_mat = _assemble_stiffness()
            final_rest_len = float(torch.exp(log_rest_length).item())
            final_radius = float(torch.exp(log_particle_radius).item())
            final_pred = self._simulate_and_render(
                torch,
                pos0=pos0,
                vel0=vel0,
                masses=masses,
                stiffness_matrix=final_k_mat,
                rest_length=torch.tensor(final_rest_len, dtype=torch.float64),
                particle_radius=torch.tensor(final_radius, dtype=torch.float64),
                num_frames=num_frames,
                dt=float(spec.dt),
                damping=float(spec.damping),
                grid_x=grid_x,
                grid_y=grid_y,
            )
            final_frame_mse = float(torch.mean((final_pred - target_frames) ** 2).item())

        k_rows = final_k_mat.tolist()
        stiffness_matrix = tuple(tuple(float(val) for val in row) for row in k_rows)
        adjacency_matrix = tuple(
            tuple(
                (i != j) and (stiffness_matrix[i][j] >= float(cfg.connectivity_threshold))
                for j in range(n_particles)
            )
            for i in range(n_particles)
        )
        pair_k_vals = final_pair_k.tolist()
        tri_i_list = tri_i.tolist()
        tri_j_list = tri_j.tolist()
        springs = tuple(
            MassSpringSpringEstimate(
                particle_i=int(i_idx),
                particle_j=int(j_idx),
                stiffness=float(k_val),
                connected=float(k_val) >= float(cfg.connectivity_threshold),
                rest_length=final_rest_len,
            )
            for i_idx, j_idx, k_val in zip(tri_i_list, tri_j_list, pair_k_vals, strict=True)
        )

        converged = math.isfinite(final_frame_mse) and (final_frame_mse <= float(cfg.max_frame_mse))
        repro_params: tuple[tuple[str, float], ...] = (
            ("rest_length", final_rest_len),
            ("particle_radius", final_radius),
            ("final_frame_mse", final_frame_mse),
            *(
                (f"k_{spring.particle_i}_{spring.particle_j}", spring.stiffness)
                for spring in springs
            ),
        )
        repro_meta = ReproducibilityMetadata(
            seed=cfg.seed,
            model_version=_BACKEND_MODEL_VERSION,
            parameters=repro_params,
            input_digest_sha256=_compute_input_digest(spec, cfg),
        )
        result = DiffPhysicsDiscoveryResult(
            backend=self.BACKEND_NAME,
            converged=converged,
            steps_executed=cfg.steps,
            initial_frame_mse=initial_frame_mse,
            final_frame_mse=final_frame_mse,
            estimated_rest_length=final_rest_len,
            estimated_particle_radius=final_radius,
            freeze_size=cfg.freeze_size,
            size_grad_norm=max_size_grad_norm,
            springs=springs,
            stiffness_matrix=stiffness_matrix,
            adjacency_matrix=adjacency_matrix,
            is_synthetic=True,
            epistemic_category=EpistemicCategory.PREDICTION.value,
            reproducibility_metadata=repro_meta,
        )

        if not converged and cfg.fail_on_non_convergence:
            raise DiffPhysicsConvergenceError(
                "FAIL_CLOSED: otimização diferenciável 2D massa-mola não convergiu "
                f"(final_frame_mse={final_frame_mse:.6g} > max_frame_mse={cfg.max_frame_mse:.6g}, "
                f"freeze_size={cfg.freeze_size}).",
                result=result,
            )

        return result


__all__ = ["TorchDiffPhysicsBackend"]

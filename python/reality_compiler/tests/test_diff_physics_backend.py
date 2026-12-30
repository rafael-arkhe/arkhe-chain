"""Testes de contrato e integração do backend opcional de física diferenciável 2D massa-mola.

Valida:
1. Conformidade com `DifferentiablePhysicsDiscoveryProtocol` e disciplina epistêmica (`is_synthetic=True`).
2. Rejeição fail-closed quando PyTorch está ausente ou quando entradas/frames são inválidos.
3. Convergência real por gradiente (PyTorch autograd) de rigidez e conectividade em trajetórias
   2D massa-mola reconstruídas a partir de sequências de frames sintéticos.
4. Falha determinística fail-closed sob congelamento de tamanho (`freeze_size=True` com tamanho
   incompatível congelado sem gradiente).
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from reality_compiler.compiler_engine import (
    DifferentiablePhysicsDiscoveryProtocol,
    DiffPhysicsBackendUnavailableError,
    DiffPhysicsConvergenceError,
    DiffPhysicsDiscoveryConfig,
    DiffPhysicsDiscoveryError,
    EpistemicCategory,
    MassSpringFrame,
    MassSpringTrajectorySpec,
)
from reality_compiler.diff_physics_backend import TorchDiffPhysicsBackend


def _require_torch_backend() -> TorchDiffPhysicsBackend:
    backend = TorchDiffPhysicsBackend()
    if backend.is_available():
        return backend
    if os.environ.get("ARKHE_REQUIRE_DIFF_PHYSICS_BACKEND") == "1":
        pytest.fail(
            "FAIL_CLOSED: ARKHE_REQUIRE_DIFF_PHYSICS_BACKEND=1 exige PyTorch disponível no ambiente."
        )
    pytest.skip("Backend opcional PyTorch indisponível no ambiente stdlib-only.")
    raise DiffPhysicsBackendUnavailableError("Backend opcional PyTorch indisponível.")


def _build_minimal_valid_spec() -> MassSpringTrajectorySpec:
    frame_pixels = ((0.1, 0.2), (0.3, 0.4))
    frames = tuple(MassSpringFrame(time_step=t, pixels=frame_pixels) for t in range(4))
    return MassSpringTrajectorySpec(
        frames=frames,
        initial_positions=((-0.5, 0.0), (0.5, 0.0)),
        initial_velocities=((0.0, 0.0), (0.0, 0.0)),
        masses=(1.0, 1.0),
        dt=0.04,
        damping=0.05,
        grid_min=-2.0,
        grid_max=2.0,
        is_synthetic=True,
    )


def test_backend_implements_protocol_and_reports_canonical_name() -> None:
    backend = TorchDiffPhysicsBackend()
    assert isinstance(backend, DifferentiablePhysicsDiscoveryProtocol)
    assert backend.backend_name == "pytorch_diff_physics"


def test_contracts_reject_non_synthetic_and_malformed_specs_fail_closed() -> None:
    frame_pixels = ((0.1, 0.2), (0.3, 0.4))
    frames = tuple(MassSpringFrame(time_step=t, pixels=frame_pixels) for t in range(3))

    with pytest.raises(DiffPhysicsDiscoveryError, match="is_synthetic=True"):
        MassSpringTrajectorySpec(
            frames=frames,
            initial_positions=((-0.5, 0.0), (0.5, 0.0)),
            initial_velocities=((0.0, 0.0), (0.0, 0.0)),
            masses=(1.0, 1.0),
            dt=0.04,
            is_synthetic=False,
        )

    with pytest.raises(DiffPhysicsDiscoveryError, match="ao menos 3 frames"):
        MassSpringTrajectorySpec(
            frames=frames[:2],
            initial_positions=((-0.5, 0.0), (0.5, 0.0)),
            initial_velocities=((0.0, 0.0), (0.0, 0.0)),
            masses=(1.0, 1.0),
            dt=0.04,
        )

    with pytest.raises(DiffPhysicsDiscoveryError, match="não finito"):
        MassSpringFrame(time_step=0, pixels=((0.0, float("nan")), (0.1, 0.2)))


def test_backend_fails_closed_when_torch_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    backend = TorchDiffPhysicsBackend()
    monkeypatch.setattr(backend, "is_available", lambda: False)
    spec = _build_minimal_valid_spec()

    with pytest.raises(DiffPhysicsBackendUnavailableError, match="PyTorch"):
        backend.discover_mass_spring(spec)

    with pytest.raises(DiffPhysicsBackendUnavailableError, match="PyTorch"):
        backend.render_synthetic_frames(
            initial_positions=((-0.5, 0.0), (0.5, 0.0)),
            initial_velocities=((0.0, 0.0), (0.0, 0.0)),
            masses=(1.0, 1.0),
            stiffness_matrix=((0.0, 6.0), (6.0, 0.0)),
            rest_length=0.8,
            particle_radius=0.25,
            num_frames=4,
            dt=0.04,
        )


def _generate_three_particle_spring_chain(
    backend: TorchDiffPhysicsBackend,
) -> tuple[MassSpringTrajectorySpec, dict[str, Any]]:
    """Sistema 2D com 3 partículas: molas reais em (0, 1) k=12.0 e (1, 2) k=7.0; (0, 2) desconectado."""
    true_stiffness = (
        (0.0, 12.0, 0.0),
        (12.0, 0.0, 7.0),
        (0.0, 7.0, 0.0),
    )
    true_rest_length = 0.85
    true_radius = 0.24
    spec = backend.render_synthetic_frames(
        initial_positions=((-0.95, -0.45), (0.05, 0.85), (0.95, -0.35)),
        initial_velocities=((0.15, -0.10), (0.0, 0.15), (-0.12, -0.10)),
        masses=(1.0, 1.0, 1.0),
        stiffness_matrix=true_stiffness,
        rest_length=true_rest_length,
        particle_radius=true_radius,
        num_frames=14,
        dt=0.045,
        damping=0.04,
        frame_size=16,
        grid_min=-2.0,
        grid_max=2.0,
    )
    ground_truth = {
        "stiffness": true_stiffness,
        "adjacency": (
            (False, True, False),
            (True, False, True),
            (False, True, False),
        ),
        "rest_length": true_rest_length,
        "particle_radius": true_radius,
    }
    return spec, ground_truth


def test_diff_physics_converges_stiffness_connectivity_and_size_from_synthetic_frames() -> None:
    backend = _require_torch_backend()
    spec, truth = _generate_three_particle_spring_chain(backend)

    config = DiffPhysicsDiscoveryConfig(
        steps=220,
        learning_rate=0.12,
        l1_sparsity=1e-6,
        connectivity_threshold=2.0,
        max_frame_mse=1e-3,
        initial_stiffness=4.0,
        initial_rest_length=1.15,
        initial_particle_radius=0.34,
        freeze_size=False,
        fail_on_non_convergence=True,
        seed=42,
    )
    result = backend.discover_mass_spring(spec, config)

    assert result.backend == "pytorch_diff_physics"
    assert result.converged is True
    assert result.freeze_size is False
    assert result.is_synthetic is True
    assert result.epistemic_category == EpistemicCategory.PREDICTION.value
    assert result.reproducibility_metadata.seed == 42
    assert len(result.reproducibility_metadata.input_digest_sha256) == 64

    # Convergência real de reconstrução de frames sintéticos
    assert result.final_frame_mse < result.initial_frame_mse * 0.01
    assert result.final_frame_mse <= config.max_frame_mse
    assert result.size_grad_norm > 0.0

    # Recuperação exata da conectividade (arestas presentes vs. ausentes)
    assert result.adjacency_matrix == truth["adjacency"]

    # Recuperação de rigidez e tamanho dentro de tolerância
    est_k = result.stiffness_matrix
    assert abs(est_k[0][1] - 12.0) < 1.2
    assert abs(est_k[1][2] - 7.0) < 1.2
    assert est_k[0][2] < 1.0
    assert abs(result.estimated_rest_length - truth["rest_length"]) < 0.12
    assert abs(result.estimated_particle_radius - truth["particle_radius"]) < 0.04


def test_diff_physics_fails_closed_under_size_freeze_with_mismatched_size() -> None:
    backend = _require_torch_backend()
    spec, _truth = _generate_three_particle_spring_chain(backend)

    # Congela tamanho em valores incompatíveis (rest_length e particle_radius congelados)
    frozen_config_report = DiffPhysicsDiscoveryConfig(
        steps=120,
        learning_rate=0.10,
        l1_sparsity=1e-4,
        connectivity_threshold=2.0,
        max_frame_mse=1e-3,
        initial_stiffness=4.0,
        initial_rest_length=1.75,
        initial_particle_radius=0.58,
        freeze_size=True,
        fail_on_non_convergence=False,
        seed=42,
    )
    frozen_result = backend.discover_mass_spring(spec, frozen_config_report)

    assert frozen_result.freeze_size is True
    assert frozen_result.size_grad_norm == 0.0
    assert frozen_result.estimated_rest_length == pytest.approx(1.75, abs=1e-9)
    assert frozen_result.estimated_particle_radius == pytest.approx(0.58, abs=1e-9)
    assert frozen_result.converged is False
    assert frozen_result.final_frame_mse > frozen_config_report.max_frame_mse

    # Com fail_on_non_convergence=True (padrão), deve falhar fechado lançando DiffPhysicsConvergenceError
    frozen_config_fail_closed = DiffPhysicsDiscoveryConfig(
        steps=120,
        learning_rate=0.10,
        l1_sparsity=1e-4,
        connectivity_threshold=2.0,
        max_frame_mse=1e-3,
        initial_stiffness=4.0,
        initial_rest_length=1.75,
        initial_particle_radius=0.58,
        freeze_size=True,
        fail_on_non_convergence=True,
        seed=42,
    )
    with pytest.raises(DiffPhysicsConvergenceError, match="freeze_size=True") as exc_info:
        backend.discover_mass_spring(spec, frozen_config_fail_closed)
    assert exc_info.value.result is not None
    assert exc_info.value.result.converged is False
    assert exc_info.value.result.size_grad_norm == 0.0

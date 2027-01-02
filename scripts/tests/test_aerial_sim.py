"""Testes de contrato, hardening container e integração 3D de simulação aérea (`ops/aerial-sim`)."""

from __future__ import annotations

import importlib.util
import json
import math
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
AERIAL_SIM_DIR = REPO_ROOT / "ops" / "aerial-sim"
DOCKERFILE_PATH = AERIAL_SIM_DIR / "Dockerfile.aerial-sim"
COMPOSE_PATH = AERIAL_SIM_DIR / "docker-compose.aerial-sim.yml"
CONTRACT_PATH = AERIAL_SIM_DIR / "contract.py"
RUNNER_PATH = AERIAL_SIM_DIR / "run_episode.py"
SCHEMA_PATH = AERIAL_SIM_DIR / "episode-contract.schema.json"

_CONTRACT_SPEC = importlib.util.spec_from_file_location("aerial_sim_contract", CONTRACT_PATH)
assert _CONTRACT_SPEC is not None and _CONTRACT_SPEC.loader is not None
contract_mod: Any = importlib.util.module_from_spec(_CONTRACT_SPEC)
sys.modules["aerial_sim_contract"] = contract_mod
sys.modules["contract"] = contract_mod
_CONTRACT_SPEC.loader.exec_module(contract_mod)

_RUNNER_SPEC = importlib.util.spec_from_file_location("aerial_sim_runner", RUNNER_PATH)
assert _RUNNER_SPEC is not None and _RUNNER_SPEC.loader is not None
runner_mod: Any = importlib.util.module_from_spec(_RUNNER_SPEC)
sys.modules["aerial_sim_runner"] = runner_mod
_RUNNER_SPEC.loader.exec_module(runner_mod)

try:
    import gym_pybullet_drones  # noqa: F401
    import pybullet  # noqa: F401

    HAS_GYM_PYBULLET_DRONES = True
except ModuleNotFoundError:
    HAS_GYM_PYBULLET_DRONES = False


class _DeterministicPointMassBackend:
    """Backend físico 3D determinístico em stdlib para validar o contrato e corte de empuxo sem PyBullet."""

    backend_name = "stdlib-deterministic-3d-test-backend"

    def __init__(self) -> None:
        self._pos = [0.0, 0.0, 0.5]
        self._vel = [0.0, 0.0, 0.0]
        self._rpy = [0.0, 0.0, 0.0]
        self._dt = 1.0 / 48.0
        self._hover_rpm = 14_500.0

    def _snapshot(self) -> Any:
        return runner_mod.DroneState(
            position_m=(self._pos[0], self._pos[1], self._pos[2]),
            quaternion_xyzw=(0.0, 0.0, 0.0, 1.0),
            rpy_rad=(self._rpy[0], self._rpy[1], self._rpy[2]),
            velocity_mps=(self._vel[0], self._vel[1], self._vel[2]),
            ang_vel_radps=(0.0, 0.0, 0.0),
        )

    def reset(self, contract: Any) -> Any:
        self._pos = list(contract.initial_xyz)
        self._vel = [0.0, 0.0, 0.0]
        self._rpy = [0.0, 0.0, 0.0]
        self._dt = 1.0 / float(contract.ctrl_freq_hz)
        return self._snapshot()

    def compute_nominal_rpm(
        self,
        *,
        contract: Any,
        state: Any,
        target_pos: tuple[float, float, float],
        target_vel: tuple[float, float, float],
        ctrl_dt: float,
    ) -> tuple[float, float, float, float]:
        del target_vel, ctrl_dt
        err_z = target_pos[2] - state.position_m[2]
        vz = state.velocity_mps[2]
        rpm = max(5000.0, min(21_000.0, self._hover_rpm + 2500.0 * err_z - 1200.0 * vz))
        return (rpm, rpm, rpm, rpm)

    def step(self, commanded_rpm: tuple[float, float, float, float]) -> Any:
        mean_rpm = sum(commanded_rpm) / 4.0
        gravity = 9.81
        thrust_accel = gravity * ((mean_rpm / self._hover_rpm) ** 2)
        az = thrust_accel - gravity
        self._vel[2] += az * self._dt
        self._pos[2] = max(0.0, self._pos[2] + self._vel[2] * self._dt)
        if self._pos[2] == 0.0 and self._vel[2] < 0.0:
            self._vel[2] = 0.0
        return self._snapshot()

    def close(self) -> None:
        return None


class TestAerialSimContainerHardening(unittest.TestCase):
    """Valida pinagem por digest SHA-256, non-root, ausência de segredos e hardening Compose."""

    def test_dockerfile_pins_all_from_stages_by_sha256_and_enforces_non_root(self) -> None:
        text = DOCKERFILE_PATH.read_text(encoding="utf-8")
        from_lines = [
            line.strip() for line in text.splitlines() if line.strip().upper().startswith("FROM ")
        ]
        self.assertGreaterEqual(
            len(from_lines), 2, "Esperado build multi-stage em Dockerfile.aerial-sim"
        )
        digest_re = re.compile(r"@sha256:[0-9a-f]{64}\b")
        for line in from_lines:
            with self.subTest(from_line=line):
                self.assertRegex(
                    line,
                    digest_re,
                    f"Instrução FROM deve estar pinada por digest SHA-256 imutável: {line}",
                )

        # Commit SHA-40 do gym-pybullet-drones
        self.assertRegex(text, r"ARG\s+GYM_PYBULLET_DRONES_SHA=[0-9a-f]{40}\b")
        # Usuário não-root e HEALTHCHECK obrigatórios
        self.assertRegex(text, r"(?m)^USER\s+arkhe\s*$")
        self.assertNotRegex(text, r"(?m)^USER\s+root\s*$")
        self.assertRegex(text, r"(?m)^HEALTHCHECK\s+")

    def test_dockerfile_and_compose_contain_no_secrets_and_enforce_hardening(self) -> None:
        secret_pattern = re.compile(
            r"(?i)(?:api[_-]?key|secret[_-]?key|private[_-]?key|password|bearer\s+[a-z0-9._-]+|ghp_[a-z0-9]+)"
        )
        for path in (DOCKERFILE_PATH, COMPOSE_PATH):
            content = path.read_text(encoding="utf-8")
            with self.subTest(file=path.name):
                self.assertIsNone(
                    secret_pattern.search(content),
                    f"Possível segredo encontrado em {path}",
                )

        compose_text = COMPOSE_PATH.read_text(encoding="utf-8")
        self.assertIn("no-new-privileges:true", compose_text)
        self.assertIn("read_only: true", compose_text)
        self.assertIn("cap_drop:", compose_text)
        self.assertIn("- ALL", compose_text)
        self.assertIn('user: "10001:10001"', compose_text)
        self.assertIn("127.0.0.1:", compose_text)

    def test_json_schema_file_is_valid_json(self) -> None:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["$defs"]["EpisodeInputContract"]["additionalProperties"], False)
        self.assertEqual(schema["$defs"]["EpisodeOutputContract"]["additionalProperties"], False)


class TestEpisodeContractFailClosed(unittest.TestCase):
    """Testes negativos e fail-closed do contrato de entrada/saída de episódio."""

    def test_default_input_contract_roundtrip_and_deterministic_hash(self) -> None:
        c1 = contract_mod.EpisodeInputContract()
        c2 = contract_mod.EpisodeInputContract.from_dict(c1.to_dict())
        self.assertEqual(c1, c2)
        self.assertEqual(
            contract_mod.compute_payload_sha256(c1.to_dict()),
            contract_mod.compute_payload_sha256(c2.to_dict()),
        )

    def test_rejects_unknown_fields_and_invalid_parameters_fail_closed(self) -> None:
        base = contract_mod.EpisodeInputContract().to_dict()
        invalid_cases: list[dict[str, Any]] = [
            {**base, "unexpected_field": 123},
            {**base, "seed": -1},
            {**base, "seed": True},
            {**base, "control_mode": "acro"},
            {**base, "trajectory": "flip"},
            {**base, "sim_freq_hz": 250, "ctrl_freq_hz": 48},
            {**base, "steps": 0},
            {**base, "link_loss_step": base["steps"]},
            {**base, "link_loss_step": -5},
            {**base, "target_altitude_m": float("nan")},
            {**base, "max_tilt_rad": float("inf")},
            {**base, "initial_xyz": [0.0, 0.0, 0.01]},
        ]
        for payload in invalid_cases:
            with self.subTest(payload=payload):
                with self.assertRaises(ValueError):
                    contract_mod.EpisodeInputContract.from_dict(payload)

    def test_parse_strict_json_object_rejects_nan_and_duplicate_keys(self) -> None:
        for bad_raw in ('{"seed": NaN}', '{"seed": 1, "seed": 2}', '["not-object"]'):
            with self.subTest(raw=bad_raw):
                with self.assertRaises(ValueError):
                    contract_mod.parse_strict_json_object(bad_raw, source="unit-test")

    def test_failsafe_summary_rejects_non_null_telemetry_or_verified_when_not_injected(
        self,
    ) -> None:
        base_kwargs: dict[str, Any] = {
            "injected": False,
            "link_loss_step": None,
            "first_cutoff_step": None,
            "cutoff_latency_steps": None,
            "max_rpm_after_link_loss": None,
            "altitude_at_link_loss_m": None,
            "min_altitude_after_link_loss_m": None,
            "altitude_drop_m": None,
            "thrust_cutoff_verified": False,
        }
        valid_summary = contract_mod.FailsafeSummary(**base_kwargs)
        self.assertFalse(valid_summary.injected)
        self.assertFalse(valid_summary.thrust_cutoff_verified)

        invalid_overrides: list[dict[str, Any]] = [
            {"thrust_cutoff_verified": True},
            {"link_loss_step": 0},
            {"first_cutoff_step": 0},
            {"cutoff_latency_steps": 0},
            {"max_rpm_after_link_loss": 0.0},
            {"altitude_at_link_loss_m": 1.0},
            {"min_altitude_after_link_loss_m": 0.0},
            {"altitude_drop_m": 0.0},
        ]
        for override in invalid_overrides:
            with self.subTest(override=override):
                with self.assertRaises(ValueError):
                    contract_mod.FailsafeSummary(**{**base_kwargs, **override})

    def test_failsafe_summary_rejects_inconsistent_fields_fail_closed(self) -> None:
        valid_uninjected = contract_mod.FailsafeSummary(
            injected=False,
            link_loss_step=None,
            first_cutoff_step=None,
            cutoff_latency_steps=None,
            max_rpm_after_link_loss=None,
            altitude_at_link_loss_m=None,
            min_altitude_after_link_loss_m=None,
            altitude_drop_m=None,
            thrust_cutoff_verified=False,
        )
        self.assertFalse(valid_uninjected.injected)

        valid_injected = contract_mod.FailsafeSummary(
            injected=True,
            link_loss_step=10,
            first_cutoff_step=10,
            cutoff_latency_steps=0,
            max_rpm_after_link_loss=0.0,
            altitude_at_link_loss_m=1.2,
            min_altitude_after_link_loss_m=0.5,
            altitude_drop_m=0.7,
            thrust_cutoff_verified=True,
        )
        self.assertTrue(valid_injected.thrust_cutoff_verified)

        invalid_kwargs_cases: list[tuple[str, dict[str, Any]]] = [
            (
                "uninjected_with_verified_true",
                {
                    "injected": False,
                    "link_loss_step": None,
                    "first_cutoff_step": None,
                    "cutoff_latency_steps": None,
                    "max_rpm_after_link_loss": None,
                    "altitude_at_link_loss_m": None,
                    "min_altitude_after_link_loss_m": None,
                    "altitude_drop_m": None,
                    "thrust_cutoff_verified": True,
                },
            ),
            (
                "uninjected_with_max_rpm",
                {
                    "injected": False,
                    "link_loss_step": None,
                    "first_cutoff_step": None,
                    "cutoff_latency_steps": None,
                    "max_rpm_after_link_loss": 0.0,
                    "altitude_at_link_loss_m": None,
                    "min_altitude_after_link_loss_m": None,
                    "altitude_drop_m": None,
                    "thrust_cutoff_verified": False,
                },
            ),
            (
                "uninjected_with_cutoff_latency",
                {
                    "injected": False,
                    "link_loss_step": None,
                    "first_cutoff_step": None,
                    "cutoff_latency_steps": 0,
                    "max_rpm_after_link_loss": None,
                    "altitude_at_link_loss_m": None,
                    "min_altitude_after_link_loss_m": None,
                    "altitude_drop_m": None,
                    "thrust_cutoff_verified": False,
                },
            ),
            (
                "first_cutoff_before_link_loss",
                {
                    "injected": True,
                    "link_loss_step": 10,
                    "first_cutoff_step": 9,
                    "cutoff_latency_steps": 0,
                    "max_rpm_after_link_loss": 0.0,
                    "altitude_at_link_loss_m": 1.0,
                    "min_altitude_after_link_loss_m": 0.5,
                    "altitude_drop_m": 0.5,
                    "thrust_cutoff_verified": False,
                },
            ),
            (
                "latency_mismatch",
                {
                    "injected": True,
                    "link_loss_step": 10,
                    "first_cutoff_step": 12,
                    "cutoff_latency_steps": 0,
                    "max_rpm_after_link_loss": 0.0,
                    "altitude_at_link_loss_m": 1.0,
                    "min_altitude_after_link_loss_m": 0.5,
                    "altitude_drop_m": 0.5,
                    "thrust_cutoff_verified": False,
                },
            ),
            (
                "latency_present_without_first_cutoff",
                {
                    "injected": True,
                    "link_loss_step": 10,
                    "first_cutoff_step": None,
                    "cutoff_latency_steps": 0,
                    "max_rpm_after_link_loss": 1200.0,
                    "altitude_at_link_loss_m": 1.0,
                    "min_altitude_after_link_loss_m": 0.8,
                    "altitude_drop_m": 0.2,
                    "thrust_cutoff_verified": False,
                },
            ),
            (
                "altitude_drop_inconsistent",
                {
                    "injected": True,
                    "link_loss_step": 10,
                    "first_cutoff_step": 10,
                    "cutoff_latency_steps": 0,
                    "max_rpm_after_link_loss": 0.0,
                    "altitude_at_link_loss_m": 1.0,
                    "min_altitude_after_link_loss_m": 0.5,
                    "altitude_drop_m": 0.1,
                    "thrust_cutoff_verified": True,
                },
            ),
            (
                "verified_true_with_nonzero_rpm",
                {
                    "injected": True,
                    "link_loss_step": 10,
                    "first_cutoff_step": 10,
                    "cutoff_latency_steps": 0,
                    "max_rpm_after_link_loss": 500.0,
                    "altitude_at_link_loss_m": 1.0,
                    "min_altitude_after_link_loss_m": 0.5,
                    "altitude_drop_m": 0.5,
                    "thrust_cutoff_verified": True,
                },
            ),
            (
                "verified_true_with_delayed_cutoff",
                {
                    "injected": True,
                    "link_loss_step": 10,
                    "first_cutoff_step": 11,
                    "cutoff_latency_steps": 1,
                    "max_rpm_after_link_loss": 0.0,
                    "altitude_at_link_loss_m": 1.0,
                    "min_altitude_after_link_loss_m": 0.5,
                    "altitude_drop_m": 0.5,
                    "thrust_cutoff_verified": True,
                },
            ),
        ]
        for label, kwargs in invalid_kwargs_cases:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    contract_mod.FailsafeSummary(**kwargs)


class TestAerialSimContract(unittest.TestCase):
    """Testes consumidores fail-closed da disciplina AACA/F0.1 e de EpisodeOutputContract."""

    @staticmethod
    def _sample(
        step: int,
        *,
        rpm: tuple[float, float, float, float] = (14_000.0, 14_000.0, 14_000.0, 14_000.0),
        link_active: bool = True,
        failsafe_triggered: bool = False,
        altitude_m: float = 1.0,
    ) -> Any:
        return contract_mod.TelemetrySample(
            step=step,
            sim_time_s=(step + 1) / 48.0,
            position_m=(0.0, 0.0, altitude_m),
            target_position_m=(0.0, 0.0, 1.0),
            velocity_mps=(0.0, 0.0, 0.0),
            rpy_rad=(0.0, 0.0, 0.0),
            commanded_rpm=rpm,
            position_error_m=abs(1.0 - altitude_m),
            link_active=link_active,
            failsafe_triggered=failsafe_triggered,
        )

    def test_parse_strict_json_rejects_float_overflow_and_nfd_collisions(self) -> None:
        # Controle válido NFC com float finito passa
        ok = contract_mod.parse_strict_json_object(
            '{"seed": 42, "target_altitude_m": 1.5, "label": "caf\\u00e9"}',
            source="unit-test",
        )
        self.assertEqual(ok["seed"], 42)
        self.assertEqual(ok["target_altitude_m"], 1.5)

        invalid_payloads = [
            ("float_overflow_pos", '{"target_altitude_m": 1e500}'),
            ("float_overflow_neg", '{"target_altitude_m": -1e500}'),
            ("nfd_raw_value", '{"label": "cafe\u0301"}'),
            ("nfd_escaped_value", '{"label": "cafe\\u0301"}'),
            ("nfd_escaped_key", '{"cafe\\u0301": 1}'),
            ("nfc_key_collision_escaped", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("utf8_bom", '\ufeff{"seed": 42}'),
        ]
        for label, raw in invalid_payloads:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    contract_mod.parse_strict_json_object(raw, source="unit-test")

    def test_episode_output_contract_rejects_forged_sha256_and_failsafe_mismatch(self) -> None:
        valid_hash = "0123456789abcdef" * 4

        # Controle válido: link_loss_step=1 com corte de empuxo verificado na telemetria
        cfg_loss = contract_mod.EpisodeInputContract(steps=2, link_loss_step=1)
        telemetry_loss_ok = (
            self._sample(
                0,
                rpm=(14_000.0, 14_000.0, 14_000.0, 14_000.0),
                link_active=True,
                failsafe_triggered=False,
            ),
            self._sample(
                1,
                rpm=(0.0, 0.0, 0.0, 0.0),
                link_active=False,
                failsafe_triggered=True,
                altitude_m=0.8,
            ),
        )
        failsafe_loss_ok = contract_mod.FailsafeSummary(
            injected=True,
            link_loss_step=1,
            first_cutoff_step=1,
            cutoff_latency_steps=0,
            max_rpm_after_link_loss=0.0,
            altitude_at_link_loss_m=1.0,
            min_altitude_after_link_loss_m=0.8,
            altitude_drop_m=0.2,
            thrust_cutoff_verified=True,
        )
        valid_out = contract_mod.EpisodeOutputContract.build(
            backend="unit-test-backend",
            input_contract=cfg_loss,
            telemetry=telemetry_loss_ok,
            failsafe=failsafe_loss_ok,
        )
        self.assertRegex(valid_out.episode_sha256, r"^[0-9a-f]{64}$")

        # 1. episode_sha256 não-hexadecimal, maiúsculo, com quebra de linha ou forjado falha fechado
        for bad_hash in ("z" * 64, "A" * 64, valid_hash + "\n", "0" * 63, valid_hash):
            with self.subTest(bad_hash=bad_hash):
                with self.assertRaises(ValueError):
                    contract_mod.EpisodeOutputContract(
                        schema_version=contract_mod.CONTRACT_SCHEMA_VERSION,
                        backend="unit-test-backend",
                        input_contract=cfg_loss,
                        steps_executed=2,
                        mean_position_error_m=valid_out.mean_position_error_m,
                        max_position_error_m=valid_out.max_position_error_m,
                        max_tilt_observed_rad=valid_out.max_tilt_observed_rad,
                        final_position_m=valid_out.final_position_m,
                        failsafe=failsafe_loss_ok,
                        telemetry=telemetry_loss_ok,
                        episode_sha256=bad_hash,
                    )

        # 2. input_contract.link_loss_step=None com failsafe.injected=True (step 99 > 2) falha fechado
        cfg_no_loss = contract_mod.EpisodeInputContract(steps=2, link_loss_step=None)
        forged_failsafe_step99 = contract_mod.FailsafeSummary(
            injected=True,
            link_loss_step=99,
            first_cutoff_step=99,
            cutoff_latency_steps=0,
            max_rpm_after_link_loss=0.0,
            altitude_at_link_loss_m=1.0,
            min_altitude_after_link_loss_m=0.8,
            altitude_drop_m=0.2,
            thrust_cutoff_verified=True,
        )
        with self.subTest(case="link_loss_none_with_injected_true"):
            with self.assertRaises(ValueError):
                contract_mod.EpisodeOutputContract(
                    schema_version=contract_mod.CONTRACT_SCHEMA_VERSION,
                    backend="unit-test-backend",
                    input_contract=cfg_no_loss,
                    steps_executed=2,
                    mean_position_error_m=0.0,
                    max_position_error_m=0.0,
                    max_tilt_observed_rad=0.0,
                    final_position_m=(0.0, 0.0, 1.0),
                    failsafe=forged_failsafe_step99,
                    telemetry=(self._sample(0), self._sample(1)),
                    episode_sha256=valid_hash,
                )

        # 3. Divergência de link_loss_step (input=0 vs failsafe=1) falha fechado
        cfg_loss_step0 = contract_mod.EpisodeInputContract(steps=2, link_loss_step=0)
        with self.subTest(case="link_loss_step_mismatch"):
            with self.assertRaises(ValueError):
                contract_mod.EpisodeOutputContract(
                    schema_version=contract_mod.CONTRACT_SCHEMA_VERSION,
                    backend="unit-test-backend",
                    input_contract=cfg_loss_step0,
                    steps_executed=2,
                    mean_position_error_m=0.0,
                    max_position_error_m=0.0,
                    max_tilt_observed_rad=0.0,
                    final_position_m=(0.0, 0.0, 1.0),
                    failsafe=failsafe_loss_ok,
                    telemetry=telemetry_loss_ok,
                    episode_sha256=valid_hash,
                )

        # 4. thrust_cutoff_verified=True com RPM 14000 pós-link_loss_step falha fechado
        telemetry_nonzero_rpm = (
            self._sample(
                0,
                rpm=(14_000.0, 14_000.0, 14_000.0, 14_000.0),
                link_active=True,
                failsafe_triggered=False,
            ),
            self._sample(
                1,
                rpm=(14_000.0, 14_000.0, 14_000.0, 14_000.0),
                link_active=False,
                failsafe_triggered=True,
            ),
        )
        with self.subTest(case="thrust_cutoff_verified_with_nonzero_rpm"):
            with self.assertRaises(ValueError):
                contract_mod.EpisodeOutputContract(
                    schema_version=contract_mod.CONTRACT_SCHEMA_VERSION,
                    backend="unit-test-backend",
                    input_contract=cfg_loss,
                    steps_executed=2,
                    mean_position_error_m=0.0,
                    max_position_error_m=0.0,
                    max_tilt_observed_rad=0.0,
                    final_position_m=(0.0, 0.0, 1.0),
                    failsafe=failsafe_loss_ok,
                    telemetry=telemetry_nonzero_rpm,
                    episode_sha256=valid_hash,
                )

        # 5. thrust_cutoff_verified=True com failsafe_triggered=False pós-link_loss_step falha fechado
        telemetry_not_triggered = (
            self._sample(
                0,
                rpm=(14_000.0, 14_000.0, 14_000.0, 14_000.0),
                link_active=True,
                failsafe_triggered=False,
            ),
            self._sample(1, rpm=(0.0, 0.0, 0.0, 0.0), link_active=False, failsafe_triggered=False),
        )
        with self.subTest(case="thrust_cutoff_verified_with_failsafe_triggered_false"):
            with self.assertRaises(ValueError):
                contract_mod.EpisodeOutputContract(
                    schema_version=contract_mod.CONTRACT_SCHEMA_VERSION,
                    backend="unit-test-backend",
                    input_contract=cfg_loss,
                    steps_executed=2,
                    mean_position_error_m=0.0,
                    max_position_error_m=0.0,
                    max_tilt_observed_rad=0.0,
                    final_position_m=(0.0, 0.0, 1.0),
                    failsafe=failsafe_loss_ok,
                    telemetry=telemetry_not_triggered,
                    episode_sha256=valid_hash,
                )

    def test_episode_output_contract_cross_checks_and_f01_json(self) -> None:
        # 1. Disciplina F0.1 em parse_strict_json_object: overflow float (1e500), NFD, colisão NFC e BOM
        f01_bad_inputs: list[tuple[str, str | bytes]] = [
            ("float_overflow_pos_inf", '{"target_altitude_m": 1e500}'),
            ("float_overflow_neg_inf", '{"target_altitude_m": -1e500}'),
            ("nfd_literal_value", '{"note": "cafe\u0301"}'),
            ("nfd_escaped_value", '{"note": "cafe\\u0301"}'),
            ("nfd_literal_key", '{"cafe\u0301": 1}'),
            ("nfd_escaped_key", '{"cafe\\u0301": 1}'),
            ("nfc_colliding_keys", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("utf8_bom_str", '\ufeff{"seed": 42}'),
            ("utf8_bom_bytes", b'\xef\xbb\xbf{"seed": 42}'),
        ]
        for label, bad_raw in f01_bad_inputs:
            with self.subTest(f01_case=label):
                with self.assertRaises(ValueError):
                    contract_mod.parse_strict_json_object(bad_raw, source=f"test:{label}")

        # Controle positivo NFC finito deve passar
        parsed_ok = contract_mod.parse_strict_json_object(
            '{"café": 1.5, "seed": 42}', source="test:valid_nfc"
        )
        self.assertEqual(parsed_ok, {"café": 1.5, "seed": 42})

        # 2. Controle positivo: EpisodeOutputContract nominal e com perda de enlace coerente
        nominal_input = contract_mod.EpisodeInputContract(steps=2, link_loss_step=None)
        nominal_telemetry = (self._sample(0), self._sample(1))
        nominal_failsafe = contract_mod.FailsafeSummary(
            injected=False,
            link_loss_step=None,
            first_cutoff_step=None,
            cutoff_latency_steps=None,
            max_rpm_after_link_loss=None,
            altitude_at_link_loss_m=None,
            min_altitude_after_link_loss_m=None,
            altitude_drop_m=None,
            thrust_cutoff_verified=False,
        )
        nominal_out = contract_mod.EpisodeOutputContract.build(
            backend="unit-test-backend",
            input_contract=nominal_input,
            telemetry=nominal_telemetry,
            failsafe=nominal_failsafe,
        )
        self.assertRegex(nominal_out.episode_sha256, r"^[0-9a-f]{64}$")

        loss_input = contract_mod.EpisodeInputContract(steps=2, link_loss_step=1)
        loss_telemetry = (
            self._sample(0, altitude_m=1.0),
            self._sample(
                1,
                rpm=(0.0, 0.0, 0.0, 0.0),
                link_active=False,
                failsafe_triggered=True,
                altitude_m=0.8,
            ),
        )
        loss_failsafe = contract_mod.FailsafeSummary(
            injected=True,
            link_loss_step=1,
            first_cutoff_step=1,
            cutoff_latency_steps=0,
            max_rpm_after_link_loss=0.0,
            altitude_at_link_loss_m=1.0,
            min_altitude_after_link_loss_m=0.8,
            altitude_drop_m=0.2,
            thrust_cutoff_verified=True,
        )
        loss_out = contract_mod.EpisodeOutputContract.build(
            backend="unit-test-backend",
            input_contract=loss_input,
            telemetry=loss_telemetry,
            failsafe=loss_failsafe,
        )
        self.assertTrue(loss_out.failsafe.thrust_cutoff_verified)

        # 3. Rejeição de episode_sha256 não-hexadecimal (ex.: 'z'*64 ou maiúsculas)
        for bad_sha in ("z" * 64, "A" * 64, "0" * 63 + "g"):
            with self.subTest(bad_sha=bad_sha):
                with self.assertRaises(ValueError):
                    contract_mod.EpisodeOutputContract(
                        schema_version=contract_mod.CONTRACT_SCHEMA_VERSION,
                        backend="unit-test-backend",
                        input_contract=nominal_input,
                        steps_executed=2,
                        mean_position_error_m=0.0,
                        max_position_error_m=0.0,
                        max_tilt_observed_rad=0.0,
                        final_position_m=(0.0, 0.0, 1.0),
                        failsafe=nominal_failsafe,
                        telemetry=nominal_telemetry,
                        episode_sha256=bad_sha,
                    )

        # 4. Invariante cruzado: link_loss_step=None com failsafe.injected=True (inclusive step 99 > 2)
        forged_step99_failsafe = contract_mod.FailsafeSummary(
            injected=True,
            link_loss_step=99,
            first_cutoff_step=99,
            cutoff_latency_steps=0,
            max_rpm_after_link_loss=0.0,
            altitude_at_link_loss_m=1.0,
            min_altitude_after_link_loss_m=0.5,
            altitude_drop_m=0.5,
            thrust_cutoff_verified=True,
        )
        with self.assertRaises(ValueError):
            contract_mod.EpisodeOutputContract.build(
                backend="unit-test-backend",
                input_contract=nominal_input,
                telemetry=nominal_telemetry,
                failsafe=forged_step99_failsafe,
            )

        # 5. Invariante cruzado: thrust_cutoff_verified=True mas telemetria mantém RPM 14000 pós-falha
        non_cutoff_telemetry = (
            self._sample(0, altitude_m=1.0),
            self._sample(
                1,
                rpm=(14_000.0, 14_000.0, 14_000.0, 14_000.0),
                link_active=False,
                failsafe_triggered=True,
                altitude_m=0.8,
            ),
        )
        with self.assertRaises(ValueError):
            contract_mod.EpisodeOutputContract.build(
                backend="unit-test-backend",
                input_contract=loss_input,
                telemetry=non_cutoff_telemetry,
                failsafe=loss_failsafe,
            )

        # 6. Invariante cruzado: link_loss_step definido no input mas failsafe.injected=False
        with self.assertRaises(ValueError):
            contract_mod.EpisodeOutputContract.build(
                backend="unit-test-backend",
                input_contract=loss_input,
                telemetry=loss_telemetry,
                failsafe=nominal_failsafe,
            )

        # 7. Invariante cruzado: thrust_cutoff_verified=True mas telemetria pós-falha sem trava failsafe
        unlatched_telemetry = (
            self._sample(0, altitude_m=1.0),
            self._sample(
                1,
                rpm=(0.0, 0.0, 0.0, 0.0),
                link_active=True,
                failsafe_triggered=False,
                altitude_m=0.8,
            ),
        )
        with self.assertRaises(ValueError):
            contract_mod.EpisodeOutputContract.build(
                backend="unit-test-backend",
                input_contract=loss_input,
                telemetry=unlatched_telemetry,
                failsafe=loss_failsafe,
            )

    def test_episode_output_contract_rejects_tampered_metrics_and_forged_digest(self) -> None:
        cfg = contract_mod.EpisodeInputContract(steps=2, link_loss_step=None)
        telemetry = (
            contract_mod.TelemetrySample(
                step=0,
                sim_time_s=1.0 / 48.0,
                position_m=(0.0, 0.0, 0.9),
                target_position_m=(0.0, 0.0, 1.0),
                velocity_mps=(0.0, 0.0, 0.1),
                rpy_rad=(0.05, -0.02, 0.0),
                commanded_rpm=(14_000.0, 14_000.0, 14_000.0, 14_000.0),
                position_error_m=0.1,
                link_active=True,
                failsafe_triggered=False,
            ),
            contract_mod.TelemetrySample(
                step=1,
                sim_time_s=2.0 / 48.0,
                position_m=(0.05, -0.03, 0.7),
                target_position_m=(0.0, 0.0, 1.0),
                velocity_mps=(0.0, 0.0, -0.1),
                rpy_rad=(0.04, -0.12, 0.0),
                commanded_rpm=(14_000.0, 14_000.0, 14_000.0, 14_000.0),
                position_error_m=0.3,
                link_active=True,
                failsafe_triggered=False,
            ),
        )
        failsafe = contract_mod.FailsafeSummary(
            injected=False,
            link_loss_step=None,
            first_cutoff_step=None,
            cutoff_latency_steps=None,
            max_rpm_after_link_loss=None,
            altitude_at_link_loss_m=None,
            min_altitude_after_link_loss_m=None,
            altitude_drop_m=None,
            thrust_cutoff_verified=False,
        )
        valid_contract = contract_mod.EpisodeOutputContract.build(
            backend="unit-test-backend",
            input_contract=cfg,
            telemetry=telemetry,
            failsafe=failsafe,
        )

        # Controle positivo: reconstrução direta com métricas consistentes e digest canônico passa
        rebuilt = contract_mod.EpisodeOutputContract(
            schema_version=valid_contract.schema_version,
            backend=valid_contract.backend,
            input_contract=valid_contract.input_contract,
            steps_executed=valid_contract.steps_executed,
            mean_position_error_m=valid_contract.mean_position_error_m,
            max_position_error_m=valid_contract.max_position_error_m,
            max_tilt_observed_rad=valid_contract.max_tilt_observed_rad,
            final_position_m=valid_contract.final_position_m,
            failsafe=valid_contract.failsafe,
            telemetry=valid_contract.telemetry,
            episode_sha256=valid_contract.episode_sha256,
        )
        self.assertEqual(rebuilt, valid_contract)

        def _forged_digest_for(overrides: dict[str, Any]) -> str:
            body = valid_contract.to_dict()
            body.pop("episode_sha256")
            for k, v in overrides.items():
                if k == "final_position_m":
                    body[k] = [round(c, 6) for c in v]
                else:
                    body[k] = round(v, 6)
            return contract_mod.compute_payload_sha256(body)

        tampered_cases: list[tuple[str, dict[str, Any], bool]] = [
            ("tampered_mean_position_error_m", {"mean_position_error_m": 0.01}, True),
            ("tampered_max_position_error_m", {"max_position_error_m": 0.99}, True),
            ("tampered_max_tilt_observed_rad", {"max_tilt_observed_rad": 0.01}, True),
            ("tampered_final_position_m", {"final_position_m": (0.0, 0.0, 1.0)}, True),
            ("forged_episode_sha256", {"episode_sha256": "0123456789abcdef" * 4}, False),
        ]
        for label, overrides, recompute_sha in tampered_cases:
            with self.subTest(case=label):
                kwargs: dict[str, Any] = {
                    "schema_version": valid_contract.schema_version,
                    "backend": valid_contract.backend,
                    "input_contract": valid_contract.input_contract,
                    "steps_executed": valid_contract.steps_executed,
                    "mean_position_error_m": valid_contract.mean_position_error_m,
                    "max_position_error_m": valid_contract.max_position_error_m,
                    "max_tilt_observed_rad": valid_contract.max_tilt_observed_rad,
                    "final_position_m": valid_contract.final_position_m,
                    "failsafe": valid_contract.failsafe,
                    "telemetry": valid_contract.telemetry,
                    "episode_sha256": valid_contract.episode_sha256,
                }
                kwargs.update(overrides)
                if recompute_sha:
                    kwargs["episode_sha256"] = _forged_digest_for(overrides)
                with self.assertRaises(ValueError):
                    contract_mod.EpisodeOutputContract(**kwargs)


class TestDeterministicEpisodeRunnerStdlib(unittest.TestCase):
    """Testes determinísticos do executor de episódio e corte de empuxo sem dependência de PyBullet."""

    def test_fixed_seed_produces_identical_episode_digest(self) -> None:
        cfg = contract_mod.EpisodeInputContract(
            seed=42,
            control_mode="pid",
            trajectory="hover",
            steps=60,
            link_loss_step=30,
        )
        r1 = runner_mod.run_deterministic_episode(cfg, backend=_DeterministicPointMassBackend())
        r2 = runner_mod.run_deterministic_episode(cfg, backend=_DeterministicPointMassBackend())
        self.assertEqual(r1.episode_sha256, r2.episode_sha256)
        self.assertEqual(r1.to_dict(), r2.to_dict())

    def test_link_loss_injection_cuts_thrust_immediately_and_latches_fail_closed(self) -> None:
        cfg = contract_mod.EpisodeInputContract(
            seed=7,
            control_mode="angle",
            trajectory="hover",
            steps=80,
            initial_xyz=(0.0, 0.0, 1.0),
            target_altitude_m=1.2,
            link_loss_step=32,
        )
        report = runner_mod.run_deterministic_episode(cfg, backend=_DeterministicPointMassBackend())

        self.assertTrue(report.failsafe.injected)
        self.assertTrue(report.failsafe.thrust_cutoff_verified)
        self.assertEqual(report.failsafe.first_cutoff_step, 32)
        self.assertEqual(report.failsafe.cutoff_latency_steps, 0)
        self.assertEqual(report.failsafe.max_rpm_after_link_loss, 0.0)
        self.assertGreater(report.failsafe.altitude_drop_m, 0.2)

        for sample in report.telemetry:
            if sample.step < 32:
                self.assertTrue(sample.link_active)
                self.assertFalse(sample.failsafe_triggered)
                self.assertGreater(min(sample.commanded_rpm), 0.0)
            else:
                self.assertFalse(sample.link_active)
                self.assertTrue(sample.failsafe_triggered)
                self.assertEqual(sample.commanded_rpm, (0.0, 0.0, 0.0, 0.0))

    def test_contract_json_file_roundtrip_and_missing_pybullet_fails_closed(self) -> None:
        cfg = contract_mod.EpisodeInputContract(seed=99, steps=20, link_loss_step=10)
        with tempfile.TemporaryDirectory() as tmpdir:
            input_path = Path(tmpdir) / "episode-input.json"
            input_path.write_text(json.dumps(cfg.to_dict()), encoding="utf-8")
            loaded = contract_mod.EpisodeInputContract.from_json_file(input_path)
            self.assertEqual(loaded, cfg)

        if not HAS_GYM_PYBULLET_DRONES:
            with self.assertRaises(RuntimeError):
                runner_mod.run_deterministic_episode(cfg)


@unittest.skipUnless(
    HAS_GYM_PYBULLET_DRONES,
    "Requer gym-pybullet-drones + pybullet (executado no container Dockerfile.aerial-sim).",
)
class TestGymPyBulletDrones3DIntegration(unittest.TestCase):
    """Testes de integração 3D reais sobre `learnsyslab/gym-pybullet-drones`."""

    def test_3d_pybullet_episode_determinism_with_fixed_seed(self) -> None:
        cfg = contract_mod.EpisodeInputContract(
            seed=42,
            control_mode="pid",
            trajectory="hover",
            steps=48,
            initial_xyz=(0.0, 0.0, 0.5),
            target_altitude_m=1.0,
            link_loss_step=24,
        )
        run_a = runner_mod.run_deterministic_episode(cfg)
        run_b = runner_mod.run_deterministic_episode(cfg)

        self.assertEqual(run_a.episode_sha256, run_b.episode_sha256)
        self.assertEqual(run_a.final_position_m, run_b.final_position_m)
        self.assertEqual(run_a.failsafe, run_b.failsafe)

    def test_3d_pybullet_nominal_pid_and_angle_control_track_trajectory(self) -> None:
        for mode, traj in (("pid", "circle"), ("angle", "hover")):
            with self.subTest(control_mode=mode, trajectory=traj):
                cfg = contract_mod.EpisodeInputContract(
                    seed=123,
                    control_mode=mode,
                    trajectory=traj,
                    steps=72,
                    initial_xyz=(0.0, 0.0, 0.6),
                    target_altitude_m=1.0,
                    max_tilt_rad=0.35,
                    link_loss_step=None,
                )
                report = runner_mod.run_deterministic_episode(cfg)
                self.assertEqual(report.steps_executed, 72)
                self.assertFalse(report.failsafe.injected)
                self.assertFalse(report.failsafe.thrust_cutoff_verified)
                self.assertGreater(report.final_position_m[2], 0.5)
                self.assertTrue(math.isfinite(report.mean_position_error_m))
                # Em voo nominal, todos os motores mantêm empuxo positivo.
                self.assertTrue(
                    all(min(s.commanded_rpm) > 0.0 for s in report.telemetry),
                    "Motores não devem zerar empuxo em episódio nominal sem falha de enlace.",
                )

    def test_3d_pybullet_link_loss_enforces_immediate_thrust_cutoff_and_descent(self) -> None:
        cfg = contract_mod.EpisodeInputContract(
            seed=42,
            control_mode="pid",
            trajectory="hover",
            steps=96,
            initial_xyz=(0.0, 0.0, 0.8),
            target_altitude_m=1.2,
            link_loss_step=48,
        )
        report = runner_mod.run_deterministic_episode(cfg)

        self.assertTrue(report.failsafe.injected)
        self.assertTrue(report.failsafe.thrust_cutoff_verified)
        self.assertEqual(report.failsafe.link_loss_step, 48)
        self.assertEqual(report.failsafe.first_cutoff_step, 48)
        self.assertEqual(report.failsafe.cutoff_latency_steps, 0)
        self.assertEqual(report.failsafe.max_rpm_after_link_loss, 0.0)
        self.assertIsNotNone(report.failsafe.altitude_drop_m)
        assert report.failsafe.altitude_drop_m is not None
        self.assertGreater(
            report.failsafe.altitude_drop_m,
            0.15,
            "Após corte total de empuxo em física 3D, a altitude deve cair sob gravidade.",
        )

        # Pré-falha: enlace ativo e motores acionados
        pre_loss = [s for s in report.telemetry if s.step < 48]
        post_loss = [s for s in report.telemetry if s.step >= 48]
        self.assertEqual(len(pre_loss), 48)
        self.assertEqual(len(post_loss), 48)
        self.assertTrue(all(s.link_active and not s.failsafe_triggered for s in pre_loss))
        self.assertTrue(all(min(s.commanded_rpm) > 0.0 for s in pre_loss))

        # Pós-falha: corte total e travado (RPM == 0 nos 4 motores em todos os passos)
        self.assertTrue(all(not s.link_active and s.failsafe_triggered for s in post_loss))
        self.assertTrue(
            all(s.commanded_rpm == (0.0, 0.0, 0.0, 0.0) for s in post_loss),
            "Corte de empuxo falhou: detectado RPM > 0 após perda de enlace.",
        )


if __name__ == "__main__":
    unittest.main()

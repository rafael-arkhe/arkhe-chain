"""Testes negativos fail-first para blindagem NaN/Inf e faixa de saturação em planning.py e ethics.py."""

from __future__ import annotations

import math

import numpy as np
import pytest
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.planning import (
    PlanningCore,
    _critical_purge_precondition,
    _optimize_congestion_precondition,
    compute_receipt_utility_adjustment,
)

NON_FINITE_VALUES = (float("nan"), float("inf"), float("-inf"))


class TestPreconditionsFailClosed:
    @pytest.mark.parametrize("bad_value", NON_FINITE_VALUES)
    def test_critical_purge_precondition_rejects_non_finite_cpu(self, bad_value: float) -> None:
        ctx = {
            "anchor": "CRITICAL_STRESS",
            "telemetry": {"cpu_usage": bad_value, "network_latency": 10.0},
        }
        assert _critical_purge_precondition(ctx) is False

    @pytest.mark.parametrize("bad_value", NON_FINITE_VALUES)
    def test_critical_purge_precondition_rejects_non_finite_latency(self, bad_value: float) -> None:
        ctx = {
            "anchor": "CRITICAL_STRESS",
            "telemetry": {"cpu_usage": 95.0, "network_latency": bad_value},
        }
        assert _critical_purge_precondition(ctx) is False

    def test_critical_purge_precondition_allows_valid_critical_telemetry(self) -> None:
        ctx = {
            "anchor": "CRITICAL_STRESS",
            "telemetry": {"cpu_usage": 95.0, "network_latency": 350.0},
        }
        assert _critical_purge_precondition(ctx) is True

    @pytest.mark.parametrize("bad_value", NON_FINITE_VALUES)
    def test_optimize_congestion_precondition_rejects_non_finite_cpu(
        self, bad_value: float
    ) -> None:
        ctx = {
            "anchor": "NOMINAL_ACTIVE",
            "telemetry": {"cpu_usage": bad_value, "network_latency": 10.0},
        }
        assert _optimize_congestion_precondition(ctx) is False

    @pytest.mark.parametrize("bad_value", NON_FINITE_VALUES)
    def test_optimize_congestion_precondition_rejects_non_finite_latency(
        self, bad_value: float
    ) -> None:
        ctx = {
            "anchor": "NOMINAL_IDLE",
            "telemetry": {"cpu_usage": 40.0, "network_latency": bad_value},
        }
        assert _optimize_congestion_precondition(ctx) is False

    def test_optimize_congestion_precondition_allows_valid_nominal_telemetry(self) -> None:
        ctx = {
            "anchor": "NOMINAL_ACTIVE",
            "telemetry": {"cpu_usage": 40.0, "network_latency": 15.0},
        }
        assert _optimize_congestion_precondition(ctx) is True


class TestPlanningCoreNonFiniteGuards:
    @pytest.mark.parametrize("bad_value", NON_FINITE_VALUES)
    def test_generate_plans_rejects_non_finite_latent(self, bad_value: float) -> None:
        planner = PlanningCore()
        latent = np.array([bad_value, 0.2, 0.3, 0.4], dtype=float)
        with pytest.raises(ValueError, match="finit"):
            planner.generate_plans("CRITICAL_STRESS", latent)

    def test_generate_plans_rejects_empty_latent(self) -> None:
        planner = PlanningCore()
        with pytest.raises(ValueError, match="finit"):
            planner.generate_plans("NOMINAL_ACTIVE", np.array([], dtype=float))

    @pytest.mark.parametrize("bad_value", NON_FINITE_VALUES)
    def test_compute_receipt_utility_adjustment_rejects_non_finite_reward(
        self, bad_value: float
    ) -> None:
        receipt = {
            "action": "MAINTAIN_STEADY_STATE",
            "outcome": "APPROVED",
            "reward": bad_value,
        }
        with pytest.raises(ValueError, match="reward"):
            compute_receipt_utility_adjustment("MAINTAIN_STEADY_STATE", [receipt])

    @pytest.mark.parametrize("bad_value", NON_FINITE_VALUES)
    def test_generate_plans_rejects_non_finite_receipt_reward(self, bad_value: float) -> None:
        planner = PlanningCore()
        latent = np.array([0.4, 0.4], dtype=float)
        receipt = {
            "action": "MAINTAIN_STEADY_STATE",
            "outcome": "APPROVED",
            "reward": bad_value,
        }
        with pytest.raises(ValueError, match="reward"):
            planner.generate_plans(
                "NOMINAL_ACTIVE",
                latent,
                recalled_receipts=[receipt],
            )

    def test_generate_plans_skips_purge_when_telemetry_is_nan(self) -> None:
        planner = PlanningCore()
        latent = np.array([0.9, 0.9], dtype=float)
        plan = planner.generate_plans(
            "CRITICAL_STRESS",
            latent,
            telemetry={"cpu_usage": float("nan"), "network_latency": 10.0},
        )
        assert "TRIGGER_AGRESSIVE_PURGE" in plan["skipped_actions"]
        assert plan["selected_action"] != "TRIGGER_AGRESSIVE_PURGE"
        assert math.isfinite(plan["max_expected_utility"])


class TestEthicsModuleSaturationRangeGuards:
    @pytest.mark.parametrize("bad_sat", NON_FINITE_VALUES)
    def test_evaluate_vetoes_non_finite_saturation(self, bad_sat: float) -> None:
        ethics = EthicsModule()
        res = ethics.evaluate("TRIGGER_AGRESSIVE_PURGE", "CRITICAL_STRESS", bad_sat)
        assert res["verdict"] == "VETO"
        assert res["penalty"] == 100.0
        assert res["value_score"] == -100.0

    @pytest.mark.parametrize("out_of_range", (-1.0, -0.0001, 1.0001, 2.0))
    def test_evaluate_vetoes_saturation_out_of_unit_interval_critical_purge(
        self, out_of_range: float
    ) -> None:
        ethics = EthicsModule()
        res = ethics.evaluate("TRIGGER_AGRESSIVE_PURGE", "CRITICAL_STRESS", out_of_range)
        assert res["verdict"] == "VETO"
        assert res["penalty"] == 100.0
        assert res["value_score"] == -100.0

    @pytest.mark.parametrize("out_of_range", (-1.0, -0.0001, 1.0001, 2.0))
    def test_evaluate_vetoes_saturation_out_of_unit_interval_nominal(
        self, out_of_range: float
    ) -> None:
        ethics = EthicsModule()
        res = ethics.evaluate("MAINTAIN_STEADY_STATE", "NOMINAL_ACTIVE", out_of_range)
        assert res["verdict"] == "VETO"
        assert res["penalty"] == 100.0
        assert res["value_score"] == -100.0

    def test_evaluate_preserves_valid_unit_interval_boundaries(self) -> None:
        ethics = EthicsModule()
        nominal_zero = ethics.evaluate("MAINTAIN_STEADY_STATE", "NOMINAL_ACTIVE", 0.0)
        critical_one = ethics.evaluate("TRIGGER_AGRESSIVE_PURGE", "CRITICAL_STRESS", 1.0)
        assert nominal_zero["verdict"] == "ALLOW"
        assert critical_one["verdict"] == "ALLOW"

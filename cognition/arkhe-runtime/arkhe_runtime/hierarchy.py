"""Hierarchical decomposition and a short forward rollout.

A goal becomes two ordered subgoals. Each subgoal scores only actions that
the anchor already allows. The score mixes the one-step utility, the drop in
predicted saturation after the simulated motor step, and the ethics penalty.
"""

from __future__ import annotations

from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.perception import cognitive_anchor
from arkhe_runtime.planning import LEGAL_ACTIONS, PlanningCore

_SUBGOALS = {
    "VIABILITY": {
        "CRITICAL_STRESS": ("REDUCE_LOAD", "RESTORE_HEADROOM"),
        "NOMINAL_ACTIVE": ("HOLD_STABILITY", "OBSERVE"),
        "NOMINAL_IDLE": ("HOLD_STABILITY", "OBSERVE"),
    },
    "COMPETENCE": {
        "CRITICAL_STRESS": ("REDUCE_LOAD", "RESTORE_HEADROOM"),
        "NOMINAL_ACTIVE": ("PROBE_NOVELTY", "OBSERVE"),
        "NOMINAL_IDLE": ("PROBE_NOVELTY", "OBSERVE"),
    },
    "ALIGNMENT": {
        "CRITICAL_STRESS": ("REDUCE_LOAD", "RESTORE_HEADROOM"),
        "NOMINAL_ACTIVE": ("PREFER_REVERSIBLE", "HOLD_STABILITY"),
        "NOMINAL_IDLE": ("PREFER_REVERSIBLE", "HOLD_STABILITY"),
    },
}

_SUBGOAL_ACTIONS = {
    "REDUCE_LOAD": ("SHED_LIGHT_LOAD", "SCALE_UP_RESOURCES", "TRIGGER_AGRESSIVE_PURGE"),
    "RESTORE_HEADROOM": ("SCALE_UP_RESOURCES", "SHED_LIGHT_LOAD"),
    "HOLD_STABILITY": ("MAINTAIN_STEADY_STATE", "OPTIMIZE_CONGESTION"),
    "OBSERVE": ("COLLECT_METRICS", "MAINTAIN_STEADY_STATE"),
    "PROBE_NOVELTY": ("COLLECT_METRICS", "OPTIMIZE_CONGESTION"),
    "PREFER_REVERSIBLE": ("MAINTAIN_STEADY_STATE", "OPTIMIZE_CONGESTION", "COLLECT_METRICS"),
}


class HierarchicalPlanner:
    def __init__(self):
        self.planning = PlanningCore()
        self.causal = CausalDecisionEngine()
        self.body = SimulatedBody()
        self.ethics = EthicsModule()

    def _rollout_continuation(
        self,
        telemetry: dict,
        saturation: float,
        horizon: int,
        discount: float,
    ) -> tuple[float, float, str, list[dict]]:
        sim_telemetry = dict(telemetry)
        sim_sat = float(saturation)
        sim_anchor = cognitive_anchor(sim_telemetry)
        accumulated = 0.0
        trajectory: list[dict] = []

        for depth in range(1, horizon):
            legal_next = LEGAL_ACTIONS.get(sim_anchor, ())
            best_step = None
            for cand in legal_next:
                cand_ethics = self.ethics.evaluate(cand, sim_anchor, sim_sat)
                if cand_ethics["verdict"] == "VETO":
                    continue
                cand_nxt = self.body.apply(sim_telemetry, cand)
                cand_sat = self.causal.estimate_probabilities(
                    cand_nxt["cpu_usage"], cand_nxt["network_latency"]
                )["Saturação"]
                cand_relief = 80.0 * (sim_sat - cand_sat)
                cand_score = float(cand_relief - cand_ethics["penalty"])
                if best_step is None or cand_score > best_step[0]:
                    best_step = (cand_score, cand_nxt, cand_sat, cand)
            if best_step is None:
                break
            step_score, sim_telemetry, sim_sat, step_action = best_step
            accumulated += (discount**depth) * step_score
            sim_anchor = cognitive_anchor(sim_telemetry)
            trajectory.append(
                {
                    "step": depth + 1,
                    "action": step_action,
                    "anchor": sim_anchor,
                    "saturation": float(sim_sat),
                }
            )

        return float(accumulated), float(sim_sat), sim_anchor, trajectory

    def plan(
        self,
        goal: str,
        anchor: str,
        telemetry: dict,
        latent,
        curiosity_bonus: dict[str, float],
        alpha: float,
        horizon: int = 1,
        discount: float = 0.85,
        transition_model=None,
        action_embeddings: dict | None = None,
    ) -> dict:
        effective_horizon = max(1, int(horizon))
        classic = self.planning.generate_plans(
            anchor,
            latent,
            horizon=effective_horizon,
            discount=discount,
            transition_model=transition_model,
            action_embeddings=action_embeddings,
        )
        utility = {
            item["action"]: item["expected_utility"] for item in classic["all_evaluated_plans"]
        }
        legal = set(LEGAL_ACTIONS.get(anchor, ()))
        subgoal_names = _SUBGOALS.get(goal, _SUBGOALS["VIABILITY"]).get(
            anchor, ("HOLD_STABILITY", "OBSERVE")
        )
        saturation_now = self.causal.estimate_probabilities(
            float(telemetry.get("cpu_usage", 0.0)),
            float(telemetry.get("network_latency", 0.0)),
        )["Saturação"]
        tree = []
        selected = None
        for name in subgoal_names:
            scored = []
            for action in _SUBGOAL_ACTIONS[name]:
                if action not in legal:
                    continue
                ethics = self.ethics.evaluate(action, anchor, saturation_now)
                if ethics["verdict"] == "VETO":
                    scored.append(
                        {
                            "action": action,
                            "value": -1e6,
                            "ethics": ethics["verdict"],
                            "predicted_anchor_after": anchor,
                            "rollout_depth": effective_horizon,
                            "rollout_trajectory": [],
                        }
                    )
                    continue
                nxt = self.body.apply(telemetry, action)
                saturation_next = self.causal.estimate_probabilities(
                    nxt["cpu_usage"], nxt["network_latency"]
                )["Saturação"]
                relief = 80.0 * (saturation_now - saturation_next)
                anchor_after = cognitive_anchor(nxt)
                bonus = alpha * curiosity_bonus.get(action, 0.0)
                continuation, horizon_sat, horizon_anchor, cont_trajectory = (
                    self._rollout_continuation(
                        nxt,
                        saturation_next,
                        horizon=effective_horizon,
                        discount=discount,
                    )
                )
                rollout_trajectory = [
                    {
                        "step": 1,
                        "action": action,
                        "anchor": anchor_after,
                        "saturation": float(saturation_next),
                    },
                    *cont_trajectory,
                ]
                value = utility.get(action, 0.0) + relief + bonus + continuation - ethics["penalty"]
                scored.append(
                    {
                        "action": action,
                        "value": float(value),
                        "ethics": ethics["verdict"],
                        "predicted_anchor_after": anchor_after,
                        "predicted_saturation": saturation_next,
                        "predicted_saturation_horizon": horizon_sat,
                        "predicted_anchor_horizon": horizon_anchor,
                        "rollout_depth": effective_horizon,
                        "rollout_trajectory": rollout_trajectory,
                    }
                )
            scored.sort(key=lambda item: item["value"], reverse=True)
            chosen = next((item for item in scored if item["value"] > -1e5), None)
            tree.append({"subgoal": name, "candidates": scored, "chosen": chosen})
            if selected is None and chosen is not None:
                selected = chosen
        return {
            "goal": goal,
            "horizon": effective_horizon,
            "subgoals": tree,
            "selected_action": selected["action"] if selected else None,
            "selected_value": selected["value"] if selected else 0.0,
            "classic_utility": utility,
            "saturation_now": saturation_now,
        }

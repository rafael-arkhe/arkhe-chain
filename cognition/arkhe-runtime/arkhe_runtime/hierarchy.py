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

    def plan(
        self,
        goal: str,
        anchor: str,
        telemetry: dict,
        latent,
        curiosity_bonus: dict[str, float],
        alpha: float,
        zero_matrix_term: bool = False,
    ) -> dict:
        classic = self.planning.generate_plans(anchor, latent)
        utility = {item["action"]: item["expected_utility"] for item in classic["all_evaluated_plans"]}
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
                        }
                    )
                    continue
                nxt = self.body.apply(telemetry, action)
                saturation_next = self.causal.estimate_probabilities(
                    nxt["cpu_usage"], nxt["network_latency"]
                )["Saturação"]
                relief = 80.0 * (saturation_now - saturation_next)
                bonus = alpha * curiosity_bonus.get(action, 0.0)
                matrix = 0.0 if zero_matrix_term else utility.get(action, 0.0)
                value = matrix + relief + bonus - ethics["penalty"]
                scored.append(
                    {
                        "action": action,
                        "value": float(value),
                        "ethics": ethics["verdict"],
                        "predicted_anchor_after": cognitive_anchor(nxt),
                        "predicted_saturation": saturation_next,
                    }
                )
            scored.sort(key=lambda item: item["value"], reverse=True)
            chosen = next((item for item in scored if item["value"] > -1e5), None)
            tree.append({"subgoal": name, "candidates": scored, "chosen": chosen})
            if selected is None and chosen is not None:
                selected = chosen
        return {
            "goal": goal,
            "subgoals": tree,
            "selected_action": selected["action"] if selected else None,
            "selected_value": selected["value"] if selected else 0.0,
            "classic_utility": utility,
            "saturation_now": saturation_now,
        }

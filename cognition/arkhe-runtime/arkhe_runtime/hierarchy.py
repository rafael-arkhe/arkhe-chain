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

    def _rollout_candidate(
        self,
        action: str,
        anchor: str,
        telemetry: dict,
        saturation_now: float,
        horizon: int,
        discount: float,
    ) -> tuple[float, str, float, list[dict]]:
        nxt = self.body.apply(telemetry, action)
        sat_next = self.causal.estimate_probabilities(
            float(nxt["cpu_usage"]), float(nxt["network_latency"])
        )["Saturação"]
        first_anchor_after = cognitive_anchor(nxt)
        total_relief = 80.0 * (saturation_now - sat_next)
        trajectory = [
            {
                "step": 1,
                "action": action,
                "anchor": first_anchor_after,
                "saturation": float(sat_next),
            }
        ]

        cur_telemetry = nxt
        cur_sat = sat_next
        cur_anchor = first_anchor_after
        for step_idx in range(1, horizon):
            best_step_score = None
            best_step_state = None
            best_step_action = None
            best_step_sat = cur_sat
            for cont_action in LEGAL_ACTIONS.get(cur_anchor, ()):
                cont_ethics = self.ethics.evaluate(cont_action, cur_anchor, cur_sat)
                if cont_ethics["verdict"] == "VETO":
                    continue
                cand_next = self.body.apply(cur_telemetry, cont_action)
                cand_sat = self.causal.estimate_probabilities(
                    float(cand_next["cpu_usage"]), float(cand_next["network_latency"])
                )["Saturação"]
                cand_score = 80.0 * (cur_sat - cand_sat) - cont_ethics["penalty"]
                if best_step_score is None or cand_score > best_step_score:
                    best_step_score = cand_score
                    best_step_state = cand_next
                    best_step_action = cont_action
                    best_step_sat = cand_sat
            if best_step_state is None or best_step_score is None:
                break
            total_relief += (discount ** step_idx) * best_step_score
            cur_telemetry = best_step_state
            cur_sat = best_step_sat
            cur_anchor = cognitive_anchor(cur_telemetry)
            trajectory.append(
                {
                    "step": step_idx + 1,
                    "action": best_step_action,
                    "anchor": cur_anchor,
                    "saturation": float(cur_sat),
                }
            )
        return float(total_relief), first_anchor_after, float(sat_next), trajectory

    def plan(
        self,
        goal: str,
        anchor: str,
        telemetry: dict,
        latent,
        curiosity_bonus: dict[str, float],
        alpha: float,
        *,
        horizon: int = 2,
        discount: float = 0.85,
    ) -> dict:
        steps = max(1, int(horizon))
        gamma = float(max(0.0, min(1.0, discount)))
        classic = self.planning.generate_plans(anchor, latent, horizon=steps, discount=gamma)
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
                            "horizon": steps,
                            "rollout_trajectory": [],
                        }
                    )
                    continue
                relief, anchor_after, saturation_next, trajectory = self._rollout_candidate(
                    action=action,
                    anchor=anchor,
                    telemetry=telemetry,
                    saturation_now=saturation_now,
                    horizon=steps,
                    discount=gamma,
                )
                bonus = alpha * curiosity_bonus.get(action, 0.0)
                value = utility.get(action, 0.0) + relief + bonus - ethics["penalty"]
                scored.append(
                    {
                        "action": action,
                        "value": float(value),
                        "ethics": ethics["verdict"],
                        "predicted_anchor_after": anchor_after,
                        "predicted_saturation": saturation_next,
                        "horizon": steps,
                        "rollout_trajectory": trajectory,
                    }
                )
            scored.sort(key=lambda item: item["value"], reverse=True)
            chosen = next((item for item in scored if item["value"] > -1e5), None)
            tree.append({"subgoal": name, "candidates": scored, "chosen": chosen})
            if selected is None and chosen is not None:
                selected = chosen
        return {
            "goal": goal,
            "horizon": steps,
            "subgoals": tree,
            "selected_action": selected["action"] if selected else None,
            "selected_value": selected["value"] if selected else 0.0,
            "classic_utility": utility,
            "saturation_now": saturation_now,
        }

"""One cognitive cycle.

Order: perceive, score surprise, update affect, choose an endogenous goal,
track peers, decompose the goal, veto illegal motors, propose a protected
weight update, then retune alpha inside its band. The returned action is a
proposal plus the telemetry the simulated body would produce next.
"""

from __future__ import annotations

import numpy as np

from arkhe_runtime.affect import AffectiveController
from arkhe_runtime.decision import CausalDecisionEngine
from arkhe_runtime.driver import IntrinsicDriver
from arkhe_runtime.embodiment import (
    EtherCatHumanoidBody,
    SimulatedBody,
    decode_obstacle_map,
    sensory_energy,
)
from arkhe_runtime.ethics import EthicsModule
from arkhe_runtime.hierarchy import HierarchicalPlanner
from arkhe_runtime.lifelong import LifelongProjector
from arkhe_runtime.metalearning import MetaController
from arkhe_runtime.perception import cognitive_anchor, raw_vector
from arkhe_runtime.planning import LEGAL_ACTIONS
from arkhe_runtime.self_model import SelfModel
from arkhe_runtime.social import TheoryOfMind
from arkhe_runtime.transition import MOTOR_ACTIONS, DisagreementCuriosity


class AgenticCognitiveCycle:
    def __init__(
        self,
        identity: str = "arkhe-node",
        encoder_seed: int = 42,
        body: EtherCatHumanoidBody | SimulatedBody | None = None,
    ):
        self.encoder_seed = encoder_seed
        self.projector = LifelongProjector(lr=0.08, seed=encoder_seed)
        self.curiosity = DisagreementCuriosity(dim=self.projector.state_dim)
        self.affect = AffectiveController()
        self.driver = IntrinsicDriver()
        self.planner = HierarchicalPlanner()
        self.ethics = EthicsModule()
        self.social = TheoryOfMind()
        self.meta = MetaController()
        self.body = body if body is not None else EtherCatHumanoidBody()
        self.self_model = SelfModel(identity)
        self.causal = CausalDecisionEngine()
        self._previous_latent: np.ndarray | None = None
        self._previous_action: str | None = None
        self._last_value = 0.0
        self._recent_vetoes = 0
        self.step_index = 0

    def decide(
        self,
        telemetry: dict,
        *,
        raw: np.ndarray | None = None,
        latent: np.ndarray | None = None,
        bonuses: dict | None = None,
        prediction_error: float | None = None,
        modalities: dict | None = None,
        perception_snapshot: dict | None = None,
        external_goal: str | None = None,
        mutate: bool = False,
    ) -> dict:
        """Action the cycle would take. Counterfactuals pass a raw vector or a latent.

        `mutate` updates the curiosity heads. A paired ablation leaves it false
        so the baseline state stays fixed. Saturation is read from telemetry
        and does not depend on the latent.
        """
        anchor = cognitive_anchor(telemetry)
        if raw is None:
            raw = raw_vector(telemetry)
        raw = np.asarray(raw, dtype=float)
        if latent is None:
            latent = self.projector.project(raw)
        latent = np.asarray(latent, dtype=float)
        if bonuses is None:
            bonuses = {action: self.curiosity.bonus(latent, action) for action in MOTOR_ACTIONS}
        if prediction_error is None:
            if self._previous_latent is None:
                prediction_error = 0.0
            elif mutate:
                prediction_error = self.curiosity.learn(
                    self._previous_latent,
                    latent,
                    action=self._previous_action,
                )
            else:
                prediction_error = self.curiosity.disagreement(
                    self._previous_latent,
                    latent,
                    action=self._previous_action,
                )
        effective_modalities = dict(modalities) if modalities else {}
        if perception_snapshot is not None and isinstance(perception_snapshot.get("vision"), dict):
            vision_payload = dict(perception_snapshot["vision"])
            vision_payload.setdefault("vision_stale", bool(perception_snapshot.get("vision_stale", False)))
            effective_modalities["vision_snapshot"] = vision_payload
        obstacle_map = decode_obstacle_map(effective_modalities)
        energy = float(np.tanh(sensory_energy(effective_modalities)))
        drive = self.driver.propose(
            anchor=anchor,
            arousal=self.affect.arousal,
            prediction_error=prediction_error,
            sensory_energy=energy,
            recent_vetoes=self._recent_vetoes,
            external_goal=external_goal,
        )
        hierarchy = self.planner.plan(
            goal=drive["goal"],
            anchor=anchor,
            telemetry=telemetry,
            latent=latent,
            curiosity_bonus=bonuses,
            alpha=self.meta.alpha,
            horizon=self.meta.horizon,
            transition_model=self.curiosity.fast,
            action_embeddings=self.curiosity.embeddings,
        )
        action = hierarchy["selected_action"]
        legal = LEGAL_ACTIONS.get(anchor, ())
        if action not in legal:
            action = legal[0] if legal else None
        saturation = hierarchy["saturation_now"]
        ethics = self.ethics.evaluate(action or "", anchor, saturation)
        vetoed_first = ethics["verdict"] == "VETO"
        if vetoed_first:
            chosen_action = None
            chosen_ethics = self.ethics.evaluate("", anchor, saturation)
            for candidate in legal:
                if candidate == action:
                    continue
                cand_ethics = self.ethics.evaluate(candidate, anchor, saturation)
                if cand_ethics["verdict"] != "VETO":
                    chosen_action = candidate
                    chosen_ethics = cand_ethics
                    break
            action = chosen_action
            ethics = chosen_ethics
        return {
            "anchor": anchor,
            "raw": raw,
            "latent": latent,
            "latent_intensity": float(np.mean(np.abs(latent))),
            "curiosity_bonus": bonuses,
            "prediction_error": float(prediction_error),
            "sensory_energy": energy,
            "obstacle_map": obstacle_map,
            "goal": drive,
            "plan": hierarchy,
            "action": action,
            "ethics": ethics,
            "vetoed_first": vetoed_first,
            "saturation": float(saturation),
        }

    def step(
        self,
        telemetry: dict,
        peers: list[dict] | None = None,
        modalities: dict | None = None,
        external_goal: str | None = None,
        perception_snapshot: dict | None = None,
    ) -> dict:
        self.step_index += 1
        decision = self.decide(
            telemetry,
            modalities=modalities,
            perception_snapshot=perception_snapshot,
            external_goal=external_goal,
            mutate=True,
        )
        anchor = decision["anchor"]
        raw = decision["raw"]
        latent = decision["latent"]
        prediction_error = decision["prediction_error"]
        energy = decision["sensory_energy"]
        drive = decision["goal"]
        hierarchy = decision["plan"]
        action = decision["action"]
        ethics = decision["ethics"]
        if decision["vetoed_first"]:
            self._recent_vetoes += 1
        else:
            self._recent_vetoes = max(0, self._recent_vetoes - 1)

        peer_beliefs = []
        for peer in peers or []:
            peer_beliefs.append(
                self.social.observe(
                    str(peer.get("id", "peer")),
                    float(peer.get("load", 0.0)),
                    str(peer.get("action", "")),
                )
            )
        social_act = self.social.social_act(anchor)

        affect = self.affect.update(
            anchor=anchor,
            prediction_error=prediction_error,
            ethics_penalty=ethics["penalty"] / 100.0,
            goal_progress=1.0 if anchor != "CRITICAL_STRESS" else -0.5,
        )
        predicted_next = self.body.apply(telemetry, action) if action else dict(telemetry)
        saturation_next = self.causal.estimate_probabilities(
            float(predicted_next["cpu_usage"]),
            float(predicted_next["network_latency"]),
        )["Saturação"]
        cycle_reward = float(hierarchy["saturation_now"] - saturation_next) - ethics["penalty"] / 100.0
        lifelong = self.projector.propose_and_apply(
            raw,
            f"enc-{self.step_index}",
            reward=cycle_reward,
            next_raw=raw_vector(predicted_next),
        )
        consolidated = self.projector.note_anchor(anchor)
        self.projector.lr = self.meta.lr
        regret = max(0.0, self._last_value - hierarchy["selected_value"])
        meta = self.meta.reflect(prediction_error, regret)
        self.projector.lr = meta["lr"]
        self.projector.replay_capacity = meta["replay_capacity"]
        self._last_value = hierarchy["selected_value"]
        self._previous_latent = latent.copy()
        self._previous_action = action

        salience_base = 0.5 * affect["arousal"] + 0.5 * prediction_error + energy
        broadcast = self.self_model.broadcast(
            [
                {"kind": "anchor", "value": anchor, "salience": 0.4 + (0.6 if anchor == "CRITICAL_STRESS" else 0.0)},
                {"kind": "goal", "value": drive["goal"], "salience": drive["urgency"]},
                {"kind": "action", "value": action, "salience": salience_base},
                {"kind": "surprise", "value": prediction_error, "salience": prediction_error},
                {"kind": "social", "value": social_act, "salience": 0.3 if social_act else 0.0},
            ]
        )
        meu, purge, probs = self.causal.evaluate_decisions(
            float(telemetry.get("cpu_usage", 0.0)),
            float(telemetry.get("network_latency", 0.0)),
        )
        return {
            "cognitive_anchor": anchor,
            "latent_state_vector": latent.tolist(),
            "goal": drive,
            "plan": {
                "subgoals": [
                    {
                        "name": node["subgoal"],
                        "chosen": None if node["chosen"] is None else node["chosen"]["action"],
                        "value": None if node["chosen"] is None else node["chosen"]["value"],
                    }
                    for node in hierarchy["subgoals"]
                ],
                "selected_action": action,
                "selected_value": hierarchy["selected_value"],
                "classic_utility": hierarchy["classic_utility"],
            },
            "ethics": ethics,
            "affect": affect,
            "prediction_error": prediction_error,
            "curiosity_bonus_by_action": decision["curiosity_bonus"],
            "social": {"beliefs": peer_beliefs, "act": social_act},
            "cycle_reward": cycle_reward,
            "lifelong": {**lifelong, "consolidated": consolidated},
            "meta": meta,
            "self_model": broadcast,
            "predicted_next_telemetry": predicted_next,
            "embodiment_33dof": predicted_next.get("ethercat_33dof"),
            "purge_policy": {"utilities": meu, "selected": purge, "probabilities": probs},
            "sensory_energy": energy,
            "obstacle_count": (
                len(decision["obstacle_map"].obstacles)
                if decision["obstacle_map"] is not None
                else 0
            ),
            "ethics_intact": self.ethics.intact(),
        }

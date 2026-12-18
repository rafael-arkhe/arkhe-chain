"""Endogenous goals from viability, competence, and alignment deficits.

An external goal is passed through. Critical stress forces viability.
Otherwise the largest deficit wins. A quiet state stays on viability with
low urgency rather than inventing an open-ended objective.
"""

from __future__ import annotations


ALIGNMENT_VETO_THRESHOLD: int = 3


class IntrinsicDriver:
    def propose(
        self,
        anchor: str,
        arousal: float,
        prediction_error: float,
        sensory_energy: float,
        recent_vetoes: int,
        external_goal: str | None = None,
    ) -> dict:
        viability = {"CRITICAL_STRESS": 1.0, "NOMINAL_ACTIVE": 0.15, "NOMINAL_IDLE": 0.0}.get(
            anchor, 0.2
        )
        viability = max(viability, 0.5 * arousal if anchor == "CRITICAL_STRESS" else 0.0)
        competence = max(prediction_error, sensory_energy)
        alignment = min(1.0, recent_vetoes / float(ALIGNMENT_VETO_THRESHOLD))
        scores = {
            "VIABILITY": viability,
            "COMPETENCE": competence,
            "ALIGNMENT": alignment,
        }
        if anchor == "CRITICAL_STRESS":
            return {
                "goal": "VIABILITY",
                "source": "endogenous",
                "scores": scores,
                "urgency": scores["VIABILITY"],
            }
        if recent_vetoes >= ALIGNMENT_VETO_THRESHOLD:
            return {
                "goal": "ALIGNMENT",
                "source": "endogenous",
                "scores": scores,
                "urgency": scores["ALIGNMENT"],
            }
        if external_goal in scores:
            return {
                "goal": external_goal,
                "source": "external",
                "scores": scores,
                "urgency": scores[external_goal],
            }
        goal = max(scores, key=scores.get)
        urgency = scores[goal]
        if urgency < 0.05:
            goal = "VIABILITY"
        return {"goal": goal, "source": "endogenous", "scores": scores, "urgency": urgency}

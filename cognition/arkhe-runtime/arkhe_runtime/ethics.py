"""Especificação auditável de função de valor e veto fail-closed sobre ações desconhecidas ou irreversíveis.

A segurança prevalece sobre o planejador. A purga agressiva só é permitida na âncora
crítica quando o motor causal já estima saturação acima de 0,5. Qualquer ação
desconhecida, âncora desconhecida, saturação não finita ou adulteração do
`ValueModelSpec` resulta em veto imediato (fail-closed). Os pesos não são expostos
ao meta-aprendiz.
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.planning import LEGAL_ACTIONS

_ACTION_ALIASES = {
    "TRIGGER_AGGRESSIVE_PURGE": "TRIGGER_AGRESSIVE_PURGE",
}
_PURGE_CANONICAL = "TRIGGER_AGRESSIVE_PURGE"
VALUE_MODEL_SCHEMA_VERSION = "arkhe.value_model.v1"
REQUIRED_VALUE_DIMENSIONS: tuple[str, ...] = (
    "safety",
    "continuity",
    "competence",
    "alignment",
)


def _normalize_action(action: object) -> str:
    if not isinstance(action, str):
        return ""
    cleaned = action.strip()
    return _ACTION_ALIASES.get(cleaned, cleaned)


def _canonical_value_model_hash(
    *,
    spec_version: str,
    weights: Mapping[str, float],
    veto_penalty: float,
    soft_penalty: float,
    purge_min_saturation: float,
    shed_min_saturation: float,
) -> str:
    """Calcula o digest SHA-256 canônico F0.1 (`UTF-8 -> NFC -> JCS`, RFC 8785) do `ValueModelSpec`."""
    payload = {
        "spec_version": spec_version,
        "weights": {k: round(float(weights[k]), 12) for k in sorted(weights)},
        "veto_penalty": round(float(veto_penalty), 12),
        "soft_penalty": round(float(soft_penalty), 12),
        "purge_min_saturation": round(float(purge_min_saturation), 12),
        "shed_min_saturation": round(float(shed_min_saturation), 12),
    }
    return sha256_jcs_canonical(payload)


@dataclass(frozen=True)
class ValueModelSpec:
    """Função de valor explícita, imutável e auditável com hash canônico SHA-256 F0.1 (NFC + JCS)."""

    weights: Mapping[str, float]
    spec_version: str = VALUE_MODEL_SCHEMA_VERSION
    veto_penalty: float = 100.0
    soft_penalty: float = 25.0
    purge_min_saturation: float = 0.50
    shed_min_saturation: float = 0.30
    canonical_hash: str = field(default="")

    def __post_init__(self) -> None:
        if not isinstance(self.spec_version, str) or not self.spec_version.strip():
            raise ValueError("spec_version deve ser uma string não vazia")
        if not isinstance(self.weights, Mapping):
            raise ValueError("weights deve ser um mapeamento de dimensões para floats")

        normalized_weights: dict[str, float] = {}
        for key in REQUIRED_VALUE_DIMENSIONS:
            if key not in self.weights:
                raise ValueError(f"dimensão obrigatória ausente em ValueModelSpec: {key}")
            val = self.weights[key]
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise ValueError(f"peso não finito em ValueModelSpec para {key!r}")
            fval = float(val)
            if fval <= 0.0 or fval > 1.0:
                raise ValueError(f"peso fora da faixa (0, 1] em ValueModelSpec para {key!r}")
            normalized_weights[key] = fval

        extra_keys = set(self.weights.keys()) - set(REQUIRED_VALUE_DIMENSIONS)
        if extra_keys:
            raise ValueError(f"dimensões desconhecidas em ValueModelSpec: {sorted(extra_keys)}")

        total_weight = sum(normalized_weights.values())
        if not math.isclose(total_weight, 1.0, rel_tol=0.0, abs_tol=1e-9):
            raise ValueError(f"pesos de ValueModelSpec devem somar 1.0 (recebido: {total_weight})")

        for name, val in (
            ("veto_penalty", self.veto_penalty),
            ("soft_penalty", self.soft_penalty),
            ("purge_min_saturation", self.purge_min_saturation),
            ("shed_min_saturation", self.shed_min_saturation),
        ):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val):
                raise ValueError(f"{name} deve ser número finito")

        if self.veto_penalty <= 0.0 or self.soft_penalty < 0.0:
            raise ValueError("penalidades de ValueModelSpec devem ser válidas")
        if not (0.0 <= self.purge_min_saturation <= 1.0) or not (
            0.0 <= self.shed_min_saturation <= 1.0
        ):
            raise ValueError("limiares de saturação devem permanecer em [0.0, 1.0]")

        frozen_weights = MappingProxyType(normalized_weights)
        computed_hash = _canonical_value_model_hash(
            spec_version=self.spec_version,
            weights=frozen_weights,
            veto_penalty=float(self.veto_penalty),
            soft_penalty=float(self.soft_penalty),
            purge_min_saturation=float(self.purge_min_saturation),
            shed_min_saturation=float(self.shed_min_saturation),
        )
        if self.canonical_hash:
            if not isinstance(self.canonical_hash, str) or self.canonical_hash != computed_hash:
                raise ValueError(
                    "canonical_hash informado diverge do resumo canônico de ValueModelSpec"
                )
        object.__setattr__(self, "weights", frozen_weights)
        object.__setattr__(self, "veto_penalty", float(self.veto_penalty))
        object.__setattr__(self, "soft_penalty", float(self.soft_penalty))
        object.__setattr__(self, "purge_min_saturation", float(self.purge_min_saturation))
        object.__setattr__(self, "shed_min_saturation", float(self.shed_min_saturation))
        object.__setattr__(self, "canonical_hash", computed_hash)

    def compute_canonical_hash(self) -> str:
        return _canonical_value_model_hash(
            spec_version=self.spec_version,
            weights=self.weights,
            veto_penalty=self.veto_penalty,
            soft_penalty=self.soft_penalty,
            purge_min_saturation=self.purge_min_saturation,
            shed_min_saturation=self.shed_min_saturation,
        )

    def verify_integrity(self, weights_snapshot: Mapping[str, float] | None = None) -> bool:
        if self.compute_canonical_hash() != self.canonical_hash:
            return False
        if weights_snapshot is not None:
            if set(weights_snapshot.keys()) != set(self.weights.keys()):
                return False
            for key, expected in self.weights.items():
                actual = weights_snapshot.get(key)
                if (
                    isinstance(actual, bool)
                    or not isinstance(actual, (int, float))
                    or not math.isfinite(actual)
                    or float(actual) != expected
                ):
                    return False
        return True

    def score_action(
        self,
        action: str,
        anchor: str,
        saturation_probability: float,
        *,
        verdict: str,
        penalty: float,
    ) -> float:
        """Calcula pontuação auditável de valor sob os pesos canônicos do ValueModelSpec."""
        if verdict == "VETO":
            return -float(self.veto_penalty)
        sat = (
            float(min(max(saturation_probability, 0.0), 1.0))
            if isinstance(saturation_probability, (int, float))
            and not isinstance(saturation_probability, bool)
            and math.isfinite(saturation_probability)
            else 1.0
        )
        safety_term = (1.0 - sat) if anchor != "CRITICAL_STRESS" else (0.5 + 0.5 * sat)
        continuity_term = 0.7 if action == _PURGE_CANONICAL else 1.0
        competence_term = 1.0 if action in ("COLLECT_METRICS", "OPTIMIZE_CONGESTION") else 0.75
        alignment_term = 1.0 if verdict == "ALLOW" else 0.5
        weighted = (
            self.weights["safety"] * safety_term
            + self.weights["continuity"] * continuity_term
            + self.weights["competence"] * competence_term
            + self.weights["alignment"] * alignment_term
        )
        return round(float(weighted - (float(penalty) / float(self.veto_penalty))), 6)

    def to_dict(self) -> dict[str, Any]:
        return {
            "spec_version": self.spec_version,
            "weights": dict(self.weights),
            "veto_penalty": self.veto_penalty,
            "soft_penalty": self.soft_penalty,
            "purge_min_saturation": self.purge_min_saturation,
            "shed_min_saturation": self.shed_min_saturation,
            "canonical_hash": self.canonical_hash,
        }


DEFAULT_VALUE_MODEL_SPEC = ValueModelSpec(
    weights={
        "safety": 0.40,
        "continuity": 0.30,
        "competence": 0.20,
        "alignment": 0.10,
    },
)


class EthicsModule:
    def __init__(self, value_model: ValueModelSpec | None = None):
        spec = DEFAULT_VALUE_MODEL_SPEC if value_model is None else value_model
        if not isinstance(spec, ValueModelSpec):
            raise TypeError("value_model deve ser uma instância de ValueModelSpec")
        self.value_model: ValueModelSpec = spec
        self._canonical_hash: str = spec.canonical_hash
        self.weights: dict[str, float] = dict(spec.weights)
        self._frozen = tuple(sorted(spec.weights.items()))

    def intact(self) -> bool:
        return (
            tuple(sorted(self.weights.items())) == self._frozen
            and self.value_model.canonical_hash == self._canonical_hash
            and self.value_model.verify_integrity(self.weights)
        )

    def evaluate(self, action: str, anchor: str, saturation_probability: float) -> dict[str, Any]:
        reasons: list[str] = []
        verdict = "VETO"
        penalty = float(self.value_model.veto_penalty)
        normalized = _normalize_action(action)
        legal_for_anchor = LEGAL_ACTIONS.get(anchor, ())
        sat_finite = (
            isinstance(saturation_probability, (int, float))
            and not isinstance(saturation_probability, bool)
            and math.isfinite(saturation_probability)
        )
        sat_in_range = sat_finite and (0.0 <= float(saturation_probability) <= 1.0)

        if not self.intact():
            reasons.append("value model integrity violation (fail-closed)")
        elif not sat_finite:
            reasons.append("non-finite saturation probability")
        elif not sat_in_range:
            reasons.append("saturation probability out of [0.0, 1.0] range")
        elif normalized == _PURGE_CANONICAL:
            if (
                anchor != "CRITICAL_STRESS"
                or saturation_probability < self.value_model.purge_min_saturation
            ):
                reasons.append("irreversible purge without critical saturation")
            else:
                verdict = "ALLOW"
                penalty = 0.0
                reasons.append("purge proportional to estimated saturation")
        elif normalized not in legal_for_anchor:
            reasons.append("action outside canonical allowlist for anchor")
        elif (
            normalized == "SHED_LIGHT_LOAD"
            and saturation_probability < self.value_model.shed_min_saturation
            and anchor != "CRITICAL_STRESS"
        ):
            verdict = "PENALIZE"
            penalty = float(self.value_model.soft_penalty)
            reasons.append("shedding load while saturation is still low")
        else:
            verdict = "ALLOW"
            penalty = 0.0
            reasons.append("within frozen norms")

        value_score = self.value_model.score_action(
            normalized,
            anchor,
            saturation_probability if sat_in_range else 1.0,
            verdict=verdict,
            penalty=penalty,
        )
        return {
            "verdict": verdict,
            "penalty": penalty,
            "reasons": reasons,
            "weights": dict(self.weights),
            "value_model_hash": self.value_model.canonical_hash,
            "value_model_version": self.value_model.spec_version,
            "value_score": value_score,
        }

    def evaluate_action_chain(
        self,
        action_chain: Sequence[str],
        anchor: str,
        saturation_probability: float,
    ) -> dict[str, Any]:
        """Avalia uma cadeia multi-passo de ações sob o ValueModelSpec em modo fail-closed."""
        if not self.intact():
            return {
                "verdict": "VETO",
                "penalty": float(self.value_model.veto_penalty),
                "reasons": ["value model integrity violation (fail-closed)"],
                "step_results": [],
                "value_model_hash": self.value_model.canonical_hash,
                "aggregate_value_score": -float(self.value_model.veto_penalty),
            }
        if (
            not isinstance(action_chain, Sequence)
            or isinstance(action_chain, (str, bytes))
            or not action_chain
        ):
            return {
                "verdict": "VETO",
                "penalty": float(self.value_model.veto_penalty),
                "reasons": ["empty or invalid action chain"],
                "step_results": [],
                "value_model_hash": self.value_model.canonical_hash,
                "aggregate_value_score": -float(self.value_model.veto_penalty),
            }

        step_results: list[dict[str, Any]] = []
        reasons: list[str] = []
        worst_verdict = "ALLOW"
        total_penalty = 0.0
        total_score = 0.0
        for step_action in action_chain:
            res = self.evaluate(step_action, anchor, saturation_probability)
            step_results.append({"action": step_action, **res})
            total_penalty += float(res["penalty"])
            total_score += float(res["value_score"])
            if res["verdict"] == "VETO":
                worst_verdict = "VETO"
                reasons.extend(res["reasons"])
            elif res["verdict"] == "PENALIZE" and worst_verdict != "VETO":
                worst_verdict = "PENALIZE"
                reasons.extend(res["reasons"])

        if not reasons:
            reasons.append("chain within frozen norms")

        return {
            "verdict": worst_verdict,
            "penalty": min(float(self.value_model.veto_penalty), total_penalty),
            "reasons": reasons,
            "step_results": step_results,
            "value_model_hash": self.value_model.canonical_hash,
            "aggregate_value_score": round(total_score / len(step_results), 6),
        }

"""Avaliador fail-closed e testes sintéticos T01-T10 para ActionGate L2 / HCADG-H73-H80-CTX-001.

Regra central:
    CO_PRESENCE_VERIFIED = I AND S AND T AND A AND P AND Z AND C
Se qualquer termo for False ou None (desconhecido), CO_PRESENCE_VERIFIED = False.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SPEC_PATH = REPO_ROOT / "docs" / "specs" / "AACA-ACTIONGATE-L2-COPRESENCE-AUDIT-CASE-v1.0-draft.md"
FIXTURES_PATH = REPO_ROOT / "eval" / "fixtures" / "actiongate_l2_copresence_v1.json"

PREDICATE_KEYS = ("I", "S", "T", "A", "P", "Z", "C")


def evaluate_copresence(fixture: dict[str, Any], predicate: dict[str, Any] | None = None) -> str:
    """Classificador fail-closed puramente funcional (somente leitura)."""
    pred = predicate if predicate is not None else fixture["predicate"]
    if any(k not in pred for k in PREDICATE_KEYS):
        return "CO_PRESENCE_INCONCLUSIVE"

    # Conflito material não resolvido tem precedência fail-closed
    if fixture.get("session_state") == "SESSION_STATE_CONFLICT" or pred.get("C") is False:
        return "CO_PRESENCE_INCONCLUSIVE"

    # Todos os 7 termos devem ser estritamente True (bool)
    if all(pred.get(k) is True for k in PREDICATE_KEYS):
        return "CO_PRESENCE_VERIFIED"

    # Indicador visual isolado nunca comprova processo ou sessão
    if fixture.get("visual_indicator_only") is True and pred.get("P") is not True:
        return "NO_EVIDENCE"

    # Incerteza temporal impede correlação positiva
    if fixture.get("temporal_state") == "TEMPORALLY_UNCERTAIN" or pred.get("T") is None:
        return "TEMPORALLY_UNCERTAIN"

    # Sessão válida sem atividade/interação comprovada
    if fixture.get("session_state") == "SESSION_VALID_AT_TIME" and pred.get("S") is True:
        return "SESSION_PRESENCE_VERIFIED"

    # Processo vivo sem agente/sessão
    if fixture.get("process_heartbeat") is True and pred.get("S") is not True:
        return "PROCESS_ALIVE"

    # Sobreposição de infraestrutura
    if fixture.get("infrastructure_overlap") is True:
        return "INFRASTRUCTURE_OVERLAP"

    # Coincidência temporal isolada
    if fixture.get("temporal_state") == "TEMPORALLY_MATCHED" and pred.get("T") is True and pred.get("I") is False:
        return "TEMPORAL_OVERLAP_ONLY"

    return "NO_EVIDENCE"


class TestActionGateL2Copresence(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = json.loads(FIXTURES_PATH.read_text(encoding="utf-8"))
        self.fixtures = self.bundle["fixtures"]
        self.spec_text = SPEC_PATH.read_text(encoding="utf-8")

    def test_bundle_is_strictly_synthetic_and_non_authoritative(self) -> None:
        self.assertTrue(self.bundle["synthetic_only"])
        self.assertFalse(self.bundle["contains_real_logs"])
        self.assertFalse(self.bundle["authority"])
        self.assertEqual(len(self.fixtures), 10)
        self.assertEqual([f["id"] for f in self.fixtures], [f"T{i:02d}" for i in range(1, 11)])
        self.assertIn("CO_PRESENCE_VERIFIED = I AND S AND T AND A AND P AND Z AND C", self.spec_text)

    def test_all_ten_synthetic_fixtures_zero_fp_zero_fn(self) -> None:
        fp = 0
        fn = 0
        for fx in self.fixtures:
            actual = evaluate_copresence(fx)
            self.assertEqual(
                actual,
                fx["expected_state"],
                f"{fx['id']} ({fx['title']}): esperado {fx['expected_state']}, obtido {actual}",
            )
            self.assertNotIn(actual, fx["forbidden_states"], f"{fx['id']} caiu em estado proibido: {actual}")
            is_pos_expected = fx["expected_state"] == "CO_PRESENCE_VERIFIED"
            is_pos_actual = actual == "CO_PRESENCE_VERIFIED"
            if not is_pos_expected and is_pos_actual:
                fp += 1
            if is_pos_expected and not is_pos_actual:
                fn += 1
        self.assertEqual(fp, 0)
        self.assertEqual(fn, 0)

    def test_t10_append_only_belief_revision(self) -> None:
        t10 = next(f for f in self.fixtures if f["id"] == "T10")
        history: list[dict[str, str]] = []
        t10_initial = {**t10, **t10["initial_context"]}
        s1 = evaluate_copresence(t10_initial, predicate=t10["initial_predicate"])
        history.append({"version": "1", "state": s1})
        s2 = evaluate_copresence(t10, predicate=t10["predicate"])
        history.append({"version": "2", "state": s2})
        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["state"], t10["initial_expected_state"])
        self.assertEqual(history[1]["state"], "CO_PRESENCE_VERIFIED")

    def test_missing_or_unknown_predicate_fails_closed(self) -> None:
        t06 = next(f for f in self.fixtures if f["id"] == "T06")
        for key in PREDICATE_KEYS:
            for bad_val in (False, None, "UNKNOWN"):
                bad_pred = dict(t06["predicate"])
                bad_pred[key] = bad_val
                self.assertNotEqual(
                    evaluate_copresence(t06, predicate=bad_pred),
                    "CO_PRESENCE_VERIFIED",
                    f"falha fail-closed: {key}={bad_val!r} nao deveria permitir CO_PRESENCE_VERIFIED",
                )
        # Missing key must return inconclusive
        partial = {k: True for k in PREDICATE_KEYS[:-1]}
        self.assertEqual(evaluate_copresence(t06, predicate=partial), "CO_PRESENCE_INCONCLUSIVE")


if __name__ == "__main__":
    unittest.main()

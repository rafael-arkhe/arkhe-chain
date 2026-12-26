"""Oraculo canonico unico (somente leitura, fail-closed) de co-presenca ActionGate L2 / HCADG.

Regra central (AUD-02):
    CO_PRESENCE_VERIFIED = I AND S AND T AND A AND P AND Z AND C
Se qualquer termo for False, None (desconhecido) ou ausente, CO_PRESENCE_VERIFIED = False.
Tanto a suite test_actiongate_l2_copresence.py quanto a bateria v2 importam/embutem
exatamente este mesmo arquivo (verificado por SHA-256).
"""
from __future__ import annotations

from typing import Any

PREDICATE_KEYS = ("I", "S", "T", "A", "P", "Z", "C")


def evaluate_copresence(fixture: dict[str, Any], predicate: dict[str, Any] | None = None) -> str:
    """Classificador fail-closed puramente funcional (somente leitura)."""
    pred = predicate if predicate is not None else fixture["predicate"]
    if any(k not in pred for k in PREDICATE_KEYS):
        return "CO_PRESENCE_INCONCLUSIVE"

    if fixture.get("session_state") == "SESSION_STATE_CONFLICT" or pred.get("C") is False:
        return "CO_PRESENCE_INCONCLUSIVE"

    if all(pred.get(k) is True for k in PREDICATE_KEYS):
        return "CO_PRESENCE_VERIFIED"

    if fixture.get("visual_indicator_only") is True and pred.get("P") is not True:
        return "NO_EVIDENCE"

    if fixture.get("temporal_state") == "TEMPORALLY_UNCERTAIN" or pred.get("T") is None:
        return "TEMPORALLY_UNCERTAIN"

    if fixture.get("session_state") == "SESSION_VALID_AT_TIME" and pred.get("S") is True:
        return "SESSION_PRESENCE_VERIFIED"

    if fixture.get("process_heartbeat") is True and pred.get("S") is not True:
        return "PROCESS_ALIVE"

    if fixture.get("infrastructure_overlap") is True:
        return "INFRASTRUCTURE_OVERLAP"

    if fixture.get("temporal_state") == "TEMPORALLY_MATCHED" and pred.get("T") is True and pred.get("I") is False:
        return "TEMPORAL_OVERLAP_ONLY"

    return "NO_EVIDENCE"

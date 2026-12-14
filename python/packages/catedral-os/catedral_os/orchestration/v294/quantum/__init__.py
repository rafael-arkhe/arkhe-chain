# quantum/__init__.py
"""Modulo quantico da Catedral OS v294.0 — NHSE Engine e Decisor CQFI."""

from catedral_os.orchestration.v294.quantum.nhse_decider import NHSE_DQN, NHSEDecider
from catedral_os.orchestration.v294.quantum.nhse_engine import NHSEngine

__all__ = ["NHSEngine", "NHSE_DQN", "NHSEDecider"]

"""Testes de regressão para `eval/metrics.py` (`score` e `distance`).

Garante a disciplina da regra #24 da `honesty-note.md` ("Indefinido não é zero")
para `negacao_num_pct` e a contagem de `nao` sem acento em `NAO_RE`.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))

import metrics  # noqa: E402


def test_negacao_num_pct_returns_none_when_no_negation_and_skips_distance():
    """Sem nenhuma negação na amostra, `negacao_num_pct` deve ser `None` e ignorada em `distance()`."""
    cand = metrics.score(["isso aqui parece certo", "bora testar amanha"])
    ref = metrics.score(["num sei", "não quero"])

    assert cand["acento_mantido_pct"]["nao"] is None
    assert cand["negacao_num_pct"] is None
    assert ref["negacao_num_pct"] == 50.0

    dist = metrics.distance(cand, ref)
    ignored_by_dim = {entry["dim"]: entry for entry in dist["dimensoes_ignoradas"]}
    used_dims = {entry["dim"] for entry in dist["dimensoes"]}

    assert "negacao_num_pct" in ignored_by_dim
    assert ignored_by_dim["negacao_num_pct"]["cand"] is None
    assert ignored_by_dim["negacao_num_pct"]["ref"] == 50.0
    assert "negacao_num_pct" not in used_dims


def test_negacao_num_pct_counts_unaccented_nao():
    """`NAO_RE` deve contar `nao` sem acento para evitar inflar `negacao_num_pct` para 100%."""
    mixed = metrics.score(["num sei", "nao quero"])
    assert mixed["negacao_num_pct"] == 50.0

    uppercase = metrics.score(["NUM sei", "NAO quero"])
    assert uppercase["negacao_num_pct"] == 50.0

    only_unaccented = metrics.score(["nao quero", "nao vou"])
    assert only_unaccented["negacao_num_pct"] == 0.0


def test_negacao_num_pct_preserves_accented_nao():
    """Amostra mista com `num` e `não` com acento deve manter `negacao_num_pct == 50.0`."""
    mixed = metrics.score(["num sei", "não quero"])
    assert mixed["negacao_num_pct"] == 50.0

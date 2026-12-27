"""Testes de regressão para `eval/metrics.py` (`score`, `distance`, `reference_from_lexicon`) e `pipeline/lexicon.py`.

Garante a disciplina da regra #24 da `honesty-note.md` ("Indefinido não é zero")
para `negacao_num_pct`, `preferencia_reduzido_pct`, `mantem_acento_pct` e a
contagem de `nao` sem acento em `NAO_RE` / `reference_from_lexicon`.
"""

from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "eval"))
sys.path.insert(0, os.path.join(ROOT, "pipeline"))

import lexicon  # noqa: E402
import metrics  # noqa: E402
import score_blind  # noqa: E402


def _write_minimal_lexicon(out_dir, negacao: dict[str, int]) -> None:
    persona_dir = out_dir / "persona"
    persona_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "base": {"signal_lines": 20, "total_corpus_lines": 20},
        "comprimento": {"media_chars": 25.0, "mediana": 24, "p95": 40},
        "ortografia": {
            "comeca_com_maiuscula_pct": 10.0,
            "termina_com_pontuacao_pct": 5.0,
            "usa_virgula_pct": 15.0,
            "usa_emoji_unicode_pct": 0.0,
            "diminutivo_linhas": 1,
            "alongamento_vocalico_linhas": 1,
        },
        "reducoes": {
            "que": {"reduzido": 0, "padrao": 0, "preferencia_reduzido_pct": None},
            "para": {"reduzido": 0, "padrao": 0, "preferencia_reduzido_pct": None},
            "porque": {"reduzido": 0, "padrao": 0, "preferencia_reduzido_pct": None},
            "esta": {"reduzido": 0, "padrao": 0, "preferencia_reduzido_pct": None},
        },
        "acentuacao": {
            "nao": {"com_acento": 0, "sem_acento": 0, "mantem_acento_pct": None},
            "e_verbo": {"com_acento": 0, "sem_acento": 0, "mantem_acento_pct": None},
        },
        "negacao": negacao,
        "marcadores_de_voz": {"risada": {"kkk": {"lines": 2}}},
        "emotes": {"total": 0},
    }
    (persona_dir / "lexicon.json").write_text(json.dumps(payload), encoding="utf-8")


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


def test_reference_from_lexicon_zero_negation_is_none(tmp_path):
    """Caso A: com 0 ocorrências de negação, `reference_from_lexicon()['negacao_num_pct']` deve ser `None`."""
    _write_minimal_lexicon(tmp_path, {"num": 0, "nao_com_til": 0, "nao_sem_til": 0})

    ref = metrics.reference_from_lexicon(str(tmp_path))
    assert ref["negacao_num_pct"] is None

    cand = metrics.score(["num sei", "não quero"])
    dist = metrics.distance(cand, ref)
    ignored_by_dim = {entry["dim"]: entry for entry in dist["dimensoes_ignoradas"]}
    assert "negacao_num_pct" in ignored_by_dim
    assert ignored_by_dim["negacao_num_pct"]["ref"] is None


def test_reference_from_lexicon_includes_nao_sem_til(tmp_path):
    """Caso B: 10 `num` + 10 `nao_sem_til` deve retornar `50.0` em `score()` e `reference_from_lexicon()`."""
    _write_minimal_lexicon(tmp_path, {"num": 10, "nao_com_til": 0, "nao_sem_til": 10})

    ref = metrics.reference_from_lexicon(str(tmp_path))
    scored = metrics.score(["num sei"] * 10 + ["nao quero"] * 10)

    assert scored["negacao_num_pct"] == 50.0
    assert ref["negacao_num_pct"] == 50.0


def test_lexicon_zero_denominator_returns_none(tmp_path):
    """Em `pipeline/lexicon.py`, pares sem ocorrências devem emitir `None` em vez de `0.0`."""
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir(parents=True, exist_ok=True)
    (corpus_dir / "normalized.jsonl").write_text(
        json.dumps({"text": "bora testar amanha"}) + "\n",
        encoding="utf-8",
    )
    stats = {
        "total_lines": 1,
        "voice": {"risada": {}},
        "voice_elongation_lines": 0,
        "voice_diminutive_lines": 0,
        "emote_distinct": 0,
        "emote_total": 0,
        "words_top": {"bora": 1},
    }
    (corpus_dir / "stats.json").write_text(json.dumps(stats), encoding="utf-8")

    lex = lexicon.run(str(tmp_path))

    for key, entry in lex["reducoes"].items():
        assert entry["reduzido"] + entry["padrao"] == 0, f"esperava base 0 em reducoes[{key}]"
        assert entry["preferencia_reduzido_pct"] is None

    for key, entry in lex["acentuacao"].items():
        assert entry["com_acento"] + entry["sem_acento"] == 0, (
            f"esperava base 0 em acentuacao[{key}]"
        )
        assert entry["mantem_acento_pct"] is None

    persisted = json.loads((tmp_path / "persona" / "lexicon.json").read_text(encoding="utf-8"))
    assert persisted["reducoes"]["que"]["preferencia_reduzido_pct"] is None
    assert persisted["acentuacao"]["nao"]["mantem_acento_pct"] is None


def test_score_blind_rejects_systematic_inversion_below_lower_bound(tmp_path, monkeypatch):
    """Teste bilateral: `acc < lo` rejeita H0: p = 0.5 como `inversao_sistematica`."""
    # n=60 -> lo ~= 0.3735, hi ~= 0.6265
    inverted_zero = score_blind.classify_blind_accuracy(0, 60)
    assert inverted_zero["veredito"] == "inversao_sistematica"
    assert inverted_zero["acuracia"] == 0.0
    assert inverted_zero["acuracia"] < inverted_zero["ic95_chute"][0]

    inverted_boundary = score_blind.classify_blind_accuracy(22, 60)
    assert inverted_boundary["veredito"] == "inversao_sistematica"

    chance = score_blind.classify_blind_accuracy(30, 60)
    assert chance["veredito"] == "indistinguivel_do_chute"

    above_chance = score_blind.classify_blind_accuracy(40, 60)
    assert above_chance["veredito"] == "acima_do_chute"

    clear_sep = score_blind.classify_blind_accuracy(50, 60)
    assert clear_sep["veredito"] == "separacao_clara"

    # Verifica persistencia do campo `veredito` em `blind-result.json` via CLI `main()`
    n = 60
    key_blob = {
        "n": n,
        "key": {str(i + 1): {"label": "R" if i < 30 else "G"} for i in range(n)},
    }
    (tmp_path / "blind-key.json").write_text(json.dumps(key_blob), encoding="utf-8")
    inverted_answers = "G" * 30 + "R" * 30  # 0/60 acertos -> inversao sistematica

    monkeypatch.setattr(score_blind, "HERE", str(tmp_path))
    monkeypatch.setattr(sys, "argv", ["score_blind.py", inverted_answers])
    score_blind.main()

    result = json.loads((tmp_path / "blind-result.json").read_text(encoding="utf-8"))
    assert result["acertos"] == 0
    assert result["acuracia"] == 0.0
    assert result["veredito"] == "inversao_sistematica"

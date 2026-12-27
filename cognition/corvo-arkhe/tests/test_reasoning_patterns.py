"""Testes de regressão para detecção de movimentos de raciocínio em `patterns.py` e `reasoning.py`.

Cobre casos positivos, variantes coloquiais (`num`), reconstruções caridosas
(`steelman`), anti-falsos-positivos e integração ponta a ponta com `normalize.run()`
e `reasoning.run()` sobre corpus sintético determinístico.
"""

from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "pipeline"))

import normalize  # noqa: E402
import patterns  # noqa: E402
import reasoning  # noqa: E402

import contracts  # noqa: E402


def _matched_moves(text: str) -> list[str]:
    return [move for move, rx in patterns.REASONING_RE.items() if rx.search(text)]


def test_refuse_certainty_detects_colloquial_num_variants():
    """Garante detecção de `refuse_certainty` com `num` coloquial e sem falsos positivos."""
    positives = [
        "num sei se isso funciona em producao",
        "num manjo disso direito cara",
        "num tenho certeza se esse prazo fecha",
        "num domino essa parte de criptografia",
        "não sei como isso se comporta sob carga",
        "nao manjo muito desse framework",
        "não tenho certeza se vale a pena",
        "nao domino esse protocolo ainda",
        "chuto que uns 30% das linhas sao ruido",
    ]
    for sample in positives:
        moves = _matched_moves(sample)
        assert "refuse_certainty" in moves, f"Esperava refuse_certainty em: {sample!r}"

    negatives = [
        "eu sei exatamente o que aconteceu no deploy",
        "num lugar qualquer da cidade isso roda",
        "o numero de requisicoes subiu bastante",
        "enum sei la nao deve casar como negacao",
        "eu tenho certeza absoluta dessa medicao",
        "eu manjo bastante desse protocolo",
        "eu domino bem essa camada de rede",
    ]
    for sample in negatives:
        moves = _matched_moves(sample)
        assert "refuse_certainty" not in moves, f"Falso positivo de refuse_certainty em: {sample!r}"


def test_steelman_detects_charitable_paraphrase():
    """Garante detecção calibrada de `steelman` sem disparar em frases genéricas."""
    positives = [
        "por um lado a proposta reduz custo operacional",
        "faz sentido o argumento de quem pede auditoria externa",
        "do ponto de vista do usuario isso evita atraso na fila",
        "do ponto de vista de quem mantem o servico faz diferenca",
        "do ponto de vista da equipe de seguranca o bloqueio protege",
        "eu entendo o lado dele nessa discussao",
        "vendo por outro ângulo a decisao fica mais clara",
        "entendo quem prefere esperar o teste completo",
        "dá pra ver por que escolheram esse desenho",
    ]
    for sample in positives:
        moves = _matched_moves(sample)
        assert "steelman" in moves, f"Esperava steelman em: {sample!r}"

    negatives = [
        "isso faz sentido pra mim na pratica",
        "do ponto de vista tecnico o servidor aguenta bem",
        "eu fui pro outro lado da rua buscar cafe",
        "entendo o problema do banco de dados hoje",
        "nao concordo com essa abordagem de jeito nenhum",
    ]
    for sample in negatives:
        moves = _matched_moves(sample)
        assert "steelman" not in moves, f"Falso positivo de steelman em: {sample!r}"


def test_reasoning_pipeline_counts_refuse_certainty_and_steelman(tmp_path):
    """Consome `normalize.run()` + `reasoning.run()` sobre corpus sintético determinístico."""
    corpus_path = tmp_path / "corpus.md"
    corpus_lines = [
        # 3 linhas positivas de refuse_certainty (2 coloquiais com `num` + 1 padrão com `não`)
        "num sei se isso funciona em producao sem teste de carga",
        "num manjo disso mas prefiro checar a documentacao antes",
        "não tenho certeza se esse contrato fecha no primeiro turno",
        # 3 linhas positivas de steelman (paráfrase/concessão caridosa)
        "por um lado essa arquitetura reduz acoplamento entre servicos",
        "faz sentido o argumento de quem cobra verificacao independente",
        "do ponto de vista do usuario final o tempo de resposta importa",
        # 3 linhas negativas de controle (não devem contar como refuse_certainty nem steelman)
        "eu sei exatamente como o protocolo valida a assinatura hoje",
        "isso faz sentido pra mim na pratica do dia a dia",
        "do ponto de vista tecnico a fila processa tudo sem travar",
    ]
    corpus_path.write_text("\n".join(corpus_lines) + "\n", encoding="utf-8")

    out_dir = tmp_path / "out"
    normalize.run(str(corpus_path), str(out_dir))
    profile = reasoning.run(str(out_dir))

    moves_by_name = {entry["move"]: entry["linhas"] for entry in profile["movimentos"]}
    assert profile["base"]["signal_lines"] == len(corpus_lines)
    assert profile["calibracao"]["recusa_de_certeza_linhas"] == 3
    assert moves_by_name.get("refuse_certainty") == 3
    assert moves_by_name.get("steelman") == 3

    profile_json_path = out_dir / "reasoning" / "profile.json"
    profile_md_path = out_dir / "reasoning" / "profile.md"
    assert profile_json_path.is_file()
    assert profile_md_path.is_file()

    persisted = contracts.loads_strict_json(profile_json_path.read_text(encoding="utf-8"))
    assert persisted["calibracao"]["recusa_de_certeza_linhas"] == 3
    persisted_moves = {entry["move"]: entry["linhas"] for entry in persisted["movimentos"]}
    assert persisted_moves.get("steelman") == 3
    assert "`steelman` | 3 |" in profile_md_path.read_text(encoding="utf-8")

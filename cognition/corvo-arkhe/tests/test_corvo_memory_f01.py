"""Testes de fronteira JSON estrita F0.1 para `loader/corvo_memory.py`.

Valida que os 5 pontos de leitura (`_load` via `atoms`/`restricted`, `index`,
`exemplars`, `verify`, `identity`) e as 2 saídas CLI (`verify`, `stats`) de
`CorvoMemory` usam `loads_strict_json` / `dumps_strict_json` de
`pipeline/contracts.py`, rejeitando fail-closed chaves duplicadas, `NaN`,
overflow `1e309`, colisão pós-NFC e surrogates UTF-8 isolados, sem exigir
`AtomRecord.from_dict()` para manter retrocompatibilidade com `atoms.jsonl`
legados.
"""

from __future__ import annotations

import os
import sys
import types

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "pipeline"))
sys.path.insert(0, os.path.join(ROOT, "loader"))

import corvo_memory  # noqa: E402
from corvo_memory import CorvoMemory  # noqa: E402

import contracts  # noqa: E402


def _make_valid_store(tmp_path) -> None:
    """Cria uma árvore mínima válida compatível com `CorvoMemory`."""
    mem_dir = tmp_path / "memory"
    persona_dir = tmp_path / "persona"
    attest_dir = tmp_path / "attest"
    mem_dir.mkdir(parents=True, exist_ok=True)
    persona_dir.mkdir(parents=True, exist_ok=True)
    attest_dir.mkdir(parents=True, exist_ok=True)

    public_atom = {
        "atom_id": "pub-01",
        "kind": "analysis",
        "claim": "transparencia em contrato publico exige auditoria",
        "verdict": "Allow",
        "topics": ["transparencia"],
        "moves": ["claim"],
        "epoch_last": 5,
        "support": [1],
        "support_n": 1,
        "salience": 0.8,
        "tier": "public",
    }
    restricted_atom = {
        "atom_id": "res-01",
        "kind": "state",
        "claim": "registro sensivel restrito de exemplo",
        "verdict": "Allow",
        "topics": ["saude"],
        "moves": ["claim"],
        "epoch_last": 6,
        "support": [2],
        "support_n": 1,
        "salience": 0.7,
        "tier": "restricted",
    }
    (mem_dir / "atoms.jsonl").write_text(
        contracts.dumps_strict_json(public_atom) + "\n", encoding="utf-8"
    )
    (mem_dir / "atoms.restricted.jsonl").write_text(
        contracts.dumps_strict_json(restricted_atom) + "\n", encoding="utf-8"
    )
    (mem_dir / "index.json").write_text(
        contracts.dumps_strict_json(
            {"index": {"transparencia": ["pub-01"], "contrato": ["pub-01"]}}
        ),
        encoding="utf-8",
    )
    (persona_dir / "exemplars.jsonl").write_text(
        contracts.dumps_strict_json({"funcao": "analogia", "ln": 10, "text": "exemplo valido"})
        + "\n",
        encoding="utf-8",
    )
    (attest_dir / "ovb.json").write_text(
        contracts.dumps_strict_json({"bundle_version": 1, "agent_identity": "abc123"}),
        encoding="utf-8",
    )
    (attest_dir / "identity.json").write_text(
        contracts.dumps_strict_json({"agent_identity": "abc123", "nodes": 2}),
        encoding="utf-8",
    )


def _install_fake_attest(monkeypatch, *, verify_fn=None) -> list[dict]:
    """Instala um módulo `attest` sintético para isolar a fronteira JSON de `verify()`."""
    received: list[dict] = []

    def _wrapped_verify(ovb):
        received.append(ovb)
        if verify_fn is not None:
            return verify_fn(ovb)
        return {"ok": True, "nodes_verified": 1, "agent_identity": ovb.get("agent_identity")}

    fake_mod = types.SimpleNamespace(verify=_wrapped_verify)
    monkeypatch.setitem(sys.modules, "attest", fake_mod)
    return received


F01_MALICIOUS_VECTORS: list[tuple[str, str, str]] = [
    ("chave_duplicada", '{"a": 1, "a": 2}', "duplicada"),
    ("nan", '{"salience": NaN}', "não finita"),
    ("overflow_1e309", '{"salience": 1e309}', "não finita"),
    ("colisao_nfc", '{"caf\u00e9": 1, "cafe\u0301": 2}', "colisão pós-NFC"),
    ("surrogate_utf8", '{"claim": "\\ud800"}', "UTF-8"),
]


@pytest.mark.parametrize(
    ("site_name", "rel_path", "is_jsonl", "trigger"),
    [
        ("atoms", "memory/atoms.jsonl", True, lambda m: m.atoms),
        ("restricted", "memory/atoms.restricted.jsonl", True, lambda m: m.restricted),
        ("index", "memory/index.json", False, lambda m: m.index),
        ("exemplars", "persona/exemplars.jsonl", True, lambda m: m.exemplars()),
        ("verify", "attest/ovb.json", False, lambda m: m.verify()),
        ("identity", "attest/identity.json", False, lambda m: m.identity()),
    ],
)
@pytest.mark.parametrize(("vector_name", "raw_payload", "expected_match"), F01_MALICIOUS_VECTORS)
def test_corvo_memory_strict_json_boundary(
    tmp_path,
    monkeypatch,
    site_name: str,
    rel_path: str,
    is_jsonl: bool,
    trigger,
    vector_name: str,
    raw_payload: str,
    expected_match: str,
):
    """Falha se qualquer ponto de leitura aceitar chave duplicada, NaN, 1e309, colisão NFC ou surrogate."""
    _make_valid_store(tmp_path)
    received_ovbs = _install_fake_attest(monkeypatch)

    target = tmp_path / rel_path
    content = raw_payload + ("\n" if is_jsonl else "")
    target.write_text(content, encoding="utf-8")

    memory = CorvoMemory(str(tmp_path))
    with pytest.raises(contracts.SchemaValidationError, match=expected_match):
        trigger(memory)

    if site_name == "verify":
        assert received_ovbs == [], f"attest.verify não deve ser chamado para {vector_name}"


def test_corvo_memory_legacy_atoms_retrocompatibility_and_nfc(tmp_path):
    """Preserva retrocompatibilidade com `atoms.jsonl` legados (sem `AtomRecord.from_dict()`) e normaliza NFC."""
    _make_valid_store(tmp_path)

    # Registro legado: omite `reject_reason` (obrigatório em AtomRecord) e inclui campo extra legado.
    legacy_line = (
        '{"atom_id": "legacy-01", "kind": "belief", '
        '"claim": "afirmac\\u0327a\\u0303o legada sobre cafe\\u0301", '
        '"verdict": "Allow", "topics": ["transparencia"], "moves": ["claim"], '
        '"epoch_last": 2, "support": [7], "support_n": 1, "salience": 0.9, '
        '"tier": "public", "legacy_extra_field": "mantido"}\n'
    )
    (tmp_path / "memory" / "atoms.jsonl").write_text(legacy_line, encoding="utf-8")

    memory = CorvoMemory(str(tmp_path))
    loaded = memory.atoms
    assert "legacy-01" in loaded
    assert loaded["legacy-01"]["legacy_extra_field"] == "mantido"
    assert loaded["legacy-01"]["claim"] == "afirma\u00e7\u00e3o legada sobre caf\u00e9"


def test_corvo_memory_cli_verify_and_stats_strict_json_output(tmp_path, monkeypatch, capsys):
    """Valida que as 2 saídas CLI (`verify` e `stats`) usam `dumps_strict_json` (fail-closed e NFC)."""
    _make_valid_store(tmp_path)
    received_ovbs = _install_fake_attest(
        monkeypatch,
        verify_fn=lambda ovb: {
            "ok": True,
            "resumo": "verifica\u0063\u0327a\u0303o",
            "agent_identity": ovb["agent_identity"],
        },
    )

    corvo_memory.main(["--out", str(tmp_path), "verify"])
    verify_out = capsys.readouterr().out
    assert "verifica\u00e7\u00e3o" in verify_out
    parsed_verify = contracts.loads_strict_json(verify_out)
    assert parsed_verify == {
        "ok": True,
        "resumo": "verifica\u00e7\u00e3o",
        "agent_identity": "abc123",
    }
    assert len(received_ovbs) == 1

    corvo_memory.main(["--out", str(tmp_path), "stats"])
    stats_out = capsys.readouterr().out
    parsed_stats = contracts.loads_strict_json(stats_out)
    assert parsed_stats["agent_identity"] == "abc123"
    assert parsed_stats["atomos_publicos_admitidos"] == 1
    assert parsed_stats["atomos_restritos_admitidos"] == 1
    assert parsed_stats["tokens_indexados"] == 2

    # Fail-closed na saída CLI `verify` se o payload contiver NaN
    _install_fake_attest(monkeypatch, verify_fn=lambda _ovb: {"ok": True, "score": float("nan")})
    with pytest.raises(contracts.SchemaValidationError, match="não finito"):
        corvo_memory.main(["--out", str(tmp_path), "verify"])

    # Fail-closed na saída CLI `stats` se o payload contiver NaN
    monkeypatch.setattr(CorvoMemory, "stats", lambda self: {"nodes": float("inf")})
    with pytest.raises(contracts.SchemaValidationError, match="não finito"):
        corvo_memory.main(["--out", str(tmp_path), "stats"])

"""Testes de contrato F0.1 (JSON estrito fail-closed) para `loader/corvo_memory.py`.

Cobre todos os 5 pontos de leitura JSON/JSONL (`_load`/atoms/restricted/recall,
`index`, `exemplars`, `identity` e `verify`) e as 2 serializações CLI (`stats`
e `verify`) contra payloads adversariais:
- chaves duplicadas (ex.: `verdict` duplicado `Allow`/`Reject`);
- colisões pós-NFC (`café` vs `cafe\\u0301`);
- constantes não finitas (`NaN`, `Infinity`, `-Infinity`) e overflow IEEE-754
  (`1e309`, `-1e309`);
- surrogates UTF-8 isolados (`\\ud800`) e bytes UTF-8 brutos inválidos;
- violações de schema `AtomRecord` (chaves desconhecidas, `verdict` inválido,
  `support` vazio).
"""

from __future__ import annotations

import hashlib
import os
import sys
import types
from pathlib import Path

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "pipeline"))
sys.path.insert(0, os.path.join(ROOT, "loader"))

import corvo_memory  # noqa: E402

import contracts  # noqa: E402


def _valid_atom(
    atom_id: str = "atom-001",
    *,
    claim: str = "transparencia em contrato publico verificavel",
    tier: str = "public",
    salience: float = 0.85,
) -> dict:
    return {
        "atom_id": atom_id,
        "kind": "analysis",
        "claim": claim,
        "topics": ["arkhe_govtech"],
        "moves": ["claim"],
        "epoch_first": 1,
        "epoch_last": 5,
        "support": [10, 20],
        "support_n": 2,
        "salience": salience,
        "verdict": "Allow",
        "reject_reason": None,
        "tier": tier,
    }


def _seed_valid_out_dir(out_dir: Path) -> None:
    """Cria estrutura mínima válida de `out/` para exercitar `CorvoMemory`."""
    mem_dir = out_dir / "memory"
    persona_dir = out_dir / "persona"
    attest_dir = out_dir / "attest"
    mem_dir.mkdir(parents=True, exist_ok=True)
    persona_dir.mkdir(parents=True, exist_ok=True)
    attest_dir.mkdir(parents=True, exist_ok=True)

    pub_atom = _valid_atom("pub-001")
    res_atom = _valid_atom(
        "res-001",
        claim="registro restrito de auditoria medica",
        tier="restricted",
        salience=0.65,
    )
    (mem_dir / "atoms.jsonl").write_text(
        contracts.dumps_strict_json(pub_atom) + "\n", encoding="utf-8"
    )
    (mem_dir / "atoms.restricted.jsonl").write_text(
        contracts.dumps_strict_json(res_atom) + "\n", encoding="utf-8"
    )
    (mem_dir / "index.json").write_text(
        contracts.dumps_strict_json(
            {"index": {"transparencia": ["pub-001"], "contrato": ["pub-001"]}}
        ),
        encoding="utf-8",
    )
    (persona_dir / "exemplars.jsonl").write_text(
        contracts.dumps_strict_json(
            {"funcao": "analise", "ln": 10, "text": "transparencia exige trilha verificavel"}
        )
        + "\n",
        encoding="utf-8",
    )
    (attest_dir / "identity.json").write_text(
        contracts.dumps_strict_json({"agent_identity": "a" * 64, "nodes": 2}),
        encoding="utf-8",
    )
    (attest_dir / "ovb.json").write_text(
        contracts.dumps_strict_json({"agent_identity": "a" * 64, "wormgraph_nodes": []}),
        encoding="utf-8",
    )


def test_corvo_memory_rejects_duplicate_verdict_nan_overflow_nfc_collision_and_surrogates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Falha imediatamente se qualquer leitura de `CorvoMemory` voltar a usar `json.load`/`json.loads` cru."""
    attest_called = False

    def _fake_verify(_ovb):
        nonlocal attest_called
        attest_called = True
        return {"ok": True}

    fake_attest = types.SimpleNamespace(verify=_fake_verify)
    monkeypatch.setitem(sys.modules, "attest", fake_attest)

    # 1) atoms.jsonl + recall() — duplicata de `verdict`, colisão NFC, NaN/Inf/1e309, surrogate e schema
    atom_payloads = [
        # Chave duplicada (`verdict` Allow -> Reject)
        '{"atom_id":"dup-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","verdict":"Reject","reject_reason":null,"support":[1],"topics":[],"moves":[],"epoch_last":1,"support_n":1,"salience":0.5,"tier":"public"}\n',
        # Colisão de chaves pós-NFC (`café` vs `cafe\u0301`)
        '{"atom_id":"nfc-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[1],"caf\u00e9":1,"cafe\u0301":2}\n',
        # Constantes não finitas e overflow IEEE-754 em `salience`
        '{"atom_id":"nan-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[1],"salience":NaN}\n',
        '{"atom_id":"inf-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[1],"salience":Infinity}\n',
        '{"atom_id":"ninf-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[1],"salience":-Infinity}\n',
        '{"atom_id":"ovf-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[1],"salience":1e309}\n',
        '{"atom_id":"novf-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[1],"salience":-1e309}\n',
        # Surrogate UTF-8 isolado escapado
        '{"atom_id":"sur-1","kind":"analysis","claim":"texto-\\ud800-invalido","verdict":"Allow","reject_reason":null,"support":[1]}\n',
        # Violação de contrato AtomRecord (chave desconhecida / verdict inválido / support vazio)
        '{"atom_id":"unk-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[1],"campo_desconhecido":true}\n',
        '{"atom_id":"badv-1","kind":"analysis","claim":"transparencia publica","verdict":"Maybe","reject_reason":null,"support":[1]}\n',
        '{"atom_id":"bads-1","kind":"analysis","claim":"transparencia publica","verdict":"Allow","reject_reason":null,"support":[]}\n',
    ]

    for idx, bad_line in enumerate(atom_payloads):
        out_dir = tmp_path / f"atoms_case_{idx}"
        _seed_valid_out_dir(out_dir)
        (out_dir / "memory" / "atoms.jsonl").write_text(bad_line, encoding="utf-8")

        mem = corvo_memory.CorvoMemory(str(out_dir))
        with pytest.raises(contracts.SchemaValidationError):
            _ = mem.atoms

        mem_recall = corvo_memory.CorvoMemory(str(out_dir))
        with pytest.raises(contracts.SchemaValidationError):
            mem_recall.recall("transparencia")

    # 1b) atoms.restricted.jsonl também é validado fail-closed
    res_dir = tmp_path / "restricted_nan"
    _seed_valid_out_dir(res_dir)
    (res_dir / "memory" / "atoms.restricted.jsonl").write_text(
        '{"atom_id":"rnan-1","kind":"state","claim":"dado restrito","verdict":"Allow","reject_reason":null,"support":[2],"salience":NaN}\n',
        encoding="utf-8",
    )
    mem_res = corvo_memory.CorvoMemory(str(res_dir))
    with pytest.raises(contracts.SchemaValidationError):
        _ = mem_res.restricted

    # 1c) Bytes UTF-8 inválidos em JSON e JSONL falham closed com SchemaValidationError
    utf8_dir = tmp_path / "invalid_utf8"
    _seed_valid_out_dir(utf8_dir)
    (utf8_dir / "attest" / "identity.json").write_bytes(b"\xff\xfe")
    (utf8_dir / "memory" / "atoms.jsonl").write_bytes(b"\xff\xfe\n")
    mem_utf8 = corvo_memory.CorvoMemory(str(utf8_dir))
    with pytest.raises(contracts.SchemaValidationError, match="UTF-8"):
        mem_utf8.identity()
    with pytest.raises(contracts.SchemaValidationError, match="UTF-8"):
        _ = mem_utf8.atoms

    # Payloads adversariais genéricos para index.json, exemplars.jsonl, identity.json e ovb.json
    generic_adversarial = [
        # Chave duplicada
        '{"index":{"a":["1"]},"index":{"b":["2"]}}',
        # Colisão NFC
        '{"caf\u00e9":1,"cafe\u0301":2}',
        # NaN / Infinity / overflow 1e309
        '{"score":NaN}',
        '{"score":Infinity}',
        '{"score":1e309}',
        '{"score":-1e309}',
        # Surrogate UTF-8 isolado
        '{"text":"invalido-\\ud800-fim"}',
    ]

    # 2) CorvoMemory.index
    for idx, bad_json in enumerate(generic_adversarial):
        out_dir = tmp_path / f"index_case_{idx}"
        _seed_valid_out_dir(out_dir)
        (out_dir / "memory" / "index.json").write_text(bad_json, encoding="utf-8")
        mem = corvo_memory.CorvoMemory(str(out_dir))
        with pytest.raises(contracts.SchemaValidationError):
            _ = mem.index

    # 3) CorvoMemory.exemplars
    for idx, bad_json in enumerate(generic_adversarial):
        out_dir = tmp_path / f"exemplars_case_{idx}"
        _seed_valid_out_dir(out_dir)
        (out_dir / "persona" / "exemplars.jsonl").write_text(bad_json + "\n", encoding="utf-8")
        mem = corvo_memory.CorvoMemory(str(out_dir))
        with pytest.raises(contracts.SchemaValidationError):
            mem.exemplars()

    # 4) CorvoMemory.identity
    for idx, bad_json in enumerate(generic_adversarial):
        out_dir = tmp_path / f"identity_case_{idx}"
        _seed_valid_out_dir(out_dir)
        (out_dir / "attest" / "identity.json").write_text(bad_json, encoding="utf-8")
        mem = corvo_memory.CorvoMemory(str(out_dir))
        with pytest.raises(contracts.SchemaValidationError):
            mem.identity()

    # 5) CorvoMemory.verify (deve falhar na leitura estrita antes de chamar attest.verify)
    for idx, bad_json in enumerate(generic_adversarial):
        out_dir = tmp_path / f"verify_case_{idx}"
        _seed_valid_out_dir(out_dir)
        (out_dir / "attest" / "ovb.json").write_text(bad_json, encoding="utf-8")
        mem = corvo_memory.CorvoMemory(str(out_dir))
        with pytest.raises(contracts.SchemaValidationError):
            mem.verify()

    if attest_called:
        raise AssertionError("attest.verify não deve ser chamado quando ovb.json viola F0.1")


def test_corvo_memory_happy_path_nfc_normalization_and_cli_strict_serialization(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Valida caminho feliz, normalização NFC e rejeição de NaN/Inf na serialização CLI."""
    out_dir = tmp_path / "valid_out"
    _seed_valid_out_dir(out_dir)

    # Grava átomo com texto NFD para verificar normalização NFC transparente na carga
    nfd_atom_line = (
        '{"atom_id":"pub-nfc","kind":"analysis","claim":"transparencia em afirmac\\u0327a\\u0303o publica",'
        '"topics":["arkhe_govtech"],"moves":["claim"],"epoch_first":1,"epoch_last":6,'
        '"support":[12],"support_n":1,"salience":0.9,"verdict":"Allow","reject_reason":null,"tier":"public"}\n'
    )
    (out_dir / "memory" / "atoms.jsonl").write_text(nfd_atom_line, encoding="utf-8")
    (out_dir / "memory" / "index.json").write_text(
        contracts.dumps_strict_json({"index": {"transparencia": ["pub-nfc"]}}),
        encoding="utf-8",
    )

    mem = corvo_memory.CorvoMemory(str(out_dir))
    assert mem.atoms["pub-nfc"]["claim"] == "transparencia em afirma\u00e7\u00e3o publica"

    hits = mem.recall("transparencia", k=5)
    assert len(hits) == 1
    assert hits[0]["atom_id"] == "pub-nfc"
    assert hits[0]["tier"] == "public"
    assert mem.exemplars(funcao="analise", k=5)[0]["ln"] == 10
    assert mem.identity()["nodes"] == 2

    # CLI `verify` emite JSON estrito normalizado em NFC
    monkeypatch.setitem(
        sys.modules,
        "attest",
        types.SimpleNamespace(
            verify=lambda ovb: {
                "ok": True,
                "resumo": "verifica\u0063\u0327a\u0303o",
                "agent_identity": ovb["agent_identity"],
            }
        ),
    )
    corvo_memory.main(["--out", str(out_dir), "verify"])
    verify_raw = capsys.readouterr().out
    assert "verifica\u00e7\u00e3o" in verify_raw
    assert contracts.loads_strict_json(verify_raw)["resumo"] == "verifica\u00e7\u00e3o"

    # CLI `stats` emite JSON estrito válido
    corvo_memory.main(["--out", str(out_dir), "stats"])
    stats_out = contracts.loads_strict_json(capsys.readouterr().out)
    assert stats_out["atomos_publicos_admitidos"] == 1
    assert stats_out["atomos_restritos_admitidos"] == 1

    # CLI `verify` rejeita payload não finito na serialização (`dumps_strict_json` com allow_nan=False)
    monkeypatch.setitem(
        sys.modules,
        "attest",
        types.SimpleNamespace(verify=lambda _ovb: {"ok": True, "score": float("nan")}),
    )
    with pytest.raises(contracts.SchemaValidationError, match="não finito"):
        corvo_memory.main(["--out", str(out_dir), "verify"])

    # CLI `stats` rejeita payload não finito na serialização (`dumps_strict_json` com allow_nan=False)
    monkeypatch.setattr(corvo_memory.CorvoMemory, "stats", lambda self: {"nodes": float("inf")})
    with pytest.raises(contracts.SchemaValidationError, match="não finito"):
        corvo_memory.main(["--out", str(out_dir), "stats"])


def test_lineage_rejects_trivial_placeholder_sha256_digests() -> None:
    """Teste consumidor fail-closed: rejeita digests SHA-256 placeholders triviais na linhagem."""
    valid_in = hashlib.sha256(b"corvo-lineage-input-v1").hexdigest()
    valid_out = hashlib.sha256(b"corvo-lineage-output-v1").hexdigest()
    valid_next_out = hashlib.sha256(b"corvo-lineage-stage2-output-v1").hexdigest()

    for hex_digit in "0123456789abcdef":
        assert contracts.is_placeholder_sha256(hex_digit * 64) is True

    trivial_placeholders = (
        "0" * 64,
        "a" * 64,
        "f" * 64,
        "ab" * 32,
        "abcd" * 16,
        "deadbeef" * 8,
        "0123456789abcdef" * 4,
    )

    for digest in trivial_placeholders:
        assert contracts.is_placeholder_sha256(digest) is True
        assert contracts.is_placeholder_sha256(f"sha256:{digest}") is True
        with pytest.raises(contracts.SchemaValidationError, match="placeholder"):
            contracts._require_sha256(digest, "input_sha256")
        with pytest.raises(contracts.SchemaValidationError, match="placeholder"):
            contracts.StageLineageEntry(
                stage="normalize",
                input_sha256=digest,
                output_sha256=valid_out,
                parent_stage_sha256=None,
                row_count=1,
                pii_redacted_count=0,
            )
        with pytest.raises(contracts.SchemaValidationError, match="placeholder"):
            contracts.StageLineageEntry.from_dict(
                {
                    "stage": "normalize",
                    "input_sha256": valid_in,
                    "output_sha256": digest,
                    "parent_stage_sha256": None,
                    "row_count": 1,
                    "pii_redacted_count": 0,
                }
            )
        with pytest.raises(contracts.SchemaValidationError, match="placeholder"):
            contracts.PipelineLineageManifest.from_dict(
                {
                    "schema_version": contracts.LINEAGE_SCHEMA_VERSION,
                    "stages": [
                        {
                            "stage": "normalize",
                            "input_sha256": valid_in,
                            "output_sha256": valid_out,
                            "parent_stage_sha256": None,
                            "row_count": 1,
                            "pii_redacted_count": 0,
                        },
                        {
                            "stage": "atoms",
                            "input_sha256": valid_out,
                            "output_sha256": valid_next_out,
                            "parent_stage_sha256": digest,
                            "row_count": 1,
                            "pii_redacted_count": 0,
                        },
                    ],
                }
            )

    # Digests reais passam sem falso positivo; entradas inválidas ou com newline final são rejeitadas.
    for non_placeholder in (
        valid_in,
        valid_out,
        f"sha256:{valid_out}",
        "0" * 63,
        "0" * 65,
        "g" * 64,
        "not-a-sha256",
        None,
    ):
        assert contracts.is_placeholder_sha256(non_placeholder) is False

    assert contracts._require_sha256(valid_in, "input_sha256") == valid_in
    for invalid_format in (f"{valid_in}\n", "A" * 64, "a" * 64 + "\n"):
        with pytest.raises(contracts.SchemaValidationError):
            contracts._require_sha256(invalid_format, "input_sha256")

    manifest = contracts.PipelineLineageManifest.from_dict(
        {
            "schema_version": contracts.LINEAGE_SCHEMA_VERSION,
            "stages": [
                {
                    "stage": "normalize",
                    "input_sha256": valid_in,
                    "output_sha256": valid_out,
                    "parent_stage_sha256": None,
                    "row_count": 1,
                    "pii_redacted_count": 0,
                },
                {
                    "stage": "atoms",
                    "input_sha256": valid_out,
                    "output_sha256": valid_next_out,
                    "parent_stage_sha256": valid_out,
                    "row_count": 1,
                    "pii_redacted_count": 0,
                },
            ],
        }
    )
    assert len(manifest.stages) == 2

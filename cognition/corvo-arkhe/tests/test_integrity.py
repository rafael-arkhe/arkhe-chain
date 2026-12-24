"""Testa a afirmacao central: a identidade do agente e o hash da memoria dele.

Se um destes testes passar quando nao devia, a atestacao nao vale nada. A
prova da irreversibilidade e a FALHA da verificacao apos cada violacao.

    python -I tests/test_integrity.py
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "pipeline"))
sys.path.insert(0, os.path.join(ROOT, "loader"))

import attest  # noqa: E402
import pytest  # noqa: E402
import run_all  # noqa: E402
from arkhe_attestation.bundle import compute_ovb_mmr_root, sign_ovb_bundle  # noqa: E402
from arkhe_native import generate_ed25519_keypair  # noqa: E402

import contracts  # noqa: E402

OUT = os.path.join(ROOT, "out")
OVB_PATH = os.path.join(OUT, "attest", "ovb.json")

_passed = []
_failed = []


def check(name, cond, detail=""):
    (_passed if cond else _failed).append(name)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  — {detail}" if detail else ""))


def _build_synthetic_ovb():
    """Gera um OVB determinístico via `attest.run()` quando `out/` não existe localmente."""
    with tempfile.TemporaryDirectory(prefix="corvo-arkhe-integrity-") as tmp_dir:
        mem_dir = os.path.join(tmp_dir, "memory")
        os.makedirs(mem_dir, exist_ok=True)
        public_atoms = [
            {
                "atom_id": f"pub-{idx:02d}",
                "kind": "analysis" if idx % 2 == 0 else "belief",
                "claim": f"afirmacao publica verificavel numero {idx} sobre transparencia",
                "verdict": "Reject" if idx == 4 else "Allow",
                "reject_reason": "below_min_salience" if idx == 4 else None,
                "support": [idx + 1],
            }
            for idx in range(10)
        ]
        restricted_atoms = [
            {
                "atom_id": "res-00",
                "kind": "state",
                "claim": "registro medico confidencial de teste sintetico",
                "verdict": "Allow",
                "reject_reason": None,
                "support": [11],
            }
        ]
        with open(os.path.join(mem_dir, "atoms.jsonl"), "w", encoding="utf-8") as fh:
            for atom in public_atoms:
                fh.write(json.dumps(atom, ensure_ascii=False) + "\n")
        with open(os.path.join(mem_dir, "atoms.restricted.jsonl"), "w", encoding="utf-8") as fh:
            for atom in restricted_atoms:
                fh.write(json.dumps(atom, ensure_ascii=False) + "\n")

        identity = attest.run(tmp_dir)
        assert identity["allows"] == 10
        assert identity["rejects"] == 1
        with open(os.path.join(tmp_dir, "attest", "ovb.json"), encoding="utf-8") as fh:
            return json.load(fh)


def load():
    if os.path.isfile(OVB_PATH):
        with open(OVB_PATH, encoding="utf-8") as fh:
            return json.load(fh), True
    return _build_synthetic_ovb(), False


def main():
    base, has_local_out = load()

    print("baseline")
    rep = attest.verify(base)
    check("bundle intacto verifica", rep["ok"], f"{rep['nodes_verified']} nos")
    check("identidade confere", rep["identity_ok"])
    check("mmr_root confere", rep["mmr_root_ok"])
    check("trust_root derivado do mmr_root", rep["trust_root_derivation_ok"])
    check("trust_root != creator_key", rep["trust_root_independent"])
    check("cadeia de pais intacta", rep["parent_chain_ok"])
    check("assinaturas conferem", rep["signature_ok"])

    print("\nviolacao 1: alterar o conteudo de um atomo no meio do grafo")
    t = copy.deepcopy(base)
    i = len(t["wormgraph_nodes"]) // 2
    t["wormgraph_nodes"][i]["content"] = "eu nunca disse isso"
    r = attest.verify(t)
    check("verificacao FALHA apos alterar conteudo", not r["ok"])
    check("  identity_ok fica falso", not r["identity_ok"])

    print("\nviolacao 2: remover um atomo")
    t = copy.deepcopy(base)
    del t["wormgraph_nodes"][7]
    r = attest.verify(t)
    check("verificacao FALHA apos remover no", not r["ok"])
    check("  cadeia de pais quebra", not r["parent_chain_ok"])

    print("\nviolacao 3: reordenar dois atomos")
    t = copy.deepcopy(base)
    n = t["wormgraph_nodes"]
    n[3], n[4] = n[4], n[3]
    r = attest.verify(t)
    check("verificacao FALHA apos reordenar", not r["ok"])

    print("\nviolacao 4: trocar o veredito de Reject pra Allow")
    t = copy.deepcopy(base)
    for nd in t["wormgraph_nodes"]:
        if nd["verdict"] == "Reject":
            nd["verdict"] = "Allow"
            nd["reject_reason"] = None
            break
    r = attest.verify(t)
    check("verificacao FALHA apos promover Reject", not r["ok"])

    print("\nviolacao 5: forjar trust_root como a chave do criador")
    t = copy.deepcopy(base)
    t["trust_root_id"] = attest.CREATOR_KEY_ID
    r = attest.verify(t)
    check("verificacao FALHA (INV-CONSCIOUSNESS-04)", not r["ok"])
    check("  erro nomeia o invariante", any("CONSCIOUSNESS-04" in e for e in r.get("errors", [])))

    print("\nviolacao 6: recalcular a identidade apos alterar (ataque esperto)")
    t = copy.deepcopy(base)
    t["wormgraph_nodes"][2]["content"] = "memoria plantada"
    t["agent_identity"] = attest.canonical_identity(t["wormgraph_nodes"])
    r = attest.verify(t)
    check("identity_ok volta a passar (esperado)", r["identity_ok"])
    check(
        "mas o conteudo deixa de estar amarrado a cadeia",
        not r["content_bound_to_chain"],
        "state_id != blake3(content)",
    )
    check("verificacao total FALHA", not r["ok"])

    print("\nviolacao 7: alterar content E state_id, sem mexer no node_id")
    t = copy.deepcopy(base)
    t["wormgraph_nodes"][2]["content"] = "memoria plantada"
    t["wormgraph_nodes"][2]["state_id"] = attest.h("memoria plantada")
    t["agent_identity"] = attest.canonical_identity(t["wormgraph_nodes"])
    r = attest.verify(t)
    check("content_bound volta a passar (esperado)", r["content_bound_to_chain"])
    check("mas o node_id nao recomputa", not r["node_ids_recomputed_ok"])
    check("verificacao total FALHA", not r["ok"])

    print("\nviolacao 8: forja completa, recomputando TUDO em cascata")
    print("  (este e o limite real do DryRun, nao uma falha do codigo)")
    t = copy.deepcopy(base)
    n = t["wormgraph_nodes"]
    n[2]["content"] = "memoria plantada"
    n[2]["state_id"] = attest.h(n[2]["content"])
    prev = None
    for nd in n:
        nd["parent_ids"] = [prev] if prev else []
        rebuilt = attest.build_node(
            nd["state_id"],
            nd["intent_id"],
            nd["verdict"],
            nd["transition_id"],
            nd["reject_reason"],
            nd["parent_ids"],
            nd["timestamp"],
            nd["content"],
        )
        nd["node_id"] = rebuilt["node_id"]
        prev = nd["node_id"]
    t["agent_identity"] = attest.canonical_identity(n)
    t["mmr_root"] = compute_ovb_mmr_root([x["node_id"] for x in n])
    t["trust_root_id"] = "rekor:dryrun:" + attest.h(t["mmr_root"])
    forger_pk, forger_sk = generate_ed25519_keypair()
    t["signatures"] = [
        sign_ovb_bundle(t, algorithm="ed25519", secret_key=forger_sk, public_key=forger_pk)
    ]
    r = attest.verify(t)
    check(
        "a forja completa PASSA na verificacao offline",
        r["ok"],
        "esperado: DryRun nao tem ancora externa",
    )
    check(
        "mas a identidade mudou, e e isso que denuncia",
        t["agent_identity"] != base["agent_identity"],
        f"{base['agent_identity'][:16]}... -> {t['agent_identity'][:16]}...",
    )
    if isinstance(base["signatures"][0], dict) and "public_key" in base["signatures"][0]:
        base_pk = bytes.fromhex(base["signatures"][0]["public_key"])
        r_pinned = attest.verify(t, allow_unsigned_dryrun=False, trusted_keys=[base_pk])
        check(
            "e com trusted_keys fixado a forja FALHA",
            not r_pinned["ok"] and not r_pinned["signature_ok"],
        )
    print("  -> Conclusao: a verificacao offline prova CONSISTENCIA INTERNA.")
    print("     Autenticidade exige que o agent_identity tenha sido publicado")
    print("     antes, por alguem que nao o criador (Rekor real). Em DryRun o")
    print("     trust_root deriva do proprio bundle, entao ele se auto-avaliza.")
    print("     Ver honesty-note, item 10.")

    print("\nviolacao 9: rejeitar mmr_root linear (fallback legado eliminado)")
    t = copy.deepcopy(base)
    t["mmr_root"] = attest.h("".join(x["node_id"] for x in t["wormgraph_nodes"]))
    t["trust_root_id"] = "rekor:dryrun:" + attest.h(t["mmr_root"])
    r = attest.verify(t)
    check("verificacao FALHA com mmr_root linear", not r["ok"])
    check("  mmr_root_ok fica falso", not r["mmr_root_ok"])

    print("\nviolacao 10: rejeitar trust_root_id=rekor:prod:... com signatures=['forged']")
    t = copy.deepcopy(base)
    t["trust_root_id"] = "rekor:prod:" + attest.h(t["mmr_root"])
    t["signatures"] = ["forged"]
    r = attest.verify(t)
    check("verificacao FALHA em rekor:prod com assinatura forjada", not r["ok"])
    check("  signature_ok fica falso", not r["signature_ok"])

    print("\nviolacao 11: fail-closed por padrao (allow_unsigned_dryrun=False)")
    r = attest.verify(base, allow_unsigned_dryrun=False)
    check("dryrun sem trusted_keys FALHA no modo fail-closed", not r["ok"])
    check("  signature_ok fica falso no modo fail-closed", not r["signature_ok"])

    print("\nperfil producao assinado via arkhe-native (Ed25519)")
    pk, sk = generate_ed25519_keypair()
    other_pk, _ = generate_ed25519_keypair()
    t = copy.deepcopy(base)
    t["trust_root_id"] = "rekor:prod:log-entry-0001"
    t["signatures"] = [sign_ovb_bundle(t, algorithm="ed25519", secret_key=sk, public_key=pk)]
    r_ok = attest.verify(t, allow_unsigned_dryrun=False, trusted_keys=[pk])
    check("bundle rekor:prod assinado com Ed25519 verifica com chave confiavel", r_ok["ok"])
    check("  signature_ok verdadeiro", r_ok["signature_ok"])
    r_untrusted = attest.verify(t, allow_unsigned_dryrun=False, trusted_keys=[other_pk])
    check("bundle rekor:prod FALHA com chave nao confiavel", not r_untrusted["ok"])
    check("  signature_ok falso com chave nao confiavel", not r_untrusted["signature_ok"])

    print("\nconsistencia da camada restrita")
    leaked = [nd for nd in base["wormgraph_nodes"] if nd["content"].startswith("restricted:")]
    check(
        "tier restrito aparece como compromisso, nao texto", len(leaked) > 0, f"{len(leaked)} nos"
    )
    check(
        "nenhum no restrito expoe o claim",
        all(len(nd["content"]) == len("restricted:") + 64 for nd in leaked),
    )

    if has_local_out and os.path.isfile(os.path.join(OUT, "persona", "mode-mirror.md")):
        print("\npersona e memoria carregam")
        from corvo_memory import CorvoMemory

        m = CorvoMemory(OUT)
        check(
            "recall devolve resultado com proveniencia",
            bool(m.recall("transparencia contrato publico", k=3)),
        )
        hits = m.recall("transparencia contrato publico", k=3)
        check("todo hit tem linha de suporte", all(hhit["support"] for hhit in hits))
        check(
            "recall default NAO traz tier restrito",
            all(hhit["tier"] == "public" for hhit in m.recall("saude medico", k=10)),
        )
        check("modo espelho carrega", "modo espelho" in m.persona("mirror"))
        check("modo assessor carrega", "modo assessor" in m.persona("advisor"))
    check("loader usa o tokenizador canonico", __import__("corvo_memory")._TOKENIZER == "canonico")

    print()
    print(f"{len(_passed)} passaram, {len(_failed)} falharam")
    if _failed:
        for f in _failed:
            print(f"  FALHOU: {f}")
        return 1
    return 0


def test_wormgraph_integrity_suite():
    """Executa a suíte existente de integridade WormGraph/OVB via pytest."""
    _passed.clear()
    _failed.clear()
    assert main() == 0


def test_pipeline_schema_pii_redaction_and_chained_lineage(tmp_path, monkeypatch):
    """Valida redação LGPD de PII, schema fail-closed em attest.run() e linhagem encadeada."""
    # 1. Fail-closed quando nenhum corpus é informado (sem fallback hardcoded Windows)
    monkeypatch.delenv("CORVO_CORPUS_PATH", raising=False)
    with pytest.raises((ValueError, SystemExit)):
        run_all.resolve_corpus_path([])

    # 2. Pipeline completo com corpus contendo CPF, CNPJ, e-mail e telefone
    cpf_raw = "123.456.789-01"
    cnpj_raw = "12.345.678/0001-99"
    email_raw = "rafael.teste@arkhe.org.br"
    phone_raw = "+55 (11) 98765-4321"

    corpus_path = tmp_path / "corpus.md"
    corpus_lines = [
        f"eu estou construindo o arkhe para transparencia publica e meu cpf e {cpf_raw}",
        f"eu acho q o cnpj {cnpj_raw} entra no contrato publico de auditoria da plataforma",
        f"eu prefiro contato pelo email {email_raw} ou telefone {phone_raw} na pratica",
        "eu trabalho com contratos publicos e transparencia no arkhe govtech todos os dias",
        "eu acho q na pratica auditoria verificavel precisa de trilha criptografica completa",
        "kkkkk",
        "eu tenho consulta no medico amanha de manha sobre saude e exame de rotina",
    ]
    corpus_path.write_text("\n".join(corpus_lines) + "\n", encoding="utf-8")

    out_dir = tmp_path / "out"
    manifest = run_all.run_pipeline(str(corpus_path), str(out_dir))

    # 3. Validar ausência de PII bruto em normalized.jsonl e conformidade com NormalizedLineRecord
    norm_path = out_dir / "corpus" / "normalized.jsonl"
    assert norm_path.is_file()
    norm_text = norm_path.read_text(encoding="utf-8")
    for sensitive in (cpf_raw, cnpj_raw, email_raw, phone_raw):
        assert sensitive not in norm_text, f"PII vazou para normalized.jsonl: {sensitive}"
    assert "[REDACTED_CPF]" in norm_text
    assert "[REDACTED_CNPJ]" in norm_text
    assert "[REDACTED_EMAIL]" in norm_text
    assert "[REDACTED_PHONE]" in norm_text

    norm_rows = [json.loads(line) for line in norm_text.splitlines() if line.strip()]
    assert len(norm_rows) >= 5
    for row in norm_rows:
        validated = contracts.NormalizedLineRecord.from_dict(row)
        assert validated.to_dict() == row

    # 4. Validar out/lineage_manifest.json encadeando todos os 6 estágios
    manifest_path = out_dir / "lineage_manifest.json"
    assert manifest_path.is_file()
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    parsed_manifest = contracts.PipelineLineageManifest.from_dict(manifest_data)
    assert manifest_data == manifest.to_dict()

    expected_stages = ["normalize", "atoms", "lexicon", "reasoning", "persona", "attest"]
    assert [s.stage for s in parsed_manifest.stages] == expected_stages
    assert parsed_manifest.stages[0].parent_stage_sha256 is None
    assert parsed_manifest.stages[0].pii_redacted_count == 4
    for prev_stage, curr_stage in zip(parsed_manifest.stages, parsed_manifest.stages[1:]):
        assert curr_stage.parent_stage_sha256 == prev_stage.output_sha256

    # 5. Validar fail-closed em attest.run() para registro malformado em atoms.jsonl
    bad_out = tmp_path / "bad_out"
    bad_mem = bad_out / "memory"
    bad_mem.mkdir(parents=True)
    malformed_atom = {
        "atom_id": "bad-01",
        "kind": "analysis",
        "claim": "registro com veredito invalido",
        "verdict": "Maybe",
        "reject_reason": None,
        "support": [1],
    }
    (bad_mem / "atoms.jsonl").write_text(
        json.dumps(malformed_atom, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (bad_mem / "atoms.restricted.jsonl").write_text("", encoding="utf-8")

    with pytest.raises(contracts.SchemaValidationError):
        attest.run(str(bad_out))


def test_corvo_contracts_reject_unknown_keys_and_emit_nfc_jcs_digest(tmp_path):
    """Falha se qualquer from_dict() aceitar chaves desconhecidas/placeholders ou perder NFC/JCS."""
    # 1) Semântica fechada em NormalizedLineRecord.from_dict()
    valid_norm = {
        "ln": 1,
        "epoch": 0,
        "text": "registro valido de teste",
        "topics": ["transparencia"],
        "sens": [],
        "moves": ["claim"],
        "fp": True,
    }
    assert contracts.NormalizedLineRecord.from_dict(valid_norm).to_dict() == valid_norm
    with pytest.raises(contracts.SchemaValidationError, match="chaves desconhecidas"):
        contracts.NormalizedLineRecord.from_dict({**valid_norm, "placeholder": "invalido"})

    # 2) Semântica fechada em AtomRecord.from_dict()
    valid_atom = {
        "atom_id": "atom-001",
        "kind": "analysis",
        "claim": "afirmacao verificavel de auditoria",
        "verdict": "Allow",
        "reject_reason": None,
        "support": [1],
    }
    assert contracts.AtomRecord.from_dict(valid_atom).to_dict() == valid_atom
    with pytest.raises(contracts.SchemaValidationError, match="chaves desconhecidas"):
        contracts.AtomRecord.from_dict({**valid_atom, "unknown_placeholder": 123})

    # 3) Semântica fechada em StageLineageEntry.from_dict()
    valid_stage = {
        "stage": "normalize",
        "input_sha256": "a" * 64,
        "output_sha256": "b" * 64,
        "parent_stage_sha256": None,
        "row_count": 5,
        "pii_redacted_count": 1,
    }
    assert contracts.StageLineageEntry.from_dict(valid_stage).to_dict() == valid_stage
    with pytest.raises(contracts.SchemaValidationError, match="chaves desconhecidas"):
        contracts.StageLineageEntry.from_dict({**valid_stage, "extra_field": "forged"})

    # 4) Semântica fechada em PipelineLineageManifest.from_dict()
    valid_manifest = {
        "schema_version": contracts.LINEAGE_SCHEMA_VERSION,
        "stages": [valid_stage],
    }
    assert contracts.PipelineLineageManifest.from_dict(valid_manifest).to_dict() == valid_manifest
    with pytest.raises(contracts.SchemaValidationError, match="chaves desconhecidas"):
        contracts.PipelineLineageManifest.from_dict({**valid_manifest, "placeholder_meta": True})

    # 5) Determinismo UTF-8 -> NFC -> JCS e rejeição de NaN / colisão pós-NFC
    manifest_nfc = contracts.PipelineLineageManifest(
        schema_version="corvo-arkhe.vers\u00e3o.v1",
        stages=(
            contracts.StageLineageEntry(
                stage="normaliza\u00e7\u00e3o",
                input_sha256="a" * 64,
                output_sha256="b" * 64,
                parent_stage_sha256=None,
                row_count=2,
                pii_redacted_count=0,
            ),
        ),
    )
    manifest_nfd = contracts.PipelineLineageManifest(
        schema_version="corvo-arkhe.versa\u0303o.v1",
        stages=(
            contracts.StageLineageEntry(
                stage="normalizac\u0327a\u0303o",
                input_sha256="a" * 64,
                output_sha256="b" * 64,
                parent_stage_sha256=None,
                row_count=2,
                pii_redacted_count=0,
            ),
        ),
    )
    assert manifest_nfc.to_canonical_json() == manifest_nfd.to_canonical_json()
    assert manifest_nfc.manifest_sha256() == manifest_nfd.manifest_sha256()
    assert "normaliza\u00e7\u00e3o" in manifest_nfc.to_canonical_json()

    with pytest.raises(contracts.SchemaValidationError, match="não finito"):
        contracts.canonical_jcs_bytes({"score": float("nan")})
    with pytest.raises(contracts.SchemaValidationError, match="colisão de chaves"):
        contracts.canonical_jcs_bytes({"caf\u00e9": 1, "cafe\u0301": 2})

    # 6) run_all.run_pipeline grava lineage_manifest.json em formato canônico NFC/JCS com digest determinístico.
    corpus_path = tmp_path / "corpus_jcs.md"
    corpus_path.write_text(
        "\n".join(
            [
                "eu trabalho com contratos publicos e transparencia no arkhe todos os dias",
                "eu acho q auditoria verificavel precisa de trilha criptografica deterministica",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_jcs"
    emitted = run_all.run_pipeline(str(corpus_path), str(out_dir))
    manifest_bytes = (out_dir / "lineage_manifest.json").read_bytes()
    assert manifest_bytes == emitted.to_canonical_json().encode("utf-8")
    assert hashlib.sha256(manifest_bytes).hexdigest() == emitted.manifest_sha256()


if __name__ == "__main__":
    sys.exit(main())

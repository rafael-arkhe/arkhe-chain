"""Testa a atestacao de progresso. A prova e a FALHA apos cada violacao.

    python -I test_attest.py

Cobre o que uma credencial de aluno precisa resistir:
  - alterar a confianca depois de ver o veredito (o ataque que mata calibracao)
  - promover um erro a acerto
  - apagar uma tentativa ruim
  - reordenar o historico
  - forjar a raiz de confianca
  - provar inclusao de uma tentativa sem revelar as outras
"""

from __future__ import annotations

import copy
import json
import os
import re
import sys
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = Path(HERE).resolve().parents[1]
CURRICULUM_PATH = REPO_ROOT / "docs" / "learning" / "AI-CURRICULUM-SDE.md"
sys.path.insert(0, HERE)

_ATTEST_IMPORT_ERROR: ImportError | None = None
try:
    import attest_progress as A  # noqa: E402
    from arkhe_native import MmrV2, verify_mmr_v2_inclusion  # noqa: E402
except ImportError as exc:  # pragma: no cover - exercitado apenas fora do ambiente nativo
    A = None  # type: ignore[assignment]
    MmrV2 = None  # type: ignore[assignment]
    verify_mmr_v2_inclusion = None  # type: ignore[assignment]
    _ATTEST_IMPORT_ERROR = exc

REQUIRED_INTERVALS = ("D+1", "D+3", "D+7", "D+21")
EXPECTED_MODULES = tuple(f"{i:02d}" for i in range(1, 14))
MODULE_HEADING_RE = re.compile(r"^###\s+Módulo\s+(\d{2})\b.*$", re.MULTILINE)
CLAUSE_PATTERNS = {
    "cadencia_espacada": re.compile(
        r"^-\s+\*\*Cadência de repetição espaçada\b[^*]*:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "recordacao_ativa_erro_nomeado": re.compile(
        r"^-\s+\*\*Recordação ativa por `erro_nomeado`:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "checkpoint_feynman": re.compile(
        r"^-\s+\*\*Checkpoint Feynman:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "tensoes_paradoxos": re.compile(
        r"^-\s+\*\*Tensões e paradoxos arquiteturais:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
}

_passed, _failed = [], []


def validate_curriculum_rubric(text: str) -> list[str]:
    """Valida a seção operacional e as 4 cláusulas obrigatórias nos 13 módulos."""
    errors: list[str] = []

    if "## Protocolo operacional:" not in text:
        errors.append("seção operacional ausente em AI-CURRICULUM-SDE.md")

    header = text.split("## Os 13 módulos", 1)[0]
    for interval in REQUIRED_INTERVALS:
        if interval not in header:
            errors.append(f"intervalo {interval} ausente na seção operacional")
    if "`erro_nomeado`" not in header:
        errors.append("protocolo de recordação ativa por `erro_nomeado` ausente no cabeçalho")
    if "Checkpoint Feynman" not in header:
        errors.append("schema de Checkpoint Feynman ausente no cabeçalho")
    if "Rubrica de tensões e paradoxos arquiteturais" not in header:
        errors.append("rubrica de tensões e paradoxos arquiteturais ausente no cabeçalho")

    matches = list(MODULE_HEADING_RE.finditer(text))
    found_modules = [m.group(1) for m in matches]
    missing_modules = [mod for mod in EXPECTED_MODULES if mod not in found_modules]
    if missing_modules:
        errors.append(f"módulos sem checkpoint: {', '.join(missing_modules)}")
    if len(found_modules) != len(set(found_modules)):
        errors.append("módulos duplicados na seção de checkpoints")

    for idx, match in enumerate(matches):
        mod_id = match.group(1)
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = text[start:end]

        for clause_name, pattern in CLAUSE_PATTERNS.items():
            clause_match = pattern.search(body)
            if not clause_match or len(clause_match.group(1).strip()) < 20:
                errors.append(f"Módulo {mod_id}: cláusula '{clause_name}' ausente ou vazia")
                continue
            clause_text = clause_match.group(1)
            if clause_name == "cadencia_espacada":
                for interval in REQUIRED_INTERVALS:
                    if interval not in clause_text:
                        errors.append(
                            f"Módulo {mod_id}: intervalo {interval} ausente na cadência espaçada"
                        )
            elif clause_name == "checkpoint_feynman":
                if "contraexemplo" not in clause_text.lower():
                    errors.append(
                        f"Módulo {mod_id}: Checkpoint Feynman deve exigir contraexemplo concreto"
                    )

    return errors


def test_curriculum_rubric(curriculum_path: Path = CURRICULUM_PATH) -> None:
    """Teste consumidor fail-closed para as 4 cláusulas dos 13 módulos do currículo."""
    text = curriculum_path.read_text(encoding="utf-8")
    errors = validate_curriculum_rubric(text)
    assert not errors, "Rubrica do currículo inválida:\n- " + "\n- ".join(errors)

    # Casos negativos (fail-closed): remover qualquer cláusula, marco ou módulo deve falhar.
    without_feynman = re.sub(
        r"^-\s+\*\*Checkpoint Feynman:\*\*.*$",
        "",
        text,
        count=1,
        flags=re.MULTILINE,
    )
    assert validate_curriculum_rubric(without_feynman), (
        "validador deve falhar ao remover Checkpoint Feynman"
    )

    mod01_match = re.search(r"^###\s+Módulo\s+01\b", text, flags=re.MULTILINE)
    assert mod01_match is not None
    mod01_idx = mod01_match.start()
    without_d21 = text[:mod01_idx] + re.sub(
        r"(-\s+\*\*Cadência de repetição espaçada\b[^*]*:\*\*[^\n]*)",
        lambda m: m.group(1).replace("D+21", "D+XX"),
        text[mod01_idx:],
        count=1,
    )
    assert validate_curriculum_rubric(without_d21), (
        "validador deve falhar ao remover intervalo D+21"
    )

    without_mod13 = text.split("\n### Módulo 13", 1)[0]
    assert validate_curriculum_rubric(without_mod13), "validador deve falhar ao remover o Módulo 13"


def check(name, cond, detail=""):
    (_passed if cond else _failed).append(name)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  — {detail}" if detail else ""))


def build():
    if _ATTEST_IMPORT_ERROR is not None:
        raise _ATTEST_IMPORT_ERROR
    bank, fp = A.build_bank(os.path.join(HERE, "exercises", "exercises.json"))
    nodes, attempts, leaves = A.run_session(bank, fp, 48)
    tree = MmrV2()
    for leaf in leaves:
        tree.append(leaf)
    root = tree.root_hex()
    ident = A.canonical_identity(nodes)
    ovb = {
        "bundle_version": A.BUNDLE_VERSION,
        "subject": "aluno:simulado:seed99",
        "exercise_bank_fingerprint": fp,
        "bank_items": len(bank),
        "mmr_root": root,
        "agent_identity": ident,
        "trust_root_id": "rekor:dryrun:" + A.h(root),
        "signatures": [A.h(f"selfsig|{ident}")],
        "calibration_summary": A.calibration(attempts),
        "wormgraph_nodes": nodes,
        "attempts": attempts,
    }
    return ovb, leaves


def main():
    ovb, leaves = build()
    root_hex = ovb["mmr_root"]

    print("baseline")
    r = A.verify(ovb)
    check("bundle intacto verifica", r["ok"], f"{r['nodes_verified']} tentativas")
    check("identidade confere", r["identity_ok"])
    check("mmr_root confere", r["mmr_root_ok"])
    check("node_id recomputa", r["node_ids_recomputed_ok"])
    check("cadeia de pais intacta", r["parent_chain_ok"])
    check("compromissos de resposta conferem", r["answer_commitments_ok"])
    check(
        "calibracao foi medida, nao zerada",
        ovb["calibration_summary"]["samples"] > 0,
        f"ECE={ovb['calibration_summary']['ece']}",
    )

    print("\nviolacao 1: inflar a confianca depois de ver o veredito")
    t = copy.deepcopy(ovb)
    nd = t["wormgraph_nodes"][5]
    c = json.loads(nd["content"])
    c["confianca"] = 1.0
    nd["content"] = A.canon(c)
    nd["state_id"] = A.h(nd["content"])
    nd["node_id"] = A.build_node(
        nd["state_id"],
        nd["intent_id"],
        nd["verdict"],
        nd["transition_id"],
        nd["reject_reason"],
        nd["parent_ids"],
        nd["timestamp"],
        nd["content"],
    )["node_id"]
    t["agent_identity"] = A.canonical_identity(t["wormgraph_nodes"])
    r = A.verify(t)
    check("verificacao FALHA", not r["ok"])
    check(
        "  o compromisso denuncia",
        not r["answer_commitments_ok"],
        "intent_id nao bate com o commit recomputado",
    )

    print("\nviolacao 2: promover um erro a acerto")
    t = copy.deepcopy(ovb)
    for nd in t["wormgraph_nodes"]:
        if nd["verdict"] == "Reject":
            nd["verdict"] = "Allow"
            nd["reject_reason"] = None
            break
    r = A.verify(t)
    check("verificacao FALHA", not r["ok"])
    check("  node_id nao recomputa", not r["node_ids_recomputed_ok"])

    print("\nviolacao 3: apagar uma tentativa ruim")
    t = copy.deepcopy(ovb)
    t["wormgraph_nodes"] = [nd for nd in t["wormgraph_nodes"] if nd["verdict"] == "Allow"]
    t["agent_identity"] = A.canonical_identity(t["wormgraph_nodes"])
    r = A.verify(t)
    check("verificacao FALHA", not r["ok"])
    check("  cadeia de pais quebra", not r["parent_chain_ok"])

    print("\nviolacao 4: reordenar o historico")
    t = copy.deepcopy(ovb)
    n = t["wormgraph_nodes"]
    n[2], n[9] = n[9], n[2]
    t["agent_identity"] = A.canonical_identity(n)
    r = A.verify(t)
    check("verificacao FALHA", not r["ok"])

    print("\nviolacao 5: forjar o trust_root como a chave do criador")
    t = copy.deepcopy(ovb)
    t["trust_root_id"] = A.CREATOR_KEY_ID
    r = A.verify(t)
    check("verificacao FALHA (INV-CONSCIOUSNESS-04)", not r["ok"])
    check("  erro nomeia o invariante", any("CONSCIOUSNESS-04" in e for e in r.get("errors", [])))

    print("\nviolacao 6: mexer no array `attempts` sem tocar nos nos")
    t = copy.deepcopy(ovb)
    t["attempts"][3]["confianca"] = 0.5
    r = A.verify(t)
    check("verificacao FALHA", not r["ok"])
    check("  attempts deixa de bater com os nos", not r["attempts_match_nodes"])

    print("\nprova de inclusao: provar uma tentativa sem mostrar as outras")
    idx = 7
    tree = MmrV2()
    for leaf in leaves:
        tree.append(leaf)
    proof = tree.inclusion_proof(idx)
    check(
        "prova valida verifica",
        verify_mmr_v2_inclusion(
            leaves[idx],
            proof["leaf_index"],
            proof["total_leaves"],
            proof["hashes"],
            proof["directions"],
            root_hex,
            proof["profile"],
        ),
    )
    check(
        "leaf forjado e rejeitado",
        not verify_mmr_v2_inclusion(
            b"tentativa inventada",
            proof["leaf_index"],
            proof["total_leaves"],
            proof["hashes"],
            proof["directions"],
            root_hex,
            proof["profile"],
        ),
    )
    check(
        "prova contra raiz errada e rejeitada",
        not verify_mmr_v2_inclusion(
            leaves[idx],
            proof["leaf_index"],
            proof["total_leaves"],
            proof["hashes"],
            proof["directions"],
            A.h("outra raiz"),
            proof["profile"],
        ),
    )
    size = len(proof["hashes"])
    check(
        "prova e logaritmica, nao linear",
        size < len(leaves) // 2,
        f"{size} hashes para {len(leaves)} tentativas",
    )
    blob = json.dumps(proof)
    leaked = [
        nd for i, nd in enumerate(ovb["wormgraph_nodes"]) if i != idx and nd["content"][:40] in blob
    ]
    check("a prova nao revela o conteudo de outra tentativa", not leaked)

    print("\nviolacao 7: forja completa, recomputando tudo em cascata")
    print("  (o mesmo limite de DryRun do corvo-arkhe, nao falha de codigo)")
    t = copy.deepcopy(ovb)
    # Tem de ser um no que era REJECT, senao a "forja" nao muda nada e o
    # teste passa por engano -- foi o que aconteceu na primeira versao, que
    # pegou o indice 4 fixo e ele ja era um acerto.
    target = next(i for i, x in enumerate(t["wormgraph_nodes"]) if x["verdict"] == "Reject")
    nd = t["wormgraph_nodes"][target]
    c = json.loads(nd["content"])
    assert c["resposta"] != c["gabarito"], "o no escolhido ja era acerto"
    c["resposta"] = c["gabarito"]
    nd["content"] = A.canon(c)
    nd["state_id"] = A.h(nd["content"])
    commit = A.h(A.DOM_ATTEMPT, c["nonce"], c["resposta"], f"{c['confianca']:.2f}")
    nd["intent_id"] = A.h(A.DOM_ATTEMPT, c["item_id"], commit)
    nd["verdict"] = "Allow"
    nd["reject_reason"] = None
    prev = None
    for x in t["wormgraph_nodes"]:
        x["parent_ids"] = [prev] if prev else []
        x["node_id"] = A.build_node(
            x["state_id"],
            x["intent_id"],
            x["verdict"],
            x["transition_id"],
            x["reject_reason"],
            x["parent_ids"],
            x["timestamp"],
            x["content"],
        )["node_id"]
        prev = x["node_id"]
    for a in t["attempts"]:
        if a["k"] == target:
            a["resposta"] = c["resposta"]
            a["answer_commit"] = commit
            a["acertou"] = True
            a["verdict"] = "Allow"
            a["reject_reason"] = None
    new_tree = MmrV2()
    for x in t["wormgraph_nodes"]:
        new_tree.append(x["node_id"].encode("utf-8"))
    t["mmr_root"] = new_tree.root_hex()
    t["agent_identity"] = A.canonical_identity(t["wormgraph_nodes"])
    t["trust_root_id"] = "rekor:dryrun:" + A.h(t["mmr_root"])
    t["signatures"] = [A.h(f"selfsig|{t['agent_identity']}")]
    r = A.verify(t)
    check("a forja completa PASSA offline", r["ok"], "esperado: DryRun nao tem ancora externa")
    check(
        "mas a identidade mudou, e e isso que denuncia",
        t["agent_identity"] != ovb["agent_identity"],
    )
    print("  -> Mesma conclusao de sempre: a verificacao offline prova")
    print("     CONSISTENCIA INTERNA. Pra credencial valer pra terceiro, o")
    print("     agent_identity tem de ser publicado num log de transparencia")
    print("     no fim da sessao, por quem nao e o aluno.")

    print("\nrubrica do curriculo (AI-CURRICULUM-SDE.md)")
    try:
        test_curriculum_rubric()
        check("rubrica dos 13 modulos e 4 clausulas valida", True)
    except AssertionError as exc:
        check("rubrica dos 13 modulos e 4 clausulas valida", False, str(exc))

    print()
    print(f"{len(_passed)} passaram, {len(_failed)} falharam")
    for f in _failed:
        print(f"  FALHOU: {f}")
    return 1 if _failed else 0


if __name__ == "__main__":
    if "--only-curriculum" in sys.argv[1:]:
        try:
            test_curriculum_rubric()
        except AssertionError as exc:
            print(f"FAIL  test_curriculum_rubric  — {exc}", file=sys.stderr)
            sys.exit(1)
        print("PASS  test_curriculum_rubric  — 13 módulos e 4 cláusulas verificados")
        sys.exit(0)
    sys.exit(main())

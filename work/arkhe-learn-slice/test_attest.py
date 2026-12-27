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
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
for _extra_path in (
    HERE,
    os.path.join(REPO_ROOT, "python", "arkhe-attestation", "src"),
    os.path.join(REPO_ROOT, "python", "arkhe-native", "python"),
):
    if os.path.isdir(_extra_path) and _extra_path not in sys.path:
        sys.path.insert(0, _extra_path)

import attest_progress as A  # noqa: E402
import scheduler as S  # noqa: E402
from arkhe_native import MmrV2, verify_mmr_v2_inclusion  # noqa: E402

from specs import SPECS  # noqa: E402

_passed, _failed = [], []


def check(name, cond, detail=""):
    (_passed if cond else _failed).append(name)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  — {detail}" if detail else ""))


def build():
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


class TestSpacedActiveRecall(unittest.TestCase):
    """Testes consumidores de repetição espaçada e recordação ativa por falso_aprovado."""

    def _make_bank(self):
        by_spec = {s["id"]: s for s in SPECS}
        return [
            {
                "item_id": "item-mastered",
                "spec": "clamp",
                "source": by_spec["clamp"]["source"],
                "correto": True,
                "tipo": "baseline",
                "erro_nomeado": None,
                "budget": 2000,
            },
            {
                "item_id": "item-falso-aprovado",
                "spec": "clamp",
                "source": (
                    "def clamp(n, lo, hi):\n"
                    "    if n < lo:\n"
                    "        return 0\n"
                    "    if n > hi:\n"
                    "        return hi\n"
                    "    return n"
                ),
                "correto": False,
                "tipo": "spec_fraca",
                "erro_nomeado": "constante 0 no lugar de lo",
                "budget": 2000,
            },
            {
                "item_id": "item-unseen",
                "spec": "binary_search",
                "source": by_spec["binary_search"]["source"],
                "correto": True,
                "tipo": "baseline",
                "erro_nomeado": None,
                "budget": 2000,
            },
        ]

    def test_falso_aprovado_requeued_before_mastered_items(self):
        bank = self._make_bank()
        sched = S.SpacedRepetitionScheduler(bank)

        # Item dominado passa pelo Feynman Gate duas vezes e ganha estabilidade/intervalo alto.
        valid_witness = S.FeynmanGateResult(passed=True, reason="testemunha_invariante_valida")
        s1 = sched.record_outcome(
            "item-mastered", step=0, acertou=True, reject_reason=None, feynman_result=valid_witness
        )
        s2 = sched.record_outcome(
            "item-mastered", step=1, acertou=True, reject_reason=None, feynman_result=valid_witness
        )
        self.assertGreater(s2.stability, s1.stability)
        self.assertGreater(s2.due_step, 3)

        # Item com falso_aprovado tem estabilidade penalizada e entra na janela imediata de recordacao ativa.
        initial_stability = sched.cards["item-falso-aprovado"].stability
        penalized = sched.record_outcome(
            "item-falso-aprovado",
            step=2,
            acertou=False,
            reject_reason="falso_aprovado",
            feynman_result=None,
        )
        self.assertLess(penalized.stability, initial_stability)
        self.assertEqual(penalized.falso_aprovado_count, 1)
        self.assertEqual(penalized.last_error_kind, "falso_aprovado")
        self.assertLessEqual(penalized.due_step - 2, S.ACTIVE_RECALL_WINDOW)
        self.assertFalse(penalized.consolidated)

        # Na janela de recordacao ativa, o item com falso_aprovado deve ser re-selecionado antes de itens dominados.
        picked = sched.select_next(step=penalized.due_step)
        self.assertEqual(picked["item_id"], "item-falso-aprovado")

    def test_deterministic_selection_without_random_choice(self):
        bank = self._make_bank()
        s_a = S.SpacedRepetitionScheduler(bank)
        s_b = S.SpacedRepetitionScheduler(bank)
        seq_a = [s_a.select_next(step=k)["item_id"] for k in range(3)]
        seq_b = [s_b.select_next(step=k)["item_id"] for k in range(3)]
        self.assertEqual(seq_a, seq_b)


class TestFeynmanGate(unittest.TestCase):
    """Testes consumidores do Feynman Gate executável contra specs.py e exercícios de paradoxo."""

    def _buggy_clamp_item(self):
        return {
            "item_id": "item-clamp-bug",
            "spec": "clamp",
            "source": (
                "def clamp(n, lo, hi):\n"
                "    if n < lo:\n"
                "        return 0\n"
                "    if n > hi:\n"
                "        return hi\n"
                "    return n"
            ),
            "correto": False,
            "tipo": "paradoxo_tensao",
            "erro_nomeado": "piso fixo 0 viola intervalo deslocado",
            "budget": 2000,
        }

    def test_attempt_without_counterexample_cannot_promote_stability(self):
        item = self._buggy_clamp_item()
        sched = S.SpacedRepetitionScheduler([item])
        initial_stability = sched.cards[item["item_id"]].stability

        gate_missing = S.verify_feynman_counterexample(item, None)
        self.assertFalse(gate_missing.passed)

        state = sched.record_outcome(
            item["item_id"],
            step=0,
            acertou=True,
            reject_reason=None,
            feynman_result=gate_missing,
        )
        self.assertLessEqual(state.stability, initial_stability)
        self.assertFalse(state.feynman_passed)
        self.assertFalse(state.consolidated)

        # Mesmo com contraexemplo falso (nao refuta o candidato), nao pode promover nem consolidar.
        fake_ce = {
            "invariant_violated": "tenta usar entrada onde candidato concorda com a spec",
            "args": [-3, 0, 10],
            "expected": 0,
        }
        gate_fake = S.verify_feynman_counterexample(item, fake_ce)
        self.assertFalse(gate_fake.passed)
        state2 = sched.record_outcome(
            item["item_id"],
            step=1,
            acertou=True,
            reject_reason=None,
            feynman_result=gate_fake,
        )
        self.assertLessEqual(state2.stability, initial_stability)
        self.assertFalse(state2.consolidated)

    def test_valid_executable_counterexample_promotes_and_consolidates(self):
        item = self._buggy_clamp_item()
        sched = S.SpacedRepetitionScheduler([item])
        valid_ce = {
            "invariant_violated": "quando lo != 0 e n < lo, retornar 0 viola n in [lo, hi]",
            "args": [1, 2, 5],
            "expected": 2,
        }
        gate_ok = S.verify_feynman_counterexample(item, valid_ce)
        self.assertTrue(gate_ok.passed)
        self.assertEqual(gate_ok.expected, 2)
        self.assertEqual(gate_ok.observed, 0)

        prev_stability = sched.cards[item["item_id"]].stability
        for step in range(3):
            st = sched.record_outcome(
                item["item_id"],
                step=step,
                acertou=True,
                reject_reason=None,
                feynman_result=gate_ok,
            )
            self.assertGreater(st.stability, prev_stability)
            prev_stability = st.stability
        self.assertTrue(sched.is_consolidated(item["item_id"]))

    def test_paradox_tension_exercises_exist_in_bank(self):
        bank, _ = A.build_bank(os.path.join(HERE, "exercises", "exercises.json"))
        paradoxes = [i for i in bank if i["tipo"] == "paradoxo_tensao"]
        self.assertGreaterEqual(len(paradoxes), 2)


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
    nd = next(x for x in t["wormgraph_nodes"] if json.loads(x["content"])["confianca"] < 1.0)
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

    print("\nrepeticao espacada, recordacao ativa e Feynman Gate (unittest)")
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    check(
        "TestSpacedActiveRecall + TestFeynmanGate passam",
        result.wasSuccessful(),
        f"{result.testsRun} testes, {len(result.failures)} falhas, {len(result.errors)} erros",
    )

    print()
    print(f"{len(_passed)} passaram, {len(_failed)} falharam")
    for f in _failed:
        print(f"  FALHOU: {f}")
    return 1 if _failed else 0


if __name__ == "__main__":
    sys.exit(main())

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
sys.path.insert(0, HERE)

import attest_progress as A  # noqa: E402
from arkhe_native import MmrV2, verify_mmr_v2_inclusion  # noqa: E402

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
    pub_key, sec_key = A.generate_ed25519_keypair()
    signed_att = A.sign_progress_attestation(nodes, ident, root, sec_key, pub_key)
    ovb = {
        "bundle_version": A.BUNDLE_VERSION,
        "subject": "aluno:simulado:seed99",
        "exercise_bank_fingerprint": fp,
        "bank_items": len(bank),
        "mmr_root": root,
        "agent_identity": ident,
        "trust_root_id": "rekor:dryrun:" + A.h(root),
        "signatures": [signed_att.signature.hex()],
        "signed_attestation": signed_att.to_dict(),
        "calibration_summary": A.calibration(attempts),
        "wormgraph_nodes": nodes,
        "attempts": attempts,
    }
    return ovb, leaves, pub_key.hex()


def main():
    ovb, leaves, trusted_pub = build()
    root_hex = ovb["mmr_root"]

    print("baseline")
    r = A.verify(ovb, trusted_keys=[trusted_pub])
    check("bundle intacto verifica", r["ok"], f"{r['nodes_verified']} tentativas")
    check("identidade confere", r["identity_ok"])
    check("mmr_root confere", r["mmr_root_ok"])
    check("node_id recomputa", r["node_ids_recomputed_ok"])
    check("cadeia de pais intacta", r["parent_chain_ok"])
    check("compromissos de resposta conferem", r["answer_commitments_ok"])
    check("calibracao recomputada confere", r["calibration_ok"])
    check("assinatura confiavel vinculada confere", r["signature_ok"])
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
    r = A.verify(t, trusted_keys=[trusted_pub])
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
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])
    check("  node_id nao recomputa", not r["node_ids_recomputed_ok"])

    print("\nviolacao 3: apagar uma tentativa ruim")
    t = copy.deepcopy(ovb)
    t["wormgraph_nodes"] = [nd for nd in t["wormgraph_nodes"] if nd["verdict"] == "Allow"]
    t["agent_identity"] = A.canonical_identity(t["wormgraph_nodes"])
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])
    check("  cadeia de pais quebra", not r["parent_chain_ok"])

    print("\nviolacao 4: reordenar o historico")
    t = copy.deepcopy(ovb)
    n = t["wormgraph_nodes"]
    n[2], n[9] = n[9], n[2]
    t["agent_identity"] = A.canonical_identity(n)
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])

    print("\nviolacao 5: forjar o trust_root como a chave do criador")
    t = copy.deepcopy(ovb)
    t["trust_root_id"] = A.CREATOR_KEY_ID
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA (INV-CONSCIOUSNESS-04)", not r["ok"])
    check("  erro nomeia o invariante", any("CONSCIOUSNESS-04" in e for e in r.get("errors", [])))

    print("\nviolacao 6: mexer no array `attempts` sem tocar nos nos")
    t = copy.deepcopy(ovb)
    t["attempts"][3]["confianca"] = 0.5
    r = A.verify(t, trusted_keys=[trusted_pub])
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
    for a, x in zip(t["attempts"], t["wormgraph_nodes"]):
        if a["k"] == target:
            a["resposta"] = c["resposta"]
            a["answer_commit"] = commit
            a["acertou"] = True
            a["verdict"] = "Allow"
            a["reject_reason"] = None
        a["node_id"] = x["node_id"]
    new_tree = MmrV2()
    for x in t["wormgraph_nodes"]:
        new_tree.append(x["node_id"].encode("utf-8"))
    t["mmr_root"] = new_tree.root_hex()
    t["agent_identity"] = A.canonical_identity(t["wormgraph_nodes"])
    t["trust_root_id"] = "rekor:dryrun:" + A.h(t["mmr_root"])
    t["calibration_summary"] = A.calibration(t["attempts"])
    t["signatures"] = [A.h(f"selfsig|{t['agent_identity']}")]
    r_signed = A.verify(t, trusted_keys=[trusted_pub])
    check("a forja completa FALHA com assinatura obrigatoria", not r_signed["ok"])
    t["signed_attestation"] = None
    r = A.verify(t, require_signature=False)
    check(
        "a forja completa PASSA offline sem assinatura",
        r["ok"],
        "esperado: DryRun sem assinatura nao tem ancora externa",
    )
    check(
        "mas a identidade mudou, e e isso que denuncia",
        t["agent_identity"] != ovb["agent_identity"],
    )
    print("  -> Mesma conclusao de sempre: a verificacao offline prova")
    print("     CONSISTENCIA INTERNA. Pra credencial valer pra terceiro, o")
    print("     agent_identity tem de ser publicado num log de transparencia")
    print("     no fim da sessao, por quem nao e o aluno.")

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestAttestProgress)
    unit_result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not unit_result.wasSuccessful():
        _failed.append("TestAttestProgress")

    print()
    print(f"{len(_passed)} passaram, {len(_failed)} falharam")
    for f in _failed:
        print(f"  FALHOU: {f}")
    return 1 if _failed else 0


class TestAttestProgress(unittest.TestCase):
    """Testes consumidores fail-closed para `attest_progress.verify`."""

    @staticmethod
    def _build_signed_ovb():
        ovb, _leaves, trusted_pub = build()
        return ovb, trusted_pub

    def test_verify_rejects_forged_calibration_summary(self):
        ovb, trusted_pub = self._build_signed_ovb()
        baseline = A.verify(ovb, trusted_keys=[trusted_pub])
        self.assertTrue(baseline["ok"], f"baseline deveria verificar: {baseline}")
        self.assertTrue(baseline.get("calibration_ok"))

        forged = copy.deepcopy(ovb)
        forged["calibration_summary"]["ece"] = 0.0
        forged["calibration_summary"]["mean_gap"] = 0.0
        forged["calibration_summary"]["falsos_aprovados"] = 0
        forged["calibration_summary"]["brier_score"] = 0.0
        r = A.verify(forged, trusted_keys=[trusted_pub])
        self.assertFalse(r["ok"])
        self.assertFalse(r.get("calibration_ok", True))

        missing = copy.deepcopy(ovb)
        del missing["calibration_summary"]
        r_missing = A.verify(missing, trusted_keys=[trusted_pub])
        self.assertFalse(r_missing["ok"])
        self.assertFalse(r_missing.get("calibration_ok", True))

        drift = copy.deepcopy(ovb)
        drift["calibration_summary"]["ece"] = round(drift["calibration_summary"]["ece"] + 2e-4, 6)
        r_drift = A.verify(drift, trusted_keys=[trusted_pub])
        self.assertFalse(r_drift["ok"])
        self.assertFalse(r_drift.get("calibration_ok", True))

    def test_verify_rejects_attempts_node_mismatch(self):
        ovb, trusted_pub = self._build_signed_ovb()

        empty_attempts = copy.deepcopy(ovb)
        empty_attempts["attempts"] = []
        r_empty = A.verify(empty_attempts, trusted_keys=[trusted_pub])
        self.assertFalse(r_empty["ok"])
        self.assertFalse(r_empty["attempts_match_nodes"])

        truncated = copy.deepcopy(ovb)
        truncated["attempts"] = truncated["attempts"][:-1]
        r_trunc = A.verify(truncated, trusted_keys=[trusted_pub])
        self.assertFalse(r_trunc["ok"])
        self.assertFalse(r_trunc["attempts_match_nodes"])

        swapped = copy.deepcopy(ovb)
        swapped["attempts"][0], swapped["attempts"][1] = (
            swapped["attempts"][1],
            swapped["attempts"][0],
        )
        r_swap = A.verify(swapped, trusted_keys=[trusted_pub])
        self.assertFalse(r_swap["ok"])
        self.assertFalse(r_swap["attempts_match_nodes"])

    def test_verify_fails_closed_without_trusted_bound_signature(self):
        ovb, trusted_pub = self._build_signed_ovb()

        unsigned = copy.deepcopy(ovb)
        unsigned["signed_attestation"] = None
        r_none = A.verify(unsigned, trusted_keys=[trusted_pub])
        self.assertFalse(r_none["ok"])
        self.assertFalse(r_none["signature_ok"])

        r_no_keys = A.verify(ovb)
        self.assertFalse(r_no_keys["ok"])
        self.assertFalse(r_no_keys["signature_ok"])

        r_empty_keys = A.verify(ovb, trusted_keys=[])
        self.assertFalse(r_empty_keys["ok"])
        self.assertFalse(r_empty_keys["signature_ok"])

        other_pub, other_sec = A.generate_ed25519_keypair()
        untrusted = copy.deepcopy(ovb)
        untrusted_att = A.sign_progress_attestation(
            untrusted["wormgraph_nodes"],
            untrusted["agent_identity"],
            untrusted["mmr_root"],
            other_sec,
            other_pub,
        )
        untrusted["signed_attestation"] = untrusted_att.to_dict()
        r_untrusted = A.verify(untrusted, trusted_keys=[trusted_pub])
        self.assertFalse(r_untrusted["ok"])
        self.assertFalse(r_untrusted["signature_ok"])

        # Assinatura valida da chave confiavel, mas vinculada a outro mmr_root/agent_identity
        pub_m, sec_m = A.generate_ed25519_keypair()
        mismatched = copy.deepcopy(ovb)
        wrong_att = A.sign_progress_attestation(
            mismatched["wormgraph_nodes"],
            A.h("identidade-diferente"),
            A.h("raiz-diferente"),
            sec_m,
            pub_m,
        )
        mismatched["signed_attestation"] = wrong_att.to_dict()
        r_mismatch = A.verify(mismatched, trusted_keys=[pub_m.hex()])
        self.assertFalse(r_mismatch["ok"])
        self.assertFalse(r_mismatch["signature_ok"])


if __name__ == "__main__":
    sys.exit(main())

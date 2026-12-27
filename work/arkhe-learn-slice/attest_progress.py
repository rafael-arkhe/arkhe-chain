"""Atesta o progresso do aluno: WormGraph + MMR + OVB, com calibracao real.

    python -I attest_progress.py [n_tentativas]

Diferenca em relacao a atestacao da memoria do Corvo
(`cognition/corvo-arkhe/pipeline/attest.py`): la o
`calibration_summary.samples` ficou **zerado de proposito**, porque calibracao
exige oraculo e o unico dado era o proprio corpus. Aqui existe oraculo -- o
veredito deterministico do `run_slice.py` -- entao a calibracao e medida de
verdade, nao preenchida com numero inventado.

E isso e a metrica pedagogica do produto. A habilidade que se treina em vibe
coding verificado nao e acertar, e a confianca bater com o que a verificacao
provou. ECE (expected calibration error) mede exatamente isso.

## Commit-reveal

A resposta e a confianca do aluno sao **comprometidas antes** de ele ver o
veredito: o no guarda `answer_commit = blake3(nonce|resposta|confianca)` e so
depois os valores revelados. Sem isso a calibracao nao vale nada, porque
bastaria ajustar a confianca depois de saber o resultado. Com o commitment no
WormGraph, alterar a confianca a posteriori quebra a verificacao.

## AVISO: a sessao e SIMULADA

Nao existe aluno. A sessao vem de um modelo parametrizado (`StudentModel`)
com habilidade e excesso de confianca explicitos. Os numeros de calibracao
sao mecanicamente corretos DADA a simulacao -- eles demonstram que o pipeline
mede, nao que algum humano tenha esses numeros.
"""

from __future__ import annotations

import hmac
import json
import math
import os
import random
import sys
from collections.abc import Sequence

from arkhe_attestation import (
    BUNDLE_VERSION,
    Attestation,
    SignedAttestation,
    evaluate_signed,
    generate_ed25519_keypair,
)
from arkhe_native import MmrV2, blake3_hex, verify_mmr_v2_inclusion

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from specs import SPECS  # noqa: E402

DOM_SPEC = b"ARKHE/LEARN/SPEC/v1"
DOM_ITEM = b"ARKHE/LEARN/ITEM/v1"
DOM_ATTEMPT = b"ARKHE/LEARN/ATTEMPT/v1"
CREATOR_KEY_ID = "arkhe:learn:creator:local"
CONF_BUCKETS = (0.5, 0.7, 0.9, 1.0)
CALIBRATION_TOLERANCE = 1e-4


def h(*parts):
    payload = b"".join(p.encode("utf-8") if isinstance(p, str) else p for p in parts)
    return blake3_hex(payload)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Banco de itens
# ---------------------------------------------------------------------------


def spec_digest(spec):
    return h(
        DOM_SPEC,
        canon(
            {
                "id": spec["id"],
                "requirement": spec["requirement"],
                "entry": spec["entry"],
                "cases": spec["cases"],
            }
        ),
    )


def build_bank(exercises_path):
    """Itens = baselines (corretos) + mutantes legiveis (incorretos).

    O banco PRECISA de itens corretos. Se fosse so mutante, a resposta certa
    seria sempre "rejeito" e o exercicio nao mediria julgamento nenhum.
    """
    with open(exercises_path, encoding="utf-8") as fh:
        blob = json.load(fh)
    by_spec = {s["id"]: s for s in SPECS}
    digests = {sid: spec_digest(s) for sid, s in by_spec.items()}
    pyver = f"{sys.version_info.major}.{sys.version_info.minor}"

    bank, seen_base = [], set()
    for e in blob["exercicios"]:
        if not e["legivel"]:
            continue
        sd = digests[e["spec"]]
        if e["spec"] not in seen_base:
            seen_base.add(e["spec"])
            bank.append(
                {
                    "item_id": h(DOM_ITEM, sd, e["baseline"], str(e["budget"]), pyver),
                    "spec": e["spec"],
                    "spec_digest": sd,
                    "source": e["baseline"],
                    "correto": True,
                    "tipo": "baseline",
                    "erro_nomeado": None,
                    "budget": e["budget"],
                    "python": pyver,
                }
            )
        bank.append(
            {
                "item_id": h(DOM_ITEM, sd, e["candidato"], str(e["budget"]), pyver),
                "spec": e["spec"],
                "spec_digest": sd,
                "source": e["candidato"],
                "correto": False,
                "tipo": e["tipo"],
                "erro_nomeado": e["erro_nomeado"],
                "budget": e["budget"],
                "python": pyver,
            }
        )
    return bank, blob.get("fingerprint", "")


# ---------------------------------------------------------------------------
# Aluno simulado
# ---------------------------------------------------------------------------

DIFICULDADE = {
    "baseline": 0.80,  # reconhecer codigo correto
    "nunca_termina": 0.88,  # loop infinito e visivel
    "ache_o_bug": 0.74,
    "spec_fraca": 0.42,  # passa nos testes: o mais dificil
}

# Facilidade PERCEBIDA pelo aluno, que nao e a real. `spec_fraca` e o caso
# critico: o codigo passa em todos os testes, entao parece facil e o aluno
# fica confiante -- e e onde ele mais erra. A distancia entre este dict e o
# DIFICULDADE acima e o que o ECE captura.
PERCEPCAO = {
    "baseline": 0.80,
    "nunca_termina": 0.82,
    "ache_o_bug": 0.76,
    "spec_fraca": 0.78,  # parece facil, acerta 42%
}


class StudentModel:
    """Aluno sintetico com habilidade por tipo e excesso de confianca fixo."""

    def __init__(self, seed=99, overconfidence=0.18):
        self.rng = random.Random(seed)
        self.over = overconfidence

    def answer(self, item):
        p = DIFICULDADE.get(item["tipo"], 0.6)
        acerta = self.rng.random() < p
        # julga "correto" se acertou e o item e correto, etc.
        julga_correto = item["correto"] if acerta else not item["correto"]
        # Confianca ancorada na FACILIDADE PERCEBIDA do tipo, nao na
        # habilidade real -- e justamente a divergencia entre as duas que o
        # ECE mede. Ruido largo pra popular os quatro buckets; com ruido
        # estreito a confianca colapsa em dois e o ECE fica mal demonstrado.
        percebida = PERCEPCAO.get(item["tipo"], 0.6)
        alvo = min(percebida + self.over + self.rng.uniform(-0.30, 0.18), 1.0)
        conf = min(CONF_BUCKETS, key=lambda b: abs(b - alvo))
        return julga_correto, conf


# ---------------------------------------------------------------------------
# WormGraph de tentativas
# ---------------------------------------------------------------------------


def build_node(
    state_id, intent_id, verdict, transition_id, reject_reason, parent_ids, timestamp, content
):
    parts = [
        state_id,
        "|",
        intent_id,
        "|",
        verdict,
        "|",
        transition_id or "",
        "|",
        reject_reason or "",
        "|",
        ",".join(parent_ids),
        "|",
        str(timestamp),
    ]
    return {
        "node_id": h("".join(parts)),
        "state_id": state_id,
        "intent_id": intent_id,
        "verdict": verdict,
        "transition_id": transition_id,
        "reject_reason": reject_reason,
        "parent_ids": parent_ids,
        "timestamp": timestamp,
        "content": content,
    }


def run_session(bank, bank_fp, n_attempts, seed=99):
    rng = random.Random(seed)
    student = StudentModel(seed=seed)

    # sessao balanceada entre corretos e incorretos
    corretos = [i for i in bank if i["correto"]]
    errados = [i for i in bank if not i["correto"]]
    picks = []
    for k in range(n_attempts):
        pool = corretos if (k % 2 == 0 and corretos) else errados
        picks.append(rng.choice(pool))

    nodes, attempts, leaves = [], [], []
    prev = None
    for k, item in enumerate(picks):
        julga_correto, conf = student.answer(item)
        nonce = h(DOM_ATTEMPT, str(seed), str(k))[:32]
        commit = h(DOM_ATTEMPT, nonce, "correto" if julga_correto else "incorreto", f"{conf:.2f}")

        # oraculo: o veredito deterministico ja esta no banco
        certo = julga_correto == item["correto"]
        verdict = "Allow" if certo else "Reject"
        reason = None if certo else ("falso_aprovado" if julga_correto else "falso_rejeitado")

        content = canon(
            {
                "item_id": item["item_id"],
                "spec": item["spec"],
                "tipo": item["tipo"],
                "resposta": "correto" if julga_correto else "incorreto",
                "confianca": conf,
                "nonce": nonce,
                "gabarito": "correto" if item["correto"] else "incorreto",
            }
        )
        state_id = h(content)
        intent_id = h(DOM_ATTEMPT, item["item_id"], commit)
        node = build_node(
            state_id=state_id,
            intent_id=intent_id,
            verdict=verdict,
            transition_id=h(intent_id, str(k)) if certo else None,
            reject_reason=reason,
            parent_ids=([prev] if prev else []),
            timestamp=k,
            content=content,
        )
        nodes.append(node)
        leaves.append(node["node_id"].encode("utf-8"))
        prev = node["node_id"]
        attempts.append(
            {
                "k": k,
                "item_id": item["item_id"],
                "spec": item["spec"],
                "tipo": item["tipo"],
                "erro_nomeado": item["erro_nomeado"],
                "answer_commit": commit,
                "nonce": nonce,
                "resposta": "correto" if julga_correto else "incorreto",
                "confianca": conf,
                "gabarito": "correto" if item["correto"] else "incorreto",
                "acertou": certo,
                "verdict": verdict,
                "reject_reason": reason,
                "node_id": node["node_id"],
            }
        )
    return nodes, attempts, leaves


# ---------------------------------------------------------------------------
# Calibracao
# ---------------------------------------------------------------------------


def calibration(attempts):
    n = len(attempts)
    if not n:
        return {"samples": 0}
    acc = sum(1 for a in attempts if a["acertou"]) / n
    conf = sum(a["confianca"] for a in attempts) / n

    buckets, ece, max_gap = [], 0.0, 0.0
    for b in CONF_BUCKETS:
        grp = [a for a in attempts if a["confianca"] == b]
        if not grp:
            continue
        b_acc = sum(1 for a in grp if a["acertou"]) / len(grp)
        gap = abs(b - b_acc)
        ece += (len(grp) / n) * gap
        max_gap = max(max_gap, gap)
        buckets.append(
            {"confianca": b, "n": len(grp), "acuracia": round(b_acc, 4), "gap": round(gap, 4)}
        )

    return {
        "samples": n,
        "mean_confidence": round(conf, 4),
        "mean_observed_accuracy": round(acc, 4),
        "mean_gap": round(abs(conf - acc), 4),
        "max_gap": round(max_gap, 4),
        "ece": round(ece, 4),
        "buckets": buckets,
        "falsos_aprovados": sum(1 for a in attempts if a["reject_reason"] == "falso_aprovado"),
        "falsos_rejeitados": sum(1 for a in attempts if a["reject_reason"] == "falso_rejeitado"),
    }


# ---------------------------------------------------------------------------
# OVB
# ---------------------------------------------------------------------------


def canonical_identity(nodes):
    return h(canon(nodes))


def sign_progress_attestation(nodes, agent_identity, mmr_root, sec_key, pub_key):
    """Cria e assina um envelope SignedAttestation estruturalmente valido vinculado ao OVB."""
    base = Attestation(
        name="arkhe-learn-slice:progress",
        item_count=len(nodes),
        falsifier_count=len(nodes),
        status="verified",
        artifact_hash=agent_identity,
        tree_commit=mmr_root,
        counterexamples_executed=len(nodes),
    )
    att = Attestation(
        name=base.name,
        item_count=base.item_count,
        falsifier_count=base.falsifier_count,
        status=base.status,
        artifact_hash=base.artifact_hash,
        tree_commit=base.tree_commit,
        counterexamples_executed=base.counterexamples_executed,
        record_hash=base.compute_digest(),
    )
    return SignedAttestation.sign_ed25519(att, sec_key, pub_key)


def _is_strict_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _normalize_trusted_keys(trusted_keys: Sequence[str | bytes] | None) -> list[bytes] | None:
    if (
        trusted_keys is None
        or isinstance(trusted_keys, (str, bytes, bytearray))
        or not isinstance(trusted_keys, Sequence)
    ):
        return None
    normalized: list[bytes] = []
    for key in trusted_keys:
        if isinstance(key, (bytes, bytearray)):
            if not key:
                return None
            normalized.append(bytes(key))
        elif isinstance(key, str):
            if not key or key != key.strip():
                return None
            try:
                raw = bytes.fromhex(key)
            except ValueError:
                return None
            if not raw:
                return None
            normalized.append(raw)
        else:
            return None
    return normalized if normalized else None


def _calibration_matches(actual, expected, tol: float = CALIBRATION_TOLERANCE) -> bool:
    if not isinstance(actual, dict):
        return False
    for int_field in ("samples", "falsos_aprovados", "falsos_rejeitados"):
        val = actual.get(int_field)
        if not _is_strict_int(val) or val != expected[int_field]:
            return False
    for float_field in (
        "mean_confidence",
        "mean_observed_accuracy",
        "mean_gap",
        "max_gap",
        "ece",
    ):
        val = actual.get(float_field)
        if not _is_finite_number(val) or abs(float(val) - float(expected[float_field])) > tol:
            return False
    actual_buckets = actual.get("buckets")
    expected_buckets = expected["buckets"]
    if not isinstance(actual_buckets, list) or len(actual_buckets) != len(expected_buckets):
        return False
    for ab, eb in zip(actual_buckets, expected_buckets):
        if not isinstance(ab, dict):
            return False
        if not _is_strict_int(ab.get("n")) or ab["n"] != eb["n"]:
            return False
        for bf in ("confianca", "acuracia", "gap"):
            bval = ab.get(bf)
            if not _is_finite_number(bval) or abs(float(bval) - float(eb[bf])) > tol:
                return False
    return True


def _verify_bound_signature(
    ovb,
    nodes,
    trusted_keys: Sequence[str | bytes] | None,
    require_signature: bool,
) -> bool:
    signed_env = ovb.get("signed_attestation")
    if not require_signature and signed_env is None:
        return True
    if signed_env is None:
        return False
    norm_keys = _normalize_trusted_keys(trusted_keys)
    if norm_keys is None:
        return False
    try:
        env = SignedAttestation.from_dict(signed_env)
    except (TypeError, ValueError):
        return False
    if not evaluate_signed(env, trusted_keys=norm_keys).allowed:
        return False
    return (
        hmac.compare_digest(env.attestation.tree_commit, ovb["mmr_root"])
        and hmac.compare_digest(env.attestation.artifact_hash, ovb["agent_identity"])
        and env.attestation.item_count == len(nodes)
    )


def verify(
    ovb,
    *,
    trusted_keys: Sequence[str | bytes] | None = None,
    require_signature: bool = True,
):
    """Verifica um OVB de progresso em modo fail-closed.

    Contrato:
      - `trusted_keys`: sequencia explicita de chaves publicas confiaveis (hex ou bytes).
      - `require_signature`: quando True (padrao), exige `signed_attestation` nao-nulo
        validado contra `trusted_keys` e vinculado a `mmr_root` + `agent_identity`.
    """
    errs = []
    nodes = ovb.get("wormgraph_nodes") or []
    for field in ("mmr_root", "agent_identity", "trust_root_id"):
        if not ovb.get(field):
            errs.append(f"{field} ausente")
    if not ovb.get("signatures"):
        errs.append("signatures ausentes")
    if not nodes:
        errs.append("wormgraph vazio")
    if ovb.get("bundle_version") != BUNDLE_VERSION:
        errs.append("versao nao suportada")
    if ovb.get("trust_root_id") == CREATOR_KEY_ID:
        errs.append("trust_root_id == creator_key_id (INV-CONSCIOUSNESS-04)")
    if errs:
        return {"ok": False, "errors": errs}

    identity_ok = canonical_identity(nodes) == ovb["agent_identity"]
    content_bound = all(nd["state_id"] == h(nd["content"]) for nd in nodes)
    node_ids_ok = all(
        nd["node_id"]
        == build_node(
            nd["state_id"],
            nd["intent_id"],
            nd["verdict"],
            nd["transition_id"],
            nd["reject_reason"],
            nd["parent_ids"],
            nd["timestamp"],
            nd["content"],
        )["node_id"]
        for nd in nodes
    )
    chain_ok = not nodes[0]["parent_ids"] and all(
        nodes[i]["parent_ids"] == [nodes[i - 1]["node_id"]] for i in range(1, len(nodes))
    )
    mmr_check = MmrV2()
    for nd in nodes:
        mmr_check.append(nd["node_id"].encode("utf-8"))
    mmr_ok = mmr_check.root_hex() == ovb["mmr_root"]
    trust_ok = ovb["trust_root_id"] == "rekor:dryrun:" + h(ovb["mmr_root"])

    # Commit-reveal, amarrado na cadeia.
    #
    # O compromisso entra no `intent_id`, que entra no `node_id`, que entra no
    # mmr_root. Entao recomputar o commitment a partir do conteudo revelado e
    # comparar o intent_id resultante prova que a resposta e a confianca sao
    # as mesmas que foram comprometidas ANTES de o aluno ver o veredito.
    # Mexer na confianca depois quebra aqui, no state_id e no node_id.
    commits_ok = True
    parsed_nodes = []
    seen_node_ids = set()
    for nd in nodes:
        try:
            c = json.loads(nd["content"])
            if not isinstance(c, dict):
                commits_ok = False
                break
            commit = h(DOM_ATTEMPT, c["nonce"], c["resposta"], f"{c['confianca']:.2f}")
            if h(DOM_ATTEMPT, c["item_id"], commit) != nd["intent_id"]:
                commits_ok = False
                break
            acertou = c["resposta"] == c["gabarito"]
            expected_verdict = "Allow" if acertou else "Reject"
            expected_reason = (
                None
                if acertou
                else ("falso_aprovado" if c["resposta"] == "correto" else "falso_rejeitado")
            )
            if nd["verdict"] != expected_verdict or nd["reject_reason"] != expected_reason:
                commits_ok = False
                break
            node_id = nd["node_id"]
            if node_id in seen_node_ids:
                commits_ok = False
                break
            seen_node_ids.add(node_id)
            parsed_nodes.append((c, commit, acertou))
        except (KeyError, ValueError, TypeError):
            commits_ok = False
            break

    # Recomputa calibration_summary a partir dos nos verificados (fail-closed).
    if commits_ok and len(parsed_nodes) == len(nodes):
        node_records = [
            {
                "acertou": acertou,
                "confianca": c["confianca"],
                "reject_reason": nd["reject_reason"],
            }
            for (c, _commit, acertou), nd in zip(parsed_nodes, nodes)
        ]
        calibration_ok = _calibration_matches(
            ovb.get("calibration_summary"),
            calibration(node_records),
        )
    else:
        calibration_ok = False

    # Bijecao 1:1 entre `attempts` e `wormgraph_nodes` (item_id, answer_commit, intent_id, node_id).
    attempts = ovb.get("attempts")
    attempts_consistent = commits_ok and isinstance(attempts, list) and len(attempts) == len(nodes)
    if attempts_consistent:
        for k, (a, nd, (c, expected_commit, acertou)) in enumerate(
            zip(attempts, nodes, parsed_nodes)
        ):
            try:
                if not isinstance(a, dict):
                    attempts_consistent = False
                    break
                a_commit = h(DOM_ATTEMPT, a["nonce"], a["resposta"], f"{a['confianca']:.2f}")
                if (
                    a_commit != a["answer_commit"]
                    or a["answer_commit"] != expected_commit
                    or a["item_id"] != c["item_id"]
                    or h(DOM_ATTEMPT, a["item_id"], a["answer_commit"]) != nd["intent_id"]
                    or a["node_id"] != nd["node_id"]
                    or a["spec"] != c["spec"]
                    or a["tipo"] != c["tipo"]
                    or a["nonce"] != c["nonce"]
                    or a["resposta"] != c["resposta"]
                    or a["confianca"] != c["confianca"]
                    or a["gabarito"] != c["gabarito"]
                    or a["verdict"] != nd["verdict"]
                    or a["reject_reason"] != nd["reject_reason"]
                    or a["acertou"] is not acertou
                    or a["k"] != k
                    or a["k"] != nd["timestamp"]
                ):
                    attempts_consistent = False
                    break
            except (KeyError, ValueError, TypeError):
                attempts_consistent = False
                break

    signature_ok = _verify_bound_signature(ovb, nodes, trusted_keys, require_signature)

    allows = sum(1 for nd in nodes if nd["verdict"] == "Allow")
    return {
        "ok": all(
            [
                identity_ok,
                content_bound,
                node_ids_ok,
                chain_ok,
                mmr_ok,
                trust_ok,
                commits_ok,
                calibration_ok,
                attempts_consistent,
                signature_ok,
            ]
        ),
        "nodes_verified": len(nodes),
        "allows": allows,
        "rejects": len(nodes) - allows,
        "identity_ok": identity_ok,
        "content_bound_to_chain": content_bound,
        "node_ids_recomputed_ok": node_ids_ok,
        "parent_chain_ok": chain_ok,
        "mmr_root_ok": mmr_ok,
        "signature_ok": signature_ok,
        "trust_root_derivation_ok": trust_ok,
        "answer_commitments_ok": commits_ok,
        "calibration_ok": calibration_ok,
        "calibration_recomputed_ok": calibration_ok,
        "attempts_match_nodes": attempts_consistent,
        "attempts_bijection_ok": attempts_consistent,
        "trust_root_independent": ovb["trust_root_id"] != CREATOR_KEY_ID,
        "errors": [],
    }


def main():
    n_attempts = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    ex_path = os.path.join(HERE, "exercises", "exercises.json")
    if not os.path.isfile(ex_path):
        sys.exit("rode `python -I run_slice.py` primeiro")

    bank, bank_fp = build_bank(ex_path)
    nodes, attempts, leaves = run_session(bank, bank_fp, n_attempts)

    mmr_tree = MmrV2()
    for leaf in leaves:
        mmr_tree.append(leaf)
    mmr_root = mmr_tree.root_hex()
    agent_identity = canonical_identity(nodes)
    cal = calibration(attempts)
    pub_key, sec_key = generate_ed25519_keypair()
    signed_att = sign_progress_attestation(nodes, agent_identity, mmr_root, sec_key, pub_key)

    ovb = {
        "bundle_version": BUNDLE_VERSION,
        "subject": "aluno:simulado:seed99",
        "SIMULADO": "sessao sintetica; nao ha aluno real. Ver docstring.",
        "exercise_bank_fingerprint": bank_fp,
        "bank_items": len(bank),
        "mmr_root": mmr_root,
        "agent_identity": agent_identity,
        "trust_root_id": "rekor:dryrun:" + h(mmr_root),
        "signatures": [signed_att.signature.hex()],
        "signed_attestation": signed_att.to_dict(),
        "calibration_summary": cal,
        "wormgraph_nodes": nodes,
        "attempts": attempts,
    }
    report = verify(ovb, trusted_keys=[pub_key.hex()])

    out = os.path.join(HERE, "progress")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "ovb.json"), "w", encoding="utf-8") as fh:
        json.dump(ovb, fh, ensure_ascii=False, indent=2)

    # prova de inclusao de uma tentativa, pra mostrar o caso de uso
    idx = min(7, len(leaves) - 1)
    proof = mmr_tree.inclusion_proof(idx)
    proof_ok = verify_mmr_v2_inclusion(
        leaves[idx],
        proof["leaf_index"],
        proof["total_leaves"],
        proof["hashes"],
        proof["directions"],
        mmr_root,
        proof["profile"],
    )
    with open(os.path.join(out, "inclusion_proof.json"), "w", encoding="utf-8") as fh:
        json.dump(
            {"attempt": attempts[idx], "proof": proof, "mmr_root": mmr_root, "verifica": proof_ok},
            fh,
            ensure_ascii=False,
            indent=2,
        )

    print(
        f"banco de itens        : {len(bank)} "
        f"({sum(1 for i in bank if i['correto'])} corretos, "
        f"{sum(1 for i in bank if not i['correto'])} incorretos)"
    )
    print(f"fingerprint do banco  : {bank_fp[:32]}...")
    print(f"tentativas            : {len(attempts)}")
    print(f"  acertos (Allow)     : {report['allows']}")
    print(f"  erros (Reject)      : {report['rejects']}")
    print(f"    falso aprovado    : {cal['falsos_aprovados']}")
    print(f"    falso rejeitado   : {cal['falsos_rejeitados']}")
    print()
    print("CALIBRACAO (a metrica do produto)")
    print(f"  confianca media     : {cal['mean_confidence']}")
    print(f"  acuracia observada  : {cal['mean_observed_accuracy']}")
    print(f"  gap medio           : {cal['mean_gap']}")
    print(f"  gap maximo (bucket) : {cal['max_gap']}")
    print(f"  ECE                 : {cal['ece']}")
    for b in cal["buckets"]:
        print(
            f"    conf {b['confianca']:.1f}  n={b['n']:3d}  "
            f"acuracia={b['acuracia']:.2f}  gap={b['gap']:.2f}"
        )
    print()
    print(f"agent_identity        : {agent_identity}")
    print(f"mmr_root              : {mmr_root}")
    print(f"verificacao           : {'OK' if report['ok'] else 'FALHOU'}")
    print(
        f"prova de inclusao #{idx}  : "
        f"{'OK' if proof_ok else 'FALHOU'} "
        f"({len(proof['hashes'])} hashes, perfil {proof['profile']})"
    )
    print(f"saida                 : {out}")
    return ovb


if __name__ == "__main__":
    main()

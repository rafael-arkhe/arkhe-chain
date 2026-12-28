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

import argparse
import hmac
import json
import math
import os
import random
import sys
from collections.abc import Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
for _extra_path in (
    HERE,
    os.path.join(REPO_ROOT, "python", "arkhe-attestation", "src"),
    os.path.join(REPO_ROOT, "python", "arkhe-native", "python"),
):
    if os.path.isdir(_extra_path) and _extra_path not in sys.path:
        sys.path.insert(0, _extra_path)

from arkhe_attestation import (  # noqa: E402
    BUNDLE_VERSION,
    Attestation,
    SignedAttestation,
    evaluate_signed,
    generate_ed25519_keypair,
)
from arkhe_native import MmrV2, blake3_hex, verify_mmr_v2_inclusion  # noqa: E402
from scheduler import (  # noqa: E402
    CONSOLIDATION_STABILITY_THRESHOLD,
    CURIOSITY_ANOMALY_TYPES,
    MEMORIZATION_CUES,
    CuriosityAnomalyPrompt,
    FeynmanGateResult,
    SpacedRepetitionScheduler,
    get_memorization_cue,
    verify_feynman_counterexample,
)

from specs import SPECS  # noqa: E402

DOM_SPEC = b"ARKHE/LEARN/SPEC/v1"
DOM_ITEM = b"ARKHE/LEARN/ITEM/v1"
DOM_ATTEMPT = b"ARKHE/LEARN/ATTEMPT/v1"
DOM_CARD_STATE = b"ARKHE/LEARN/CARD_STATE/v1"
DOM_FEYNMAN_CE = b"ARKHE/LEARN/FEYNMAN_CE/v1"
DOM_MEMORIZATION_CUE = b"ARKHE/LEARN/MEMORIZATION_CUE/v1"
DOM_CURIOSITY_HYPOTHESIS = b"ARKHE/LEARN/CURIOSITY_HYPOTHESIS/v1"
DOM_SESSION_HEADER = b"ARKHE/LEARN/SESSION_HEADER/v1"
DOM_IDENTITY = b"ARKHE/LEARN/IDENTITY/v1"
STATUS_VERIFIED = "verified"
STATUS_REVIEW_BLOCKED_OPEN_HYPOTHESES = "review_blocked_open_hypotheses"
CREATOR_KEY_ID = "arkhe:learn:creator:local"
CONF_BUCKETS = (0.5, 0.7, 0.9, 1.0)
CALIBRATION_TOLERANCE = 1e-4
SUPPORTED_POLICIES = ("spaced",)
RETENTION_METHOD_KEYS = (
    "spaced_repetition",
    "active_recall_falso_aprovado",
    "feynman_gate",
    "paradox_tension_exercises",
)
ATTEMPT_MEMORIZATION_CUE_KEY = "memorization_cue"
OVB_CURIOSITY_FIELDS = ("curiosity_hypotheses", "review_closable")


def h(*parts):
    payload = b"".join(p.encode("utf-8") if isinstance(p, str) else p for p in parts)
    return blake3_hex(payload)


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _card_state_hash(card_state: dict) -> str:
    return h(DOM_CARD_STATE, canon(card_state))


def _feynman_counterexample_hash(feynman_ce) -> str:
    return h(DOM_FEYNMAN_CE, canon(feynman_ce))


def _memorization_cue_hash(memorization_cue) -> str:
    return h(DOM_MEMORIZATION_CUE, canon(memorization_cue))


def _curiosity_hypothesis_hash(curiosity_hypothesis) -> str:
    return h(DOM_CURIOSITY_HYPOTHESIS, canon(curiosity_hypothesis))


def _session_header_hash(
    *,
    bundle_version,
    subject,
    policy,
    exercise_bank_fingerprint,
    bank_items,
) -> str:
    return h(
        DOM_SESSION_HEADER,
        canon(
            {
                "bundle_version": bundle_version,
                "subject": subject,
                "policy": policy,
                "exercise_bank_fingerprint": exercise_bank_fingerprint,
                "bank_items": bank_items,
            }
        ),
    )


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
            first_case = by_spec[e["spec"]]["cases"][0]
            bank.append(
                {
                    "item_id": h(DOM_ITEM, sd, e["baseline"], str(e["budget"]), pyver),
                    "spec": e["spec"],
                    "spec_digest": sd,
                    "source": e["baseline"],
                    "correto": True,
                    "tipo": "baseline",
                    "erro_nomeado": None,
                    "tensao": None,
                    "contraexemplo": {
                        "args": first_case["args"],
                        "expected": first_case["expected"],
                    },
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
                "tensao": e.get("tensao"),
                "contraexemplo": e.get("contraexemplo"),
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
    "paradoxo_tensao": 0.45,  # tensao de engenharia: parece plausivel, viola invariante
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
    "paradoxo_tensao": 0.78,  # paradoxo parece limpo, induz falso_aprovado
}


class StudentModel:
    """Aluno sintetico com habilidade por tipo e excesso de confianca fixo."""

    def __init__(self, seed=99, overconfidence=0.18, resolve_curiosity=True):
        self.rng = random.Random(seed)
        self.over = overconfidence
        self.resolve_curiosity = resolve_curiosity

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

    def feynman_attempt(self, item, acertou):
        """Gera explicacao Feynman + contraexemplo minimo na sessao simulada."""
        if not acertou:
            return None
        # Em 25% dos acertos simulados o aluno nao consegue formular o contraexemplo.
        if self.rng.random() < 0.25:
            return None
        ce = item.get("contraexemplo")
        if not ce or "args" not in ce:
            return None
        explanation = (
            item.get("tensao")
            or item.get("erro_nomeado")
            or f"preserva a invariante da especificacao {item['spec']}"
        )
        return {
            "invariant_violated": explanation,
            "args": ce["args"],
            "expected": ce.get("expected"),
        }

    def curiosity_hypothesis_attempt(
        self,
        item: dict,
        prompt: CuriosityAnomalyPrompt,
        cue=None,
    ) -> tuple[str, str] | None:
        """Submete (falsifiable_question, minimal_experiment) para fechar anomalia aberta."""
        if not self.resolve_curiosity:
            return None
        invariant = (
            cue.invariant
            if cue is not None
            else (
                item.get("tensao")
                or item.get("erro_nomeado")
                or f"invariante da especificacao {prompt.spec}"
            )
        )
        falsifiable_question = f"Por que o caso {prompt.tipo} em {prompt.spec} viola: {invariant}?"
        ce = item.get("contraexemplo")
        if isinstance(ce, dict) and "args" in ce:
            minimal_experiment = (
                f"Executar {prompt.spec}{tuple(ce['args'])!r} e comparar saida observada "
                f"com esperada {ce.get('expected')!r}."
            )
        elif cue is not None:
            minimal_experiment = f"Reproduzir contraexemplo minimo: {cue.minimal_counterexample}."
        else:
            minimal_experiment = (
                f"Executar caso de fronteira em {prompt.spec} para refutar "
                f"{prompt.erro_nomeado or prompt.tipo}."
            )
        return falsifiable_question, minimal_experiment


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


def run_session(
    bank,
    bank_fp,
    n_attempts,
    seed=99,
    policy="spaced",
    *,
    subject: str | None = None,
    student=None,
    resolve_curiosity=True,
    return_scheduler: bool = False,
):
    if policy not in SUPPORTED_POLICIES:
        raise ValueError(f"politica nao suportada: {policy}")

    resolved_subject = subject or f"aluno:simulado:seed{seed}"
    header_hash = _session_header_hash(
        bundle_version=BUNDLE_VERSION,
        subject=resolved_subject,
        policy=policy,
        exercise_bank_fingerprint=bank_fp,
        bank_items=len(bank),
    )

    student = (
        student
        if student is not None
        else StudentModel(seed=seed, resolve_curiosity=resolve_curiosity)
    )
    scheduler = SpacedRepetitionScheduler(bank)
    spec_by_id = {s["id"]: s for s in SPECS}

    nodes, attempts, leaves = [], [], []
    prev = None
    for k in range(n_attempts):
        item = scheduler.select_next(step=k, want_correct=(k % 2 == 0))
        julga_correto, conf = student.answer(item)
        nonce = h(DOM_ATTEMPT, str(seed), str(k))[:32]
        commit = h(DOM_ATTEMPT, nonce, "correto" if julga_correto else "incorreto", f"{conf:.2f}")

        # oraculo: o veredito deterministico ja esta no banco
        certo = julga_correto == item["correto"]
        verdict = "Allow" if certo else "Reject"
        reason = None if certo else ("falso_aprovado" if julga_correto else "falso_rejeitado")

        feynman_ce = student.feynman_attempt(item, certo)
        if certo:
            feynman_result = verify_feynman_counterexample(item, feynman_ce, spec_by_id=spec_by_id)
        else:
            feynman_result = FeynmanGateResult(passed=False, reason="resposta_incorreta")

        card_state = scheduler.record_outcome(
            item["item_id"],
            step=k,
            acertou=certo,
            reject_reason=reason,
            feynman_result=feynman_result,
        )
        card_state_dict = card_state.to_dict()

        cue = get_memorization_cue(item.get("erro_nomeado"))
        memorization_cue_dict = cue.to_dict() if cue is not None else None

        curiosity_hypothesis_dict = None
        prompt = scheduler.open_hypotheses.get(item["item_id"])
        if prompt is not None and prompt.triggered_at_step == k:
            submission = student.curiosity_hypothesis_attempt(item, prompt, cue=cue)
            if submission is not None:
                try:
                    question, experiment = submission
                    prompt = scheduler.resolve_hypothesis(item["item_id"], question, experiment)
                except (TypeError, ValueError):
                    prompt = scheduler.open_hypotheses[item["item_id"]]
            curiosity_hypothesis_dict = prompt.to_dict()

        node_payload = {
            "item_id": item["item_id"],
            "spec": item["spec"],
            "tipo": item["tipo"],
            "erro_nomeado": item["erro_nomeado"],
            "resposta": "correto" if julga_correto else "incorreto",
            "confianca": conf,
            "nonce": nonce,
            "gabarito": "correto" if item["correto"] else "incorreto",
            "feynman_gate_passed": feynman_result.passed,
            "feynman_gate_reason": feynman_result.reason,
            "card_state_hash": _card_state_hash(card_state_dict),
            "feynman_counterexample_hash": _feynman_counterexample_hash(feynman_ce),
            "memorization_cue_hash": _memorization_cue_hash(memorization_cue_dict),
            "curiosity_hypothesis_hash": _curiosity_hypothesis_hash(curiosity_hypothesis_dict),
        }
        if k == 0:
            node_payload["session_header_hash"] = header_hash
        content = canon(node_payload)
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
                "feynman_counterexample": feynman_ce,
                "feynman_gate_passed": feynman_result.passed,
                "feynman_gate_reason": feynman_result.reason,
                "card_state": card_state_dict,
                "memorization_cue": memorization_cue_dict,
                "curiosity_hypothesis": curiosity_hypothesis_dict,
                "node_id": node["node_id"],
            }
        )
    if return_scheduler:
        return nodes, attempts, leaves, scheduler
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


def build_retention_summary(bank, attempts, *, policy: str = "spaced"):
    """Monta o resumo deterministico de metodos de retencao da sessao."""
    del bank  # flags sao derivadas das evidencias efetivamente executadas na sessao
    paradox_items = {a["item_id"] for a in attempts if a["tipo"] == "paradoxo_tensao"}
    retention_methods = {
        "spaced_repetition": policy == "spaced"
        and any(
            a["card_state"]["interval"] > 0 and a["card_state"]["due_step"] > a["k"]
            for a in attempts
        ),
        "active_recall_falso_aprovado": any(
            a["reject_reason"] == "falso_aprovado"
            and a["card_state"]["last_error_kind"] == "falso_aprovado"
            and a["card_state"]["falso_aprovado_count"] > 0
            for a in attempts
        ),
        "feynman_gate": any(a["feynman_gate_passed"] for a in attempts),
        "paradox_tension_exercises": len(paradox_items) >= 2,
    }
    active_count = sum(1 for active in retention_methods.values() if active)
    return {
        **retention_methods,
        "active_count": active_count,
        "total_count": len(retention_methods),
        "percent": round(100.0 * active_count / len(retention_methods), 1),
        "feynman_passed": sum(1 for a in attempts if a["feynman_gate_passed"]),
        "consolidated_items": len(
            {a["item_id"] for a in attempts if a["card_state"]["consolidated"]}
        ),
    }


def collect_curiosity_hypotheses(scheduler: SpacedRepetitionScheduler) -> list[dict]:
    """Retorna todas as hipoteses de curiosidade (abertas/resolvidas) em ordem deterministica."""
    return [
        prompt.to_dict()
        for prompt in sorted(
            scheduler.open_hypotheses.values(),
            key=lambda p: (p.triggered_at_step, p.item_id),
        )
    ]


def _is_hypothesis_resolved(hypothesis: dict) -> bool:
    if not isinstance(hypothesis, dict) or hypothesis.get("resolved") is not True:
        return False
    question = hypothesis.get("falsifiable_question")
    experiment = hypothesis.get("minimal_experiment")
    return (
        isinstance(question, str)
        and len(question.strip()) >= 10
        and "?" in question
        and isinstance(experiment, str)
        and len(experiment.strip()) >= 10
    )


def build_curiosity_hypotheses_summary(attempts) -> dict:
    """Monta o resumo deterministico de hipoteses/anomalias de curiosidade da sessao."""
    latest_by_item: dict[str, dict] = {}
    for attempt in attempts:
        hyp = attempt.get("curiosity_hypothesis")
        if isinstance(hyp, dict) and isinstance(hyp.get("item_id"), str):
            latest_by_item[hyp["item_id"]] = hyp

    hypotheses = sorted(
        latest_by_item.values(),
        key=lambda p: (p.get("triggered_at_step", -1), p.get("item_id", "")),
    )
    pending = [p for p in hypotheses if not _is_hypothesis_resolved(p)]
    resolved = [p for p in hypotheses if _is_hypothesis_resolved(p)]
    return {
        "can_close_review": len(pending) == 0,
        "total_count": len(hypotheses),
        "resolved_count": len(resolved),
        "pending_count": len(pending),
        "pending": pending,
        "hypotheses": hypotheses,
    }


def resolve_bundle_status(curiosity_hypotheses: dict | None) -> str:
    """Resolve o status do OVB em modo fail-closed conforme hipoteses abertas."""
    if (
        isinstance(curiosity_hypotheses, dict)
        and curiosity_hypotheses.get("can_close_review") is True
        and _is_strict_int(curiosity_hypotheses.get("pending_count"))
        and curiosity_hypotheses["pending_count"] == 0
        and curiosity_hypotheses.get("pending") == []
    ):
        return STATUS_VERIFIED
    return STATUS_REVIEW_BLOCKED_OPEN_HYPOTHESES


# ---------------------------------------------------------------------------
# OVB
# ---------------------------------------------------------------------------


def canonical_identity(
    nodes,
    *,
    bundle_version: int,
    subject: str,
    policy: str,
    exercise_bank_fingerprint: str,
    bank_items: int,
) -> str:
    return h(
        DOM_IDENTITY,
        canon(
            {
                "bundle_version": bundle_version,
                "subject": subject,
                "policy": policy,
                "exercise_bank_fingerprint": exercise_bank_fingerprint,
                "bank_items": bank_items,
                "wormgraph_nodes": nodes,
            }
        ),
    )


def sign_progress_attestation(
    nodes,
    agent_identity,
    mmr_root,
    sec_key,
    pub_key,
    *,
    counterexamples_executed: int | None = None,
    status: str = STATUS_VERIFIED,
):
    """Cria e assina um envelope SignedAttestation estruturalmente valido vinculado ao OVB."""
    executed = len(nodes) if counterexamples_executed is None else counterexamples_executed
    base = Attestation(
        name="arkhe-learn-slice:progress",
        item_count=len(nodes),
        falsifier_count=len(nodes),
        status=status,
        artifact_hash=agent_identity,
        tree_commit=mmr_root,
        counterexamples_executed=executed,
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


def build_ovb(
    bank,
    bank_fp,
    nodes,
    attempts,
    leaves,
    *,
    policy: str = "spaced",
    seed: int = 99,
    subject: str | None = None,
    include_simulado: bool = False,
    sec_key: bytes | None = None,
    pub_key: bytes | None = None,
    counterexamples_executed: int | None = None,
):
    """Constroi um OVB deterministico com status bloqueado se houver hipoteses abertas."""
    mmr_tree = MmrV2()
    for leaf in leaves:
        mmr_tree.append(leaf)
    mmr_root = mmr_tree.root_hex()
    resolved_subject = subject or f"aluno:simulado:seed{seed}"
    agent_identity = canonical_identity(
        nodes,
        bundle_version=BUNDLE_VERSION,
        subject=resolved_subject,
        policy=policy,
        exercise_bank_fingerprint=bank_fp,
        bank_items=len(bank),
    )
    cal = calibration(attempts)
    retention_summary = build_retention_summary(bank, attempts, policy=policy)
    curiosity_summary = build_curiosity_hypotheses_summary(attempts)
    status = resolve_bundle_status(curiosity_summary)

    if pub_key is None or sec_key is None:
        pub_key, sec_key = generate_ed25519_keypair()
    signed_att = sign_progress_attestation(
        nodes,
        agent_identity,
        mmr_root,
        sec_key,
        pub_key,
        counterexamples_executed=counterexamples_executed,
        status=status,
    )
    ovb = {
        "bundle_version": BUNDLE_VERSION,
        "status": status,
        "subject": resolved_subject,
    }
    if include_simulado:
        ovb["SIMULADO"] = "sessao sintetica; nao ha aluno real. Ver docstring."
    ovb.update(
        {
            "policy": policy,
            "exercise_bank_fingerprint": bank_fp,
            "bank_items": len(bank),
            "mmr_root": mmr_root,
            "agent_identity": agent_identity,
            "trust_root_id": "rekor:dryrun:" + h(mmr_root),
            "signatures": [signed_att.signature.hex()],
            "signed_attestation": signed_att.to_dict(),
            "calibration_summary": cal,
            "retention_methods": retention_summary,
            "curiosity_hypotheses": curiosity_summary,
            "review_closable": curiosity_summary["can_close_review"],
            "wormgraph_nodes": nodes,
            "attempts": attempts,
        }
    )
    return ovb, mmr_tree, pub_key.hex()


def _is_strict_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(ch in "0123456789abcdef" for ch in value)
    )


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


def _card_state_bound_valid(a, c) -> bool:
    if not isinstance(a, dict) or not isinstance(c, dict):
        return False
    expected_hash = c.get("card_state_hash")
    cs = a.get("card_state")
    if not isinstance(expected_hash, str) or len(expected_hash) != 64 or not isinstance(cs, dict):
        return False
    return hmac.compare_digest(_card_state_hash(cs), expected_hash)


def _feynman_counterexample_bound_valid(a, c) -> bool:
    if not isinstance(a, dict) or not isinstance(c, dict):
        return False
    if "feynman_counterexample" not in a:
        return False
    expected_hash = c.get("feynman_counterexample_hash")
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        return False
    ce = a["feynman_counterexample"]
    if ce is not None and not isinstance(ce, dict):
        return False
    if c.get("feynman_gate_passed") is True and not isinstance(ce, dict):
        return False
    return hmac.compare_digest(_feynman_counterexample_hash(ce), expected_hash)


def _memorization_cue_bound_valid(a, c) -> bool:
    if not isinstance(a, dict) or not isinstance(c, dict):
        return False
    if "memorization_cue" not in a or "erro_nomeado" not in a or "erro_nomeado" not in c:
        return False
    expected_hash = c.get("memorization_cue_hash")
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        return False
    cue = a["memorization_cue"]
    if cue is not None and not isinstance(cue, dict):
        return False
    erro_nomeado = a["erro_nomeado"]
    if erro_nomeado != c["erro_nomeado"]:
        return False
    if erro_nomeado is None or (isinstance(erro_nomeado, str) and not erro_nomeado.strip()):
        if cue is not None:
            return False
    elif isinstance(erro_nomeado, str):
        expected_cue = get_memorization_cue(erro_nomeado)
        if expected_cue is None or cue != expected_cue.to_dict():
            return False
    else:
        return False
    return hmac.compare_digest(_memorization_cue_hash(cue), expected_hash)


def _curiosity_hypothesis_bound_valid(k: int, a, nd, c) -> bool:
    if not isinstance(a, dict) or not isinstance(nd, dict) or not isinstance(c, dict):
        return False
    if "curiosity_hypothesis" not in a:
        return False
    expected_hash = c.get("curiosity_hypothesis_hash")
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        return False
    hyp = a["curiosity_hypothesis"]
    if hyp is not None and not isinstance(hyp, dict):
        return False
    if not hmac.compare_digest(_curiosity_hypothesis_hash(hyp), expected_hash):
        return False
    if nd.get("reject_reason") == "falso_aprovado" and c.get("tipo") in CURIOSITY_ANOMALY_TYPES:
        if not isinstance(hyp, dict):
            return False
    if hyp is not None:
        if (
            hyp.get("item_id") != c.get("item_id")
            or hyp.get("spec") != c.get("spec")
            or hyp.get("tipo") not in CURIOSITY_ANOMALY_TYPES
            or not _is_strict_int(hyp.get("triggered_at_step"))
            or hyp["triggered_at_step"] != k
            or not isinstance(hyp.get("resolved"), bool)
        ):
            return False
        if hyp["resolved"] and not _is_hypothesis_resolved(hyp):
            return False
    return True


def _feynman_attempt_valid(a, c, acertou: bool) -> bool:
    if not isinstance(a, dict) or not isinstance(c, dict):
        return False
    c_feynman = c.get("feynman_gate_passed")
    a_feynman = a.get("feynman_gate_passed")
    c_reason = c.get("feynman_gate_reason")
    a_reason = a.get("feynman_gate_reason")
    if (
        not isinstance(c_feynman, bool)
        or not isinstance(a_feynman, bool)
        or not isinstance(c_reason, str)
        or not c_reason.strip()
        or not isinstance(a_reason, str)
        or a_reason != c_reason
    ):
        return False
    if a_feynman is not c_feynman:
        return False
    if not acertou and c_feynman:
        return False
    cs = a.get("card_state")
    if not isinstance(cs, dict):
        return False
    if cs.get("item_id") != a.get("item_id") or cs.get("spec") != a.get("spec"):
        return False
    cs_feynman = cs.get("feynman_passed")
    cs_consolidated = cs.get("consolidated")
    cs_stability = cs.get("stability")
    if (
        not isinstance(cs_feynman, bool)
        or not isinstance(cs_consolidated, bool)
        or not _is_finite_number(cs_stability)
    ):
        return False
    if cs_feynman is not c_feynman:
        return False
    expected_consolidated = c_feynman and float(cs_stability) >= CONSOLIDATION_STABILITY_THRESHOLD
    return cs_consolidated is expected_consolidated


def _derive_retention_flags(parsed_nodes, nodes, attempts) -> dict[str, bool]:
    """Deriva as 4 flags de retencao exclusivamente dos nos verificados e estados selados."""
    spaced_repetition = any(
        _is_strict_int(a["card_state"].get("interval"))
        and a["card_state"]["interval"] > 0
        and _is_strict_int(a["card_state"].get("due_step"))
        and a["card_state"]["due_step"] > a["k"]
        for a in attempts
    )
    active_recall_falso_aprovado = any(
        nd["reject_reason"] == "falso_aprovado"
        and a["card_state"].get("last_error_kind") == "falso_aprovado"
        and _is_strict_int(a["card_state"].get("falso_aprovado_count"))
        and a["card_state"]["falso_aprovado_count"] > 0
        for nd, a in zip(nodes, attempts)
    )
    feynman_gate = any(c["feynman_gate_passed"] for c, _commit, _acertou in parsed_nodes)
    paradox_items = {
        c["item_id"] for c, _commit, _acertou in parsed_nodes if c["tipo"] == "paradoxo_tensao"
    }
    return {
        "spaced_repetition": spaced_repetition,
        "active_recall_falso_aprovado": active_recall_falso_aprovado,
        "feynman_gate": feynman_gate,
        "paradox_tension_exercises": len(paradox_items) >= 2,
    }


def _header_bound_valid(ovb, parsed_nodes) -> bool:
    if not isinstance(ovb, dict) or not parsed_nodes:
        return False
    subject = ovb.get("subject")
    policy = ovb.get("policy")
    bank_fp = ovb.get("exercise_bank_fingerprint")
    bank_items = ovb.get("bank_items")
    bundle_version = ovb.get("bundle_version")
    if (
        not isinstance(subject, str)
        or not subject.strip()
        or policy not in SUPPORTED_POLICIES
        or not isinstance(bank_fp, str)
        or not bank_fp.strip()
        or not isinstance(bank_items, int)
        or isinstance(bank_items, bool)
        or bank_items <= 0
    ):
        return False
    genesis_content = parsed_nodes[0][0]
    expected_hash = genesis_content.get("session_header_hash")
    if not isinstance(expected_hash, str) or len(expected_hash) != 64:
        return False
    computed = _session_header_hash(
        bundle_version=bundle_version,
        subject=subject,
        policy=policy,
        exercise_bank_fingerprint=bank_fp,
        bank_items=bank_items,
    )
    return hmac.compare_digest(computed, expected_hash)


def _retention_matches(
    actual,
    parsed_nodes,
    nodes,
    attempts,
    *,
    policy=None,
    tol: float = CALIBRATION_TOLERANCE,
) -> bool:
    if not isinstance(actual, dict):
        return False
    if not isinstance(policy, str) or policy not in SUPPORTED_POLICIES:
        return False
    expected_flags = _derive_retention_flags(parsed_nodes, nodes, attempts)
    for method_key in RETENTION_METHOD_KEYS:
        if actual.get(method_key) is not expected_flags[method_key]:
            return False
    if expected_flags["spaced_repetition"] is not (policy == "spaced"):
        return False

    expected_active_count = sum(1 for active in expected_flags.values() if active)
    expected_total_count = len(RETENTION_METHOD_KEYS)
    expected_percent = round(100.0 * expected_active_count / expected_total_count, 1)
    expected_feynman_passed = sum(
        1 for c, _commit, _acertou in parsed_nodes if c["feynman_gate_passed"]
    )
    expected_consolidated_items = len(
        {a["item_id"] for a in attempts if a["card_state"]["consolidated"]}
    )

    for int_field, expected_val in (
        ("active_count", expected_active_count),
        ("total_count", expected_total_count),
        ("feynman_passed", expected_feynman_passed),
        ("consolidated_items", expected_consolidated_items),
    ):
        val = actual.get(int_field)
        if not _is_strict_int(val) or val != expected_val:
            return False

    percent_val = actual.get("percent")
    return _is_finite_number(percent_val) and abs(float(percent_val) - expected_percent) <= tol


def _memorization_cues_valid(attempts) -> bool:
    if not isinstance(attempts, list):
        return False
    for a in attempts:
        if not isinstance(a, dict) or ATTEMPT_MEMORIZATION_CUE_KEY not in a:
            return False
        erro_nomeado = a.get("erro_nomeado")
        cue_data = a.get(ATTEMPT_MEMORIZATION_CUE_KEY)
        if erro_nomeado is None or erro_nomeado == "":
            if cue_data is not None:
                return False
            continue
        if not isinstance(erro_nomeado, str):
            return False
        expected_cue = get_memorization_cue(erro_nomeado)
        if expected_cue is None or expected_cue.error_class not in MEMORIZATION_CUES:
            return False
        if cue_data != expected_cue.to_dict():
            return False
    return True


def _verify_bound_signature(
    ovb,
    nodes,
    trusted_keys: Sequence[str | bytes] | None,
    require_signature: bool,
    *,
    expected_identity: str,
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
        and hmac.compare_digest(env.attestation.artifact_hash, expected_identity)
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
    subject = ovb.get("subject")
    if not isinstance(subject, str) or not subject.strip():
        errs.append("subject ausente ou invalido")
    policy = ovb.get("policy")
    if not isinstance(policy, str) or policy not in SUPPORTED_POLICIES:
        errs.append("policy ausente ou nao suportada")
    bank_fp = ovb.get("exercise_bank_fingerprint")
    if not _is_hex64(bank_fp):
        errs.append("exercise_bank_fingerprint ausente ou invalido")
    bank_items = ovb.get("bank_items")
    if not _is_strict_int(bank_items) or bank_items <= 0:
        errs.append("bank_items ausente ou invalido")
    if ovb.get("trust_root_id") == CREATOR_KEY_ID:
        errs.append("trust_root_id == creator_key_id (INV-CONSCIOUSNESS-04)")
    if errs:
        return {
            "ok": False,
            "errors": errs,
            "identity_ok": False,
            "header_bound_ok": False,
            "signature_ok": False,
            "retention_recomputed_ok": False,
        }

    expected_identity = canonical_identity(
        nodes,
        bundle_version=ovb["bundle_version"],
        subject=subject,
        policy=policy,
        exercise_bank_fingerprint=bank_fp,
        bank_items=bank_items,
    )
    identity_ok = hmac.compare_digest(expected_identity, ovb["agent_identity"])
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
    feynman_bijection_ok = attempts_consistent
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
                    or (c["erro_nomeado"] is not None and not isinstance(c["erro_nomeado"], str))
                    or a["erro_nomeado"] != c["erro_nomeado"]
                    or not isinstance(c["feynman_gate_reason"], str)
                    or not c["feynman_gate_reason"].strip()
                    or a["feynman_gate_reason"] != c["feynman_gate_reason"]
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

    card_state_bound_ok = attempts_consistent and all(
        _card_state_bound_valid(a, c)
        for a, (c, _expected_commit, _acertou) in zip(attempts, parsed_nodes)
    )
    feynman_counterexample_bound_ok = attempts_consistent and all(
        _feynman_counterexample_bound_valid(a, c)
        for a, (c, _expected_commit, _acertou) in zip(attempts, parsed_nodes)
    )
    memorization_cue_bound_ok = attempts_consistent and all(
        _memorization_cue_bound_valid(a, c)
        for a, (c, _expected_commit, _acertou) in zip(attempts, parsed_nodes)
    )
    curiosity_attempts_bound_ok = attempts_consistent and all(
        _curiosity_hypothesis_bound_valid(k, a, nd, c)
        for k, (a, nd, (c, _expected_commit, _acertou)) in enumerate(
            zip(attempts, nodes, parsed_nodes)
        )
    )
    if curiosity_attempts_bound_ok:
        expected_curiosity = build_curiosity_hypotheses_summary(attempts)
        review_closable = ovb.get("review_closable")
        review_closable_ok = (
            isinstance(review_closable, bool)
            and review_closable is expected_curiosity["can_close_review"]
        )
        curiosity_hypotheses_ok = (
            ovb.get("curiosity_hypotheses") == expected_curiosity and review_closable_ok
        )
    else:
        expected_curiosity = None
        curiosity_hypotheses_ok = False

    if curiosity_hypotheses_ok and expected_curiosity is not None:
        expected_status = resolve_bundle_status(expected_curiosity)
        signed_env = ovb.get("signed_attestation")
        signed_status_ok = signed_env is None or (
            isinstance(signed_env, dict)
            and isinstance(signed_env.get("attestation"), dict)
            and signed_env["attestation"].get("status") == expected_status
        )
        review_closure_ok = (
            expected_curiosity["can_close_review"] is True
            and expected_status == STATUS_VERIFIED
            and ovb.get("status") == STATUS_VERIFIED
            and signed_status_ok
        )
    else:
        review_closure_ok = False

    if feynman_bijection_ok:
        feynman_bijection_ok = all(
            _feynman_attempt_valid(a, c, acertou)
            for a, (c, _expected_commit, acertou) in zip(attempts, parsed_nodes)
        )

    if (
        commits_ok
        and feynman_bijection_ok
        and card_state_bound_ok
        and feynman_counterexample_bound_ok
        and len(parsed_nodes) == len(nodes)
    ):
        retention_recomputed_ok = _retention_matches(
            ovb.get("retention_methods"),
            parsed_nodes,
            nodes,
            attempts,
            policy=ovb.get("policy"),
        )
    else:
        retention_recomputed_ok = False

    memorization_cues_ok = memorization_cue_bound_ok and _memorization_cues_valid(attempts)
    header_bound_ok = commits_ok and _header_bound_valid(ovb, parsed_nodes)
    signature_ok = _verify_bound_signature(
        ovb,
        nodes,
        trusted_keys,
        require_signature,
        expected_identity=expected_identity,
    )

    allows = sum(1 for nd in nodes if nd["verdict"] == "Allow")
    return {
        "ok": all(
            [
                identity_ok,
                header_bound_ok,
                content_bound,
                node_ids_ok,
                chain_ok,
                mmr_ok,
                trust_ok,
                commits_ok,
                calibration_ok,
                attempts_consistent,
                feynman_bijection_ok,
                card_state_bound_ok,
                feynman_counterexample_bound_ok,
                memorization_cue_bound_ok,
                memorization_cues_ok,
                curiosity_hypotheses_ok,
                review_closure_ok,
                retention_recomputed_ok,
                signature_ok,
            ]
        ),
        "nodes_verified": len(nodes),
        "allows": allows,
        "rejects": len(nodes) - allows,
        "identity_ok": identity_ok,
        "header_bound_ok": header_bound_ok,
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
        "feynman_bijection_ok": feynman_bijection_ok,
        "card_state_bound_ok": card_state_bound_ok,
        "feynman_counterexample_bound_ok": feynman_counterexample_bound_ok,
        "memorization_cue_bound_ok": memorization_cue_bound_ok,
        "memorization_cues_ok": memorization_cues_ok,
        "curiosity_hypotheses_ok": curiosity_hypotheses_ok,
        "review_closure_ok": review_closure_ok,
        "retention_recomputed_ok": retention_recomputed_ok,
        "trust_root_independent": ovb["trust_root_id"] != CREATOR_KEY_ID,
        "errors": [],
    }


def main():
    parser = argparse.ArgumentParser(description="Atesta o progresso da sessao de aprendizado.")
    parser.add_argument("n_attempts", nargs="?", type=int, default=60, help="numero de tentativas")
    parser.add_argument(
        "--policy",
        choices=SUPPORTED_POLICIES,
        default="spaced",
        help="politica deterministica de selecao de exercicios",
    )
    parser.add_argument("--seed", type=int, default=99, help="semente deterministica da simulacao")
    parser.add_argument(
        "--no-write",
        action="store_true",
        help="executa e verifica sem sobrescrever progress/ovb.json",
    )
    args = parser.parse_args()

    ex_path = os.path.join(HERE, "exercises", "exercises.json")
    if not os.path.isfile(ex_path):
        sys.exit("rode `python -I run_slice.py` primeiro")

    bank, bank_fp = build_bank(ex_path)
    nodes, attempts, leaves, _scheduler = run_session(
        bank,
        bank_fp,
        args.n_attempts,
        seed=args.seed,
        policy=args.policy,
        return_scheduler=True,
    )

    retention_preview = build_retention_summary(bank, attempts, policy=args.policy)
    ovb, mmr_tree, pub_hex = build_ovb(
        bank,
        bank_fp,
        nodes,
        attempts,
        leaves,
        policy=args.policy,
        seed=args.seed,
        include_simulado=True,
        counterexamples_executed=max(1, retention_preview["feynman_passed"]),
    )
    mmr_root = ovb["mmr_root"]
    agent_identity = ovb["agent_identity"]
    cal = ovb["calibration_summary"]
    retention_summary = ovb["retention_methods"]
    curiosity_summary = ovb["curiosity_hypotheses"]
    review_closable = ovb["review_closable"]
    report = verify(ovb, trusted_keys=[pub_hex])

    out = os.path.join(HERE, "progress")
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
    if not args.no_write:
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "ovb.json"), "w", encoding="utf-8") as fh:
            json.dump(ovb, fh, ensure_ascii=False, indent=2)
        with open(os.path.join(out, "inclusion_proof.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "attempt": attempts[idx],
                    "proof": proof,
                    "mmr_root": mmr_root,
                    "verifica": proof_ok,
                },
                fh,
                ensure_ascii=False,
                indent=2,
            )

    print(
        f"banco de itens        : {len(bank)} "
        f"({sum(1 for i in bank if i['correto'])} corretos, "
        f"{sum(1 for i in bank if not i['correto'])} incorretos)"
    )
    print(f"politica              : {args.policy}")
    print(
        f"retention_methods     : {retention_summary['active_count']}/"
        f"{retention_summary['total_count']} ({retention_summary['percent']}%)"
    )
    print(f"fingerprint do banco  : {bank_fp[:32]}...")
    print(f"tentativas            : {len(attempts)}")
    print(f"  acertos (Allow)     : {report['allows']}")
    print(f"  erros (Reject)      : {report['rejects']}")
    print(f"    falso aprovado    : {cal['falsos_aprovados']}")
    print(f"    falso rejeitado   : {cal['falsos_rejeitados']}")
    print(f"  Feynman Gate ok     : {retention_summary['feynman_passed']}")
    print(f"  itens consolidados  : {retention_summary['consolidated_items']}")
    print(
        f"  curiosity_hypotheses: {curiosity_summary['resolved_count']}/"
        f"{curiosity_summary['total_count']} resolvidas "
        f"(pendentes={curiosity_summary['pending_count']}, status={ovb['status']})"
    )
    print(f"  review_closable     : {review_closable}")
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
    if not args.no_write:
        print(f"saida                 : {out}")
    return ovb


if __name__ == "__main__":
    main()

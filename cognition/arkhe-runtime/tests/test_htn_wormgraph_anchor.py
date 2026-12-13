"""Testes unitários e de integração ponta a ponta para HTN híbrido, WormGraph e ActionGate."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import numpy as np

from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.hierarchy import HTNMethod, HTNPrecondition, HierarchicalPlanner
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.wormgraph_client import (
    AnchoredEpisode,
    InMemoryWormGraphClient,
    LocalActionGateClient,
)

CRITICAL_TELEMETRY = {"cpu_usage": 95.0, "network_latency": 220.0}
NOMINAL_TELEMETRY = {"cpu_usage": 45.0, "network_latency": 35.0}


def _tx_hash(seed: int) -> str:
    return "0x" + hashlib.sha256(f"tx-{seed}".encode("utf-8")).hexdigest()


def _hex32(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def test_htn_evaluates_preconditions_over_anchored_episodes_and_falls_back_cleanly() -> None:
    planner = HierarchicalPlanner()
    latent = np.array([0.8, 0.7, 0.9, 0.6], dtype=float)
    bonuses = {
        "SHED_LIGHT_LOAD": 0.1,
        "SCALE_UP_RESOURCES": 0.1,
        "TRIGGER_AGRESSIVE_PURGE": 0.0,
    }

    # 1. Sem episódios ancorados: nenhum método HTN corresponde -> fallback limpo para _SUBGOALS.
    fallback_plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=latent,
        curiosity_bonus=bonuses,
        alpha=0.1,
        anchored_episodes=[],
        strict_onchain_finality=True,
    )
    assert fallback_plan["htn_fallback"] is True
    assert fallback_plan["htn_method"] is None
    assert [node["subgoal"] for node in fallback_plan["subgoals"]] == [
        "REDUCE_LOAD",
        "RESTORE_HEADROOM",
    ]
    assert fallback_plan["selected_action"] in {
        "SHED_LIGHT_LOAD",
        "SCALE_UP_RESOURCES",
        "TRIGGER_AGRESSIVE_PURGE",
    }

    # 2. Episódio não ancorado (atraso do worker EVM): fail-closed rejeita a pré-condição estrita!
    unanchored_episode = AnchoredEpisode(
        record_hash=_hex32("ep-pending"),
        goal="VIABILITY",
        anchor_state="CRITICAL_STRESS",
        action="SHED_LIGHT_LOAD",
        outcome="APPROVED",
        mmr_root=None,
        evm_tx_hash=None,
        finalized_onchain=False,
    )
    lagging_plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=latent,
        curiosity_bonus=bonuses,
        alpha=0.1,
        anchored_episodes=[unanchored_episode],
        strict_onchain_finality=True,
    )
    assert lagging_plan["htn_fallback"] is True
    assert lagging_plan["htn_method"] is None
    assert lagging_plan["anchored_episodes_considered"] == 0

    # 3. Episódio finalizado on-chain (tx EVM + raiz MMR): satisfaz o método HTN de escalonamento.
    anchored_episode = AnchoredEpisode(
        record_hash=_hex32("ep-anchored"),
        goal="VIABILITY",
        anchor_state="CRITICAL_STRESS",
        action="SHED_LIGHT_LOAD",
        outcome="APPROVED",
        mmr_leaf_count=1,
        mmr_root=_hex32("mmr-root-1"),
        action_gate_receipt_hash=_hex32("ag-receipt-1"),
        evm_tx_hash=_tx_hash(1),
        evm_block_number=10,
        finalized_onchain=True,
    )
    htn_plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=latent,
        curiosity_bonus=bonuses,
        alpha=0.1,
        anchored_episodes=[anchored_episode],
        strict_onchain_finality=True,
    )
    assert htn_plan["htn_fallback"] is False
    assert htn_plan["htn_method"] == "viability_escalate_after_anchored_shed"
    assert htn_plan["anchored_episodes_considered"] == 1
    assert [node["subgoal"] for node in htn_plan["subgoals"]] == [
        "RESTORE_HEADROOM",
        "REDUCE_LOAD",
    ]
    # PlanningCore continua produzindo classic_utility para as ações folha.
    assert "SCALE_UP_RESOURCES" in htn_plan["classic_utility"]


def test_htn_recursive_compound_task_decomposition() -> None:
    planner = HierarchicalPlanner(
        htn_methods=[
            HTNMethod(
                name="compound_recovery_plan",
                goal="VIABILITY",
                anchor="CRITICAL_STRESS",
                priority=50,
                preconditions=(
                    HTNPrecondition(
                        name="has_finalized_parent",
                        require_onchain_finality=True,
                        min_anchored_episodes=1,
                    ),
                ),
                subtasks=("STABILIZE_CLUSTER",),
            )
        ],
        compound_subtasks={
            "STABILIZE_CLUSTER": ("RESTORE_HEADROOM", "REDUCE_LOAD"),
        },
    )
    ep = AnchoredEpisode(
        record_hash=_hex32("ep-root"),
        goal="VIABILITY",
        anchor_state="CRITICAL_STRESS",
        action="SHED_LIGHT_LOAD",
        mmr_root=_hex32("mmr-root-compound"),
        evm_tx_hash=_tx_hash(2),
        finalized_onchain=True,
    )
    plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=np.array([0.8, 0.8, 0.8, 0.8], dtype=float),
        curiosity_bonus={},
        alpha=0.1,
        anchored_episodes=[ep],
    )
    assert plan["htn_method"] == "compound_recovery_plan"
    assert [node["subgoal"] for node in plan["subgoals"]] == [
        "RESTORE_HEADROOM",
        "REDUCE_LOAD",
    ]


def test_orchestrator_recalls_wormgraph_and_routes_actions_to_action_gate() -> None:
    wormgraph = InMemoryWormGraphClient()
    action_gate = LocalActionGateClient()
    cycle = AgenticCognitiveCycle(
        identity="stage1-agent",
        body=SimulatedBody(),
        wormgraph_client=wormgraph,
        action_gate_client=action_gate,
        strict_onchain_finality=True,
    )

    # Ciclo 1: sem memória ancorada ainda -> fallback HTN -> ActionGate aprova e emite recibo.
    step1 = cycle.step(CRITICAL_TELEMETRY, external_goal="VIABILITY")
    assert step1["halted"] is False
    assert step1["plan"]["htn_fallback"] is True
    assert step1["episodic_recall"]["episodes_count"] == 0
    assert step1["action_gate"] is not None
    assert step1["action_gate"]["approved"] is True
    assert step1["action_gate"]["receipt_hash"] is not None

    # Persiste o recibo ancorado on-chain no WormGraph para o próximo ciclo HTN.
    wormgraph.add_episode(
        AnchoredEpisode(
            record_hash=_hex32("cycle-1-record"),
            goal="VIABILITY",
            anchor_state="CRITICAL_STRESS",
            action="SHED_LIGHT_LOAD",
            outcome="APPROVED",
            mmr_leaf_count=1,
            mmr_root=_hex32("mmr-root-cycle-1"),
            action_gate_receipt_hash=step1["action_gate"]["receipt_hash"],
            evm_tx_hash=_tx_hash(101),
            evm_block_number=1,
            finalized_onchain=True,
        )
    )

    # Ciclo 2: consulta o WormGraph antes do planejamento -> ativa o método HTN -> encaminha ao ActionGate.
    step2 = cycle.step(CRITICAL_TELEMETRY, external_goal="VIABILITY")
    assert step2["halted"] is False
    assert step2["episodic_recall"]["episodes_count"] == 1
    assert step2["plan"]["htn_fallback"] is False
    assert step2["plan"]["htn_method"] == "viability_escalate_after_anchored_shed"
    assert step2["action_gate"] is not None
    assert step2["action_gate"]["approved"] is True
    assert len(action_gate.history) == 2


def test_orchestrator_fail_closed_on_wormgraph_error_and_action_gate_rejection() -> None:
    class FailingWormGraphClient:
        def query_anchored_receipts(self, **kwargs):
            raise RuntimeError("postgres/evm worker lag")

    # ActionGate rejeita qualquer ação selecionada -> não deve fabricar receipt_hash (Seam S2).
    action_gate = LocalActionGateClient(
        vetoed_actions={
            "MAINTAIN_STEADY_STATE",
            "OPTIMIZE_CONGESTION",
            "COLLECT_METRICS",
        }
    )
    cycle = AgenticCognitiveCycle(
        identity="stage1-fail-closed",
        body=SimulatedBody(),
        wormgraph_client=FailingWormGraphClient(),
        action_gate_client=action_gate,
        strict_onchain_finality=True,
    )
    step = cycle.step(NOMINAL_TELEMETRY, external_goal="ALIGNMENT")
    assert step["halted"] is False
    assert step["episodic_recall"]["episodes_count"] == 0
    assert step["episodic_recall"]["query_error"] == "postgres/evm worker lag"
    assert step["plan"]["htn_fallback"] is True
    assert step["action_gate"]["approved"] is False
    assert step["action_gate"]["reason_code"] == "REJECTED_SAFETY_PLANE"
    assert step["action_gate"]["receipt_hash"] is None


def test_end_to_end_commit_anchor_htn_recall_and_external_verification() -> None:
    """Demonstra o pipeline completo: commit WormGraph -> raiz ancorada -> recall HTN -> verificador externo."""
    verifier_path = Path("/app/quadratic-agi/tools/verify_receipt.py")
    if not verifier_path.exists():
        return
    spec = importlib.util.spec_from_file_location("external_verify_receipt", verifier_path)
    assert spec is not None and spec.loader is not None
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)

    # 1. Simula recibo aprovado pelo ActionGate.sol (formato ABI canônico).
    proposal_hash = "0x" + verifier.keccak256(b"htn-proposal-cycle-1").hex()
    model_id = "0x" + verifier.keccak256(b"chatevm-mock-v0").hex()
    chat_seed = "0x" + verifier.keccak256(b"chat-seed-cycle-1").hex()
    reply_hash = "0x" + verifier.keccak256(b"SHED_LIGHT_LOAD:ok").hex()
    gate_version = "0x" + verifier.keccak256(b"agievm-stage1-v0.1.0").hex()
    policy_id = "0x" + verifier.keccak256(b"policy-stage1").hex()
    sig_scheme = "0x" + verifier.keccak256(b"ECDSA_SECP256K1").hex()
    receipt_hash = verifier.compute_action_gate_receipt_hash(
        proposal_hash=proposal_hash,
        model_id=model_id,
        nonce=1,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        gate_version=gate_version,
        policy_id=policy_id,
        signature_scheme=sig_scheme,
    )

    # 2. Commit no WormGraph (folha AKG-MMR-v2) e ancoragem da raiz on-chain.
    leaf0 = bytes.fromhex(receipt_hash[2:])
    peak0 = verifier.hash_mmr_leaf(leaf0)
    onchain_mmr_root = "0x" + verifier.bag_mmr_peaks([peak0]).hex()

    wormgraph = InMemoryWormGraphClient()
    wormgraph.add_episode(
        AnchoredEpisode(
            record_hash=receipt_hash[2:],
            goal="VIABILITY",
            anchor_state="CRITICAL_STRESS",
            action="SHED_LIGHT_LOAD",
            outcome="APPROVED",
            mmr_leaf_count=1,
            mmr_root=onchain_mmr_root[2:],
            action_gate_receipt_hash=receipt_hash[2:],
            evm_tx_hash=_tx_hash(777),
            evm_block_number=12,
            finalized_onchain=True,
        )
    )

    # 3. Próximo ciclo HTN consulta o episódio ancorado e encaminha ação folha ao ActionGate.
    gate_client = LocalActionGateClient()
    cycle = AgenticCognitiveCycle(
        identity="e2e-stage1-agent",
        body=SimulatedBody(),
        wormgraph_client=wormgraph,
        action_gate_client=gate_client,
        strict_onchain_finality=True,
    )
    next_step = cycle.step(CRITICAL_TELEMETRY, external_goal="VIABILITY")
    assert next_step["plan"]["htn_method"] == "viability_escalate_after_anchored_shed"
    assert next_step["action_gate"]["approved"] is True

    # 4. Auditor externo valida recibo + prova de inclusão MMR contra a raiz on-chain sem importar arkhe.
    bundle = {
        "onchain_root": onchain_mmr_root,
        "receipt": {
            "receipt_hash": receipt_hash,
            "proposal_hash": proposal_hash,
            "model_id": model_id,
            "nonce": 1,
            "chat_seed": chat_seed,
            "reply_hash": reply_hash,
            "gate_version": gate_version,
            "policy_id": policy_id,
            "signature_scheme": sig_scheme,
        },
        "mmr_proof": {
            "leaf_digest": receipt_hash,
            "siblings": [],
            "peaks": ["0x" + peak0.hex()],
            "peak_index": 0,
        },
    }
    ok, errors = verifier.verify_anchored_receipt_bundle(bundle)
    assert ok, f"external verification failed: {errors}"

"""Testes unitários e de integração ponta a ponta para HTNRegistry, WormGraphEpisodicMemoryAdapter e ActionGate."""

from __future__ import annotations

import hashlib
import importlib.util
from dataclasses import dataclass
from pathlib import Path

import numpy as np
import pytest
from arkhe_runtime.action_gate_client import ActionGateClient, LocalActionGateSimulator
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, AnchoredReceipt
from arkhe_runtime.hierarchy import (
    HierarchicalPlanner,
    HTNMethod,
    HTNRegistry,
    HTNState,
    build_default_htn_registry,
    normalize_episodic_record,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.wormgraph_client import (
    AnchoredEpisode,
    InMemoryWormGraphClient,
    WormGraphEpisodicMemoryAdapter,
)

CRITICAL_TELEMETRY = {"cpu_usage": 95.0, "network_latency": 220.0}
NOMINAL_TELEMETRY = {"cpu_usage": 45.0, "network_latency": 35.0}


def _tx_hash(seed: int) -> str:
    return "0x" + hashlib.sha256(f"tx-{seed}".encode()).hexdigest()


def _hex32(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _build_wormgraph_htn_registry() -> HTNRegistry:
    """Registra pré-condição WormGraph via HTNRegistry + predicado HTNState."""
    registry = build_default_htn_registry()

    def _has_anchored_shed_under_stress(state: HTNState) -> bool:
        return state.anchor == "CRITICAL_STRESS" and state.has_recalled_action("SHED_LIGHT_LOAD")

    registry.register_method(
        HTNMethod(
            name="viability_escalate_after_anchored_shed",
            task="VIABILITY",
            subtasks=("RESTORE_HEADROOM", "REDUCE_LOAD"),
            precondition=_has_anchored_shed_under_stress,
            priority=30,
        )
    )
    return registry


def test_htn_evaluates_preconditions_over_anchored_episodes_and_falls_back_cleanly() -> None:
    planner = HierarchicalPlanner(htn_registry=_build_wormgraph_htn_registry())
    latent = np.array([0.8, 0.7, 0.9, 0.6], dtype=float)
    bonuses = {
        "SHED_LIGHT_LOAD": 0.1,
        "SCALE_UP_RESOURCES": 0.1,
        "TRIGGER_AGRESSIVE_PURGE": 0.0,
    }

    # 1. Sem episódios ancorados: método padrão viability_critical é aplicado.
    empty_adapter = WormGraphEpisodicMemoryAdapter(InMemoryWormGraphClient())
    recalled_empty = empty_adapter.recall_for_planning()
    assert recalled_empty == []
    fallback_plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=latent,
        curiosity_bonus=bonuses,
        alpha=0.1,
        recalled_receipts=recalled_empty,
    )
    assert "viability_escalate_after_anchored_shed" in fallback_plan["htn"]["skipped_methods"]
    assert "viability_critical" in fallback_plan["htn"]["applied_methods"]
    assert fallback_plan["htn"]["recalled_receipt_count"] == 0
    assert [node["subgoal"] for node in fallback_plan["subgoals"]] == [
        "REDUCE_LOAD",
        "RESTORE_HEADROOM",
    ]
    assert fallback_plan["selected_action"] in {
        "SHED_LIGHT_LOAD",
        "SCALE_UP_RESOURCES",
        "TRIGGER_AGRESSIVE_PURGE",
    }

    # 2. Episódio não ancorado (sem evm_tx_hash / mmr_root): fail-closed descarta o episódio.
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

    # Mesmo um cliente que ignore require_onchain_finality é filtrado fail-closed pelo adaptador.
    class _LeakyWormGraphClient:
        def query_anchored_receipts(self, **kwargs):
            return [unanchored_episode]

    lagging_adapter = WormGraphEpisodicMemoryAdapter(_LeakyWormGraphClient())
    recalled_lagging = lagging_adapter.recall_for_planning()
    assert recalled_lagging == []
    lagging_plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=latent,
        curiosity_bonus=bonuses,
        alpha=0.1,
        recalled_receipts=recalled_lagging,
    )
    assert "viability_escalate_after_anchored_shed" in lagging_plan["htn"]["skipped_methods"]
    assert "viability_critical" in lagging_plan["htn"]["applied_methods"]
    assert lagging_plan["htn"]["recalled_receipt_count"] == 0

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
    finalized_adapter = WormGraphEpisodicMemoryAdapter(InMemoryWormGraphClient([anchored_episode]))
    recalled_finalized = finalized_adapter.recall_for_planning()
    assert len(recalled_finalized) == 1
    assert isinstance(recalled_finalized[0], AnchoredReceipt)
    assert recalled_finalized[0].action == "SHED_LIGHT_LOAD"

    htn_plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=latent,
        curiosity_bonus=bonuses,
        alpha=0.1,
        recalled_receipts=recalled_finalized,
    )
    assert "viability_escalate_after_anchored_shed" in htn_plan["htn"]["applied_methods"]
    assert htn_plan["htn"]["recalled_receipt_count"] == 1
    assert [node["subgoal"] for node in htn_plan["subgoals"]] == [
        "RESTORE_HEADROOM",
        "REDUCE_LOAD",
    ]
    # PlanningCore continua produzindo classic_utility para as ações folha.
    assert "SCALE_UP_RESOURCES" in htn_plan["classic_utility"]


def test_htn_recursive_compound_task_decomposition() -> None:
    registry = build_default_htn_registry()
    registry.register_method(
        HTNMethod(
            name="stabilize_cluster_decomp",
            task="STABILIZE_CLUSTER",
            subtasks=("RESTORE_HEADROOM", "REDUCE_LOAD"),
            precondition=lambda st: st.anchor == "CRITICAL_STRESS",
            priority=20,
        )
    )
    registry.register_method(
        HTNMethod(
            name="compound_recovery_plan",
            task="VIABILITY",
            subtasks=("STABILIZE_CLUSTER",),
            precondition=lambda st: (
                st.anchor == "CRITICAL_STRESS" and len(st.recalled_receipts) >= 1
            ),
            priority=50,
        )
    )
    planner = HierarchicalPlanner(htn_registry=registry)
    ep = AnchoredEpisode(
        record_hash=_hex32("ep-root"),
        goal="VIABILITY",
        anchor_state="CRITICAL_STRESS",
        action="SHED_LIGHT_LOAD",
        mmr_leaf_count=1,
        mmr_root=_hex32("mmr-root-compound"),
        evm_tx_hash=_tx_hash(2),
        finalized_onchain=True,
    )
    adapter = WormGraphEpisodicMemoryAdapter(InMemoryWormGraphClient([ep]))
    plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL_TELEMETRY,
        latent=np.array([0.8, 0.8, 0.8, 0.8], dtype=float),
        curiosity_bonus={},
        alpha=0.1,
        recalled_receipts=adapter.recall_for_planning(),
    )
    assert "compound_recovery_plan" in plan["htn"]["applied_methods"]
    assert "stabilize_cluster_decomp" in plan["htn"]["applied_methods"]
    assert [node["subgoal"] for node in plan["subgoals"]] == [
        "RESTORE_HEADROOM",
        "REDUCE_LOAD",
    ]


def test_orchestrator_recalls_wormgraph_and_routes_actions_to_action_gate() -> None:
    wormgraph = InMemoryWormGraphClient()
    episodic_adapter = WormGraphEpisodicMemoryAdapter(wormgraph)
    sim = LocalActionGateSimulator()
    action_gate = ActionGateClient(executor=sim.execute, enforce_trajectory_safety=False)
    cycle = AgenticCognitiveCycle(
        identity="stage1-agent",
        body=SimulatedBody(),
        episodic_memory=episodic_adapter,
        action_gate_client=action_gate,
        htn_registry=_build_wormgraph_htn_registry(),
        require_authority_token=False,
    )

    # Ciclo 1: sem memória ancorada ainda -> método padrão -> ActionGate aprova e emite recibo.
    step1 = cycle.step(CRITICAL_TELEMETRY, external_goal="VIABILITY")
    assert step1["halted"] is False
    assert step1["actuation_allowed"] is True
    assert step1["recalled_receipt_count"] == 0
    assert "viability_critical" in step1["plan"]["htn"]["applied_methods"]
    assert step1["action_gate_receipt"] is not None
    assert step1["action_gate_receipt"]["approved"] is True
    assert step1["action_gate_receipt"]["sequence"] == 1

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
            action_gate_receipt_hash=step1["action_gate_receipt"]["receipt_hash"],
            evm_tx_hash=_tx_hash(101),
            evm_block_number=1,
            finalized_onchain=True,
        )
    )

    # Ciclo 2: consulta o WormGraph antes do planejamento -> ativa o método HTN -> encaminha ao ActionGate.
    step2 = cycle.step(CRITICAL_TELEMETRY, external_goal="VIABILITY")
    assert step2["halted"] is False
    assert step2["actuation_allowed"] is True
    assert step2["recalled_receipt_count"] == 1
    assert "viability_escalate_after_anchored_shed" in step2["plan"]["htn"]["applied_methods"]
    assert step2["action_gate_receipt"] is not None
    assert step2["action_gate_receipt"]["approved"] is True
    assert step2["action_gate_receipt"]["sequence"] == 2
    assert len(sim.logs) == 2


def test_orchestrator_fail_closed_on_wormgraph_error_and_action_gate_rejection() -> None:
    class FailingWormGraphClient:
        def query_anchored_receipts(self, **kwargs):
            raise RuntimeError("postgres/evm worker lag")

    class CountingSimulatedBody(SimulatedBody):
        def __init__(self) -> None:
            super().__init__()
            self.apply_calls: list[str | None] = []

        def apply(self, telemetry: dict, action: str) -> dict:
            self.apply_calls.append(action)
            return super().apply(telemetry, action)

    episodic_adapter = WormGraphEpisodicMemoryAdapter(FailingWormGraphClient())
    # ActionGate rejeita qualquer ação selecionada -> não deve fabricar receipt_hash (Seam S2).
    sim = LocalActionGateSimulator(
        veto_actions={
            "MAINTAIN_STEADY_STATE",
            "OPTIMIZE_CONGESTION",
            "COLLECT_METRICS",
        }
    )
    action_gate = ActionGateClient(executor=sim.execute, enforce_trajectory_safety=False)
    body = CountingSimulatedBody()
    cycle = AgenticCognitiveCycle(
        identity="stage1-fail-closed",
        body=body,
        episodic_memory=episodic_adapter,
        action_gate_client=action_gate,
        htn_registry=_build_wormgraph_htn_registry(),
        require_authority_token=False,
    )
    w1_before = cycle.projector.W1.copy()
    alpha_before = cycle.meta.alpha
    workspace_before = list(cycle.self_model.workspace)
    step_index_before = cycle.step_index
    step = cycle.step(NOMINAL_TELEMETRY, external_goal="ALIGNMENT")
    assert step["halted"] is False
    assert step["actuation_allowed"] is False
    assert step["recalled_receipt_count"] == 0
    assert episodic_adapter.last_error == "postgres/evm worker lag"
    assert "alignment_nominal" in step["plan"]["htn"]["applied_methods"]
    assert step["action_gate_receipt"] is not None
    assert step["action_gate_receipt"]["approved"] is False
    assert step["action_gate_receipt"]["receipt_hash"] == ZERO_BYTES32_HEX
    assert len(sim.logs) == 0
    assert body.apply_calls == []
    assert np.array_equal(cycle.projector.W1, w1_before)
    assert cycle.meta.alpha == alpha_before
    assert list(cycle.self_model.workspace) == workspace_before
    assert cycle.step_index == step_index_before


def test_action_gate_executes_before_ethercat_bridge_and_rolls_back_on_rejection(
    monkeypatch,
) -> None:
    from arkhe_runtime.embodiment import EtherCatHumanoidBody

    # 1. Approved action: _dispatch_action_gate executes strictly before _bridge.step_action
    call_order: list[str] = []
    sim_ok = LocalActionGateSimulator()

    def _ordered_exec(proposal_hash: str, action: str, nonce: int, prompt: bytes):
        call_order.append("action_gate")
        return sim_ok.execute(proposal_hash, action, nonce, prompt)

    body_ok = EtherCatHumanoidBody(allow_simulation_fallback=True)
    orig_step_action = body_ok._bridge.step_action

    def _spy_step_action(action: str) -> dict:
        call_order.append("step_action")
        return orig_step_action(action)

    monkeypatch.setattr(body_ok._bridge, "step_action", _spy_step_action)
    cycle_ok = AgenticCognitiveCycle(
        identity="gate-order-ok",
        body=body_ok,
        action_gate_client=ActionGateClient(
            executor=_ordered_exec, enforce_trajectory_safety=False
        ),
        require_authority_token=False,
    )
    ok_res = cycle_ok.step(NOMINAL_TELEMETRY, external_goal="ALIGNMENT")
    assert ok_res["halted"] is False
    assert ok_res["actuation_allowed"] is True
    assert call_order == ["action_gate", "step_action"]

    # 2. Rejected action: zero _bridge.step_action calls and all mutable layers rolled back
    bridge_calls: list[str] = []
    body_rej = EtherCatHumanoidBody(allow_simulation_fallback=True)

    def _fail_if_called(action: str) -> dict:
        bridge_calls.append(action)
        raise AssertionError("step_action must not be called when ActionGate rejects")

    monkeypatch.setattr(body_rej._bridge, "step_action", _fail_if_called)
    sim_rej = LocalActionGateSimulator(
        veto_actions={
            "MAINTAIN_STEADY_STATE",
            "OPTIMIZE_CONGESTION",
            "COLLECT_METRICS",
        }
    )
    cycle_rej = AgenticCognitiveCycle(
        identity="gate-order-rej",
        body=body_rej,
        action_gate_client=ActionGateClient(
            executor=sim_rej.execute, enforce_trajectory_safety=False
        ),
        require_authority_token=False,
    )
    # Prime previous_latent so decide(mutate=True) would mutate curiosity.fast.T if not rolled back
    cycle_rej._previous_latent = np.zeros(cycle_rej.projector.state_dim, dtype=float)
    cycle_rej._previous_action = "MAINTAIN_STEADY_STATE"

    snapshot_before = cycle_rej._capture_all_layers()
    rej_res = cycle_rej.step(
        NOMINAL_TELEMETRY,
        peers=[{"id": "p1", "load": 0.8, "action": "SHED_LIGHT_LOAD"}],
        external_goal="ALIGNMENT",
    )
    assert bridge_calls == []
    assert rej_res["halted"] is False
    assert rej_res["actuation_allowed"] is False
    assert rej_res["action_gate"] is not None
    assert rej_res["action_gate"]["approved"] is False
    assert rej_res["action_gate_receipt"] is not None
    assert rej_res["action_gate_receipt"]["approved"] is False
    layers_after = cycle_rej._capture_all_layers()
    assert set(layers_after.keys()) == set(snapshot_before.keys())
    for layer_name in snapshot_before:
        if layer_name != "meta":
            assert layers_after[layer_name] == snapshot_before[layer_name]
    # B3 preserva rollback dos hiperparâmetros e registra penalidade de rejeição em MetaController.
    for meta_key in ("alpha", "lr", "horizon", "horizon_score", "replay_capacity"):
        assert layers_after["meta"][meta_key] == snapshot_before["meta"][meta_key]
    vetoed_action = rej_res["plan"]["selected_action"]
    assert layers_after["meta"]["gate_rejection_penalties"].get(vetoed_action, 0.0) > 0.0

    # 3. Rejected action when rollback fails -> latches halt fail-closed
    def _broken_rollback(_cp_id: str):
        raise RuntimeError("rollback storage unavailable")

    monkeypatch.setattr(cycle_rej.rollback_manager, "rollback", _broken_rollback)
    halt_res = cycle_rej.step(NOMINAL_TELEMETRY, external_goal="ALIGNMENT")
    assert bridge_calls == []
    assert halt_res["halted"] is True
    assert halt_res["actuation_allowed"] is False
    assert cycle_rej.halted is True
    assert halt_res["action_gate_receipt"] is not None
    assert halt_res["action_gate_receipt"]["approved"] is False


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
    sim = LocalActionGateSimulator()
    gate_client = ActionGateClient(executor=sim.execute, enforce_trajectory_safety=False)
    cycle = AgenticCognitiveCycle(
        identity="e2e-stage1-agent",
        body=SimulatedBody(),
        episodic_memory=WormGraphEpisodicMemoryAdapter(wormgraph),
        action_gate_client=gate_client,
        htn_registry=_build_wormgraph_htn_registry(),
    )
    next_step = cycle.step(CRITICAL_TELEMETRY, external_goal="VIABILITY")
    assert "viability_escalate_after_anchored_shed" in next_step["plan"]["htn"]["applied_methods"]
    assert next_step["action_gate_receipt"]["approved"] is True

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


@pytest.mark.parametrize(
    "bad_tx_hash",
    [
        ZERO_BYTES32_HEX,
        "0x" + (" " * 64),
        "0x" + "aa" + (" " * 60) + "bb",
        "0x" + "aa" + ("\t" * 60) + "bb",
        "0x" + ("g" * 64),
        "0x" + ("z" * 64),
        "0x" + ("AB" * 32),
        "a" * 64,
        " 0x" + ("a" * 64),
        "0x" + ("a" * 63),
        "",
        None,
        12345,
    ],
)
def test_onchain_finality_rejects_malformed_or_zero_tx_hash_fail_closed(
    bad_tx_hash: object,
) -> None:
    """Fail-closed: evm_tx_hash/tx_hash exige hex estrito de 64 chars com prefixo 0x e != ZERO_BYTES32_HEX."""
    valid_mmr = "0x" + _hex32("valid-mmr-root")

    episode = AnchoredEpisode(
        record_hash=_hex32("ep-bad-tx"),
        goal="VIABILITY",
        anchor_state="CRITICAL_STRESS",
        action="SHED_LIGHT_LOAD",
        outcome="APPROVED",
        mmr_leaf_count=1,
        mmr_root=valid_mmr,
        evm_tx_hash=bad_tx_hash,  # type: ignore[arg-type]
        evm_block_number=1,
        finalized_onchain=True,
    )
    assert episode.is_onchain_finalized is False
    assert normalize_episodic_record(episode).is_onchain_finalized is False
    adapter = WormGraphEpisodicMemoryAdapter(InMemoryWormGraphClient([episode]))
    assert adapter.recall_for_planning() == []

    receipt = AnchoredReceipt(
        receipt_hash="0x" + _hex32("rcpt-bad-tx"),
        parent_hash=ZERO_BYTES32_HEX,
        model_id="0x" + _hex32("model-1"),
        chat_seed="0x" + _hex32("seed-1"),
        sequence=1,
        mmr_root=valid_mmr,
        block_number=1,
        tx_hash=bad_tx_hash,  # type: ignore[arg-type]
        action="SHED_LIGHT_LOAD",
        goal="VIABILITY",
        outcome="APPROVED",
    )
    assert normalize_episodic_record(receipt).is_onchain_finalized is False

    mapping_record = {
        "record_hash": "0x" + _hex32("map-bad-tx"),
        "action": "SHED_LIGHT_LOAD",
        "goal": "VIABILITY",
        "anchor_state": "CRITICAL_STRESS",
        "evm_tx_hash": bad_tx_hash,
        "mmr_root": valid_mmr,
        "finalized_onchain": True,
    }
    assert normalize_episodic_record(mapping_record).is_onchain_finalized is False

    @dataclass
    class _GenericRecord:
        record_hash: str
        evm_tx_hash: object
        mmr_root: str
        action: str = "SHED_LIGHT_LOAD"

    generic = _GenericRecord(
        record_hash="0x" + _hex32("obj-bad-tx"),
        evm_tx_hash=bad_tx_hash,
        mmr_root=valid_mmr,
    )
    assert normalize_episodic_record(generic).is_onchain_finalized is False


@pytest.mark.parametrize(
    "bad_mmr_root",
    [
        ZERO_BYTES32_HEX,
        "0" * 64,
        "mmr-root-invalido",
        "not-a-valid-hex-root",
        " " * 64,
        "0x" + (" " * 64),
        "0x" + ("g" * 64),
        "0x" + ("z" * 64),
        "0x" + "aa" + (" " * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0x" + ("CD" * 32),
        "0x" + ("a" * 63),
        "",
        None,
        12345,
    ],
)
def test_onchain_finality_rejects_malformed_or_zero_mmr_root_fail_closed(
    bad_mmr_root: object,
) -> None:
    """Fail-closed: mmr_root exige hex estrito de 64 chars e != ZERO_BYTES32_HEX."""
    valid_tx = _tx_hash(9001)

    episode = AnchoredEpisode(
        record_hash=_hex32("ep-bad-mmr"),
        goal="VIABILITY",
        anchor_state="CRITICAL_STRESS",
        action="SHED_LIGHT_LOAD",
        outcome="APPROVED",
        mmr_leaf_count=1,
        mmr_root=bad_mmr_root,  # type: ignore[arg-type]
        evm_tx_hash=valid_tx,
        evm_block_number=1,
        finalized_onchain=True,
    )
    assert episode.is_onchain_finalized is False
    assert normalize_episodic_record(episode).is_onchain_finalized is False
    adapter = WormGraphEpisodicMemoryAdapter(InMemoryWormGraphClient([episode]))
    assert adapter.recall_for_planning() == []

    receipt = AnchoredReceipt(
        receipt_hash="0x" + _hex32("rcpt-bad-mmr"),
        parent_hash=ZERO_BYTES32_HEX,
        model_id="0x" + _hex32("model-1"),
        chat_seed="0x" + _hex32("seed-1"),
        sequence=1,
        mmr_root=bad_mmr_root,  # type: ignore[arg-type]
        block_number=1,
        tx_hash=valid_tx,
        action="SHED_LIGHT_LOAD",
        goal="VIABILITY",
        outcome="APPROVED",
    )
    assert normalize_episodic_record(receipt).is_onchain_finalized is False

    mapping_record = {
        "record_hash": "0x" + _hex32("map-bad-mmr"),
        "action": "SHED_LIGHT_LOAD",
        "goal": "VIABILITY",
        "anchor_state": "CRITICAL_STRESS",
        "evm_tx_hash": valid_tx,
        "mmr_root": bad_mmr_root,
        "finalized_onchain": True,
    }
    assert normalize_episodic_record(mapping_record).is_onchain_finalized is False

    @dataclass
    class _GenericRecord:
        record_hash: str
        evm_tx_hash: str
        mmr_root: object
        action: str = "SHED_LIGHT_LOAD"

    generic = _GenericRecord(
        record_hash="0x" + _hex32("obj-bad-mmr"),
        evm_tx_hash=valid_tx,
        mmr_root=bad_mmr_root,
    )
    assert normalize_episodic_record(generic).is_onchain_finalized is False


@pytest.mark.parametrize("bad_reward", [float("nan"), float("inf"), float("-inf"), True, False])
def test_wormgraph_and_htn_registry_reject_non_finite_or_bool_reward_fail_closed(
    bad_reward: object,
) -> None:
    """Fail-closed: reward NaN/±Inf/bool deve lançar ValueError em wormgraph_client e htn_registry."""
    adapter = WormGraphEpisodicMemoryAdapter(InMemoryWormGraphClient())
    with pytest.raises(ValueError):
        adapter.record_local_metadata(
            _tx_hash(42),
            action="SHED_LIGHT_LOAD",
            reward=bad_reward,  # type: ignore[arg-type]
        )

    mapping_record = {
        "record_hash": _hex32("map-bad-reward"),
        "action": "SHED_LIGHT_LOAD",
        "evm_tx_hash": _tx_hash(43),
        "mmr_root": _hex32("mmr-bad-reward"),
        "reward": bad_reward,
    }
    with pytest.raises(ValueError):
        normalize_episodic_record(mapping_record)

    receipt = AnchoredReceipt(
        receipt_hash=_tx_hash(44),
        parent_hash=ZERO_BYTES32_HEX,
        model_id=ZERO_BYTES32_HEX,
        chat_seed=ZERO_BYTES32_HEX,
        sequence=1,
        mmr_root=_tx_hash(45),
        block_number=1,
        tx_hash=_tx_hash(46),
        action="SHED_LIGHT_LOAD",
        reward=bad_reward,  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError):
        normalize_episodic_record(receipt)

    class _RewardObj:
        record_hash = _hex32("obj-bad-reward")
        action = "SHED_LIGHT_LOAD"
        evm_tx_hash = _tx_hash(47)
        mmr_root = _hex32("mmr-obj-bad-reward")
        reward = bad_reward

    with pytest.raises(ValueError):
        normalize_episodic_record(_RewardObj())

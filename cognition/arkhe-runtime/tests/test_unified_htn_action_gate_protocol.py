"""Testes de regressão para o protocolo unificado HTN, memória episódica e ActionGate."""

from __future__ import annotations

import hashlib

import numpy as np
from arkhe_runtime.action_gate_client import (
    REASON_G_FAIL_HEX,
    REASON_REJECTED_SEAM_S7_FAILED_HEX,
    REASON_REJECTED_SEAM_S7_MISSING_HEX,
    TERMINAL_STATE_E_EXEC,
    TERMINAL_STATE_G_FAIL,
    ActionGateClient,
    LocalActionGateSimulator,
)
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    AnchoredReceipt,
    EpisodicMemoryAdapter,
    keccak256_hex,
)
from arkhe_runtime.hierarchy import (
    HierarchicalPlanner,
    HTNMethod,
    HTNPrecondition,
    normalize_episodic_record,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.wormgraph_client import (
    AnchoredEpisode,
    InMemoryWormGraphClient,
    LocalActionGateClient,
)

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150.0,
    "memory_usage": 45.0,
}

CRITICAL = {
    "cpu_usage": 95.0,
    "network_latency": 440.0,
    "active_connections": 920.0,
    "memory_usage": 88.0,
}


def _tx_hash(seed: int) -> str:
    return "0x" + hashlib.sha256(f"tx-{seed}".encode()).hexdigest()


def test_default_instantiation_succeeds_without_errors() -> None:
    planner = HierarchicalPlanner()
    cycle = AgenticCognitiveCycle(
        require_authority_token=False,
        allow_simulation_fallback=True,
    )
    report = cycle.step(NOMINAL)
    assert planner is not None
    assert report["halted"] is False
    assert report["plan"]["selected_action"] is not None


def test_default_agentic_cycle_fails_closed_without_ethercat_bridge() -> None:
    """Consumidor fail-closed: construtor padrão falha fechado sem ponte EtherCAT e exige opt-in explícito."""
    from unittest import mock

    import pytest
    from arkhe_runtime import embodiment as emb_mod
    from arkhe_runtime.embodiment import EtherCatTransportError

    with mock.patch.object(emb_mod, "_discover_bridge_library", return_value=None):
        with pytest.raises(EtherCatTransportError):
            AgenticCognitiveCycle()

        explicit_fallback = AgenticCognitiveCycle(allow_simulation_fallback=True)
        assert isinstance(explicit_fallback.body, (emb_mod.EtherCatHumanoidBody, SimulatedBody))
        assert explicit_fallback.allow_simulation_fallback is True
        if isinstance(explicit_fallback.body, emb_mod.EtherCatHumanoidBody):
            assert explicit_fallback.body.backend == "in-memory-fallback"
            assert explicit_fallback.body.transport_mode == "simulation"

        explicit_body = AgenticCognitiveCycle(body=SimulatedBody())
        assert isinstance(explicit_body.body, SimulatedBody)
        assert explicit_body.allow_simulation_fallback is False


def test_default_body_fails_closed_when_simulation_fallback_disabled_and_socket_missing() -> None:
    from pathlib import Path
    from unittest import mock

    import pytest
    from arkhe_runtime import embodiment as emb_mod
    from arkhe_runtime.embodiment import EtherCatTransportError

    with (
        mock.patch.object(
            emb_mod,
            "_discover_bridge_library",
            return_value=Path("/tmp/libarkhe_python_bridge_missing_daemon.so"),
        ),
        mock.patch.object(
            emb_mod,
            "_RustEtherCatBridge",
            side_effect=EtherCatTransportError(
                "daemon arkhe-ethercat-daemon inacessível no socket "
                "'/run/arkhe-broker/ethercat-bridge.sock'"
            ),
        ),
    ):
        with pytest.raises(EtherCatTransportError):
            AgenticCognitiveCycle(allow_simulation_fallback=False)


def test_unified_htn_method_accepts_both_task_and_goal_signatures() -> None:
    functional = HTNMethod(
        name="fn_method",
        task="VIABILITY",
        subtasks=("HOLD_STABILITY",),
        precondition=lambda st: st.anchor == "NOMINAL_ACTIVE",
        priority=10,
    )
    declarative = HTNMethod(
        name="decl_method",
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        subtasks=("RESTORE_HEADROOM",),
        preconditions=(HTNPrecondition(name="p1", min_anchored_episodes=1),),
        priority=20,
    )
    assert functional.task == "VIABILITY" and functional.goal == "VIABILITY"
    assert declarative.task == "VIABILITY" and declarative.goal == "VIABILITY"


def test_episodic_normalization_and_summarize_recalled_support_both_record_types() -> None:
    tx = _tx_hash(42)
    receipt = AnchoredReceipt(
        receipt_hash=keccak256_hex(b"r1"),
        parent_hash=ZERO_BYTES32_HEX,
        model_id=keccak256_hex(b"m1"),
        chat_seed=keccak256_hex(b"s1"),
        sequence=1,
        mmr_root=keccak256_hex(b"mmr1"),
        tx_hash=tx,
        action="COLLECT_METRICS",
        goal="COMPETENCE",
        outcome="APPROVED",
        reward=0.4,
    )
    episode = AnchoredEpisode(
        record_hash=hashlib.sha256(b"ep1").hexdigest(),
        goal="VIABILITY",
        anchor_state="CRITICAL_STRESS",
        action="SHED_LIGHT_LOAD",
        outcome="APPROVED",
        mmr_leaf_count=2,
        mmr_root=hashlib.sha256(b"mmr2").hexdigest(),
        evm_tx_hash=tx,
        finalized_onchain=True,
    )
    assert normalize_episodic_record(receipt).is_onchain_finalized is True
    assert normalize_episodic_record(episode).is_onchain_finalized is True

    pre = HTNPrecondition(
        name="needs_collect_metrics",
        require_onchain_finality=True,
        min_anchored_episodes=1,
        required_prior_action="COLLECT_METRICS",
    )
    ok, reason = pre.evaluate({"anchor": "NOMINAL_ACTIVE"}, [receipt], force_onchain_finality=True)
    assert ok is True and reason == "ok"

    summary = HierarchicalPlanner._summarize_recalled([receipt, episode])
    assert "COLLECT_METRICS" in summary
    assert "SHED_LIGHT_LOAD" in summary
    assert summary["COLLECT_METRICS"]["count"] == 1
    assert summary["SHED_LIGHT_LOAD"]["count"] == 1


def test_cyclic_compound_subtasks_terminate_safely() -> None:
    planner = HierarchicalPlanner(
        htn_methods=[
            HTNMethod(
                name="cyclic_decl",
                goal="VIABILITY",
                anchor="CRITICAL_STRESS",
                priority=50,
                preconditions=(HTNPrecondition(name="always", require_onchain_finality=False),),
                subtasks=("LOOP_A",),
            )
        ],
        compound_subtasks={
            "LOOP_A": ("LOOP_B",),
            "LOOP_B": ("LOOP_A", "REDUCE_LOAD"),
        },
        max_htn_depth=3,
        max_branching=4,
    )
    plan = planner.plan(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL,
        latent=np.array([0.8, 0.8], dtype=float),
        curiosity_bonus={},
        alpha=0.1,
        anchored_episodes=[],
        strict_onchain_finality=False,
    )
    assert plan["htn_method"] == "cyclic_decl"
    assert plan["htn"]["max_depth_reached"] is True


def test_single_action_gate_dispatch_per_step_for_evm_and_wormgraph_clients() -> None:
    # 1. Cliente EVM ActionGateClient deve ser invocado exatamente 1 vez por passo.
    evm_calls = 0
    sim = LocalActionGateSimulator()

    def _counting_exec(proposal_hash: str, action: str, nonce: int, prompt: bytes):
        nonlocal evm_calls
        evm_calls += 1
        return sim.execute(proposal_hash, action, nonce, prompt)

    memory = EpisodicMemoryAdapter(transport=sim.rpc_transport)
    evm_client = ActionGateClient(executor=_counting_exec)
    cycle_evm = AgenticCognitiveCycle(
        body=SimulatedBody(),
        episodic_memory=memory,
        action_gate_client=evm_client,
        require_authority_token=False,
    )
    r_evm = cycle_evm.step(NOMINAL, external_goal="COMPETENCE")
    assert evm_calls == 1
    assert r_evm["actuation_allowed"] is True
    assert r_evm["action_gate"] is not None
    assert r_evm["action_gate_receipt"] is not None
    assert r_evm["action_gate"]["approved"] is True
    assert r_evm["action_gate_receipt"]["approved"] is True

    # 2. Cliente WormGraph LocalActionGateClient (off-chain) deve ser invocado exatamente 1 vez por passo.
    wg_client = LocalActionGateClient()
    cycle_wg = AgenticCognitiveCycle(
        body=SimulatedBody(),
        wormgraph_client=InMemoryWormGraphClient(),
        action_gate_client=wg_client,
        strict_onchain_finality=False,
        require_authority_token=False,
    )
    r_wg = cycle_wg.step(CRITICAL, external_goal="VIABILITY")
    assert len(wg_client.history) == 1
    assert r_wg["actuation_allowed"] is True
    assert r_wg["action_gate"]["approved"] is True
    assert r_wg["action_gate_receipt"]["approved"] is True

    # 3. EtherCatHumanoidBody acoplado a action_gate_client exige ActuationGrant e nunca atua na rejeição.
    from unittest import mock

    from arkhe_runtime import embodiment as emb_mod
    from arkhe_runtime.embodiment import ActuationGateError, EtherCatHumanoidBody

    with mock.patch.object(emb_mod, "_discover_bridge_library", return_value=None):
        gated_body = EtherCatHumanoidBody(allow_simulation_fallback=True)
    cycle_gated = AgenticCognitiveCycle(
        body=gated_body,
        action_gate_client=LocalActionGateClient(),
        strict_onchain_finality=False,
        require_authority_token=False,
    )
    assert gated_body.require_actuation_grant is True
    # Chamada direta sem grant falha fechado
    try:
        gated_body.apply(NOMINAL, "SCALE_UP_RESOURCES")
        raise AssertionError("Expected ActuationGateError without grant")
    except ActuationGateError:
        pass
    r_gated = cycle_gated.step(NOMINAL, external_goal="COMPETENCE")
    assert r_gated["actuation_allowed"] is True
    assert r_gated["embodiment_33dof"] is not None


def test_decide_mutate_false_is_side_effect_free_with_episodic_clients() -> None:
    sim = LocalActionGateSimulator()
    memory = EpisodicMemoryAdapter(transport=sim.rpc_transport)
    wormgraph = InMemoryWormGraphClient()
    cycle = AgenticCognitiveCycle(
        body=SimulatedBody(),
        episodic_memory=memory,
        wormgraph_client=wormgraph,
    )
    w1_before = cycle.projector.W1.copy()
    fast_t_before = cycle.curiosity.fast.T.copy()
    step_before = cycle.step_index

    decision = cycle.decide(NOMINAL, mutate=False)
    assert decision["action"] is not None
    assert np.array_equal(cycle.projector.W1, w1_before)
    assert np.array_equal(cycle.curiosity.fast.T, fast_t_before)
    assert cycle.step_index == step_before


def test_step_fails_closed_to_g_fail_when_action_gate_client_or_s7_missing() -> None:
    """Guardrail 1: falha fechado para G_FAIL sem action_gate_client ou com Seam S7 desabilitado."""
    from unittest import mock

    # 1. action_gate_client=None -> G_FAIL, actuation_allowed=False, 0 chamadas em body.apply
    body_none = SimulatedBody()
    cycle_none = AgenticCognitiveCycle(
        body=body_none,
        action_gate_client=None,
        require_authority_token=False,
    )
    step_before = cycle_none.step_index
    with mock.patch.object(body_none, "apply", wraps=body_none.apply) as apply_spy:
        r_none = cycle_none.step(NOMINAL, external_goal="COMPETENCE")
    assert r_none["actuation_allowed"] is False
    assert r_none["terminal_state"] == TERMINAL_STATE_G_FAIL
    assert r_none["action_gate"]["approved"] is False
    assert r_none["action_gate"]["reason_code"] == REASON_G_FAIL_HEX
    assert r_none["action_gate"]["metadata"]["cause_code"] == REASON_REJECTED_SEAM_S7_MISSING_HEX
    assert apply_spy.call_count == 0
    assert cycle_none.step_index == step_before

    # 2. Cliente EVM com S3 aprovado mas Seam S7 ausente/falhando -> G_FAIL, 0 chamadas em body.apply
    sim_no_s7 = LocalActionGateSimulator(seam_s7_enabled=False)
    evm_client_no_s7 = ActionGateClient(executor=sim_no_s7.execute)
    body_evm = SimulatedBody()
    cycle_evm = AgenticCognitiveCycle(
        body=body_evm,
        episodic_memory=EpisodicMemoryAdapter(transport=sim_no_s7.rpc_transport),
        action_gate_client=evm_client_no_s7,
        require_authority_token=False,
    )
    with mock.patch.object(body_evm, "apply", wraps=body_evm.apply) as apply_spy_evm:
        r_evm = cycle_evm.step(NOMINAL, external_goal="COMPETENCE")
    assert r_evm["actuation_allowed"] is False
    assert r_evm["terminal_state"] == TERMINAL_STATE_G_FAIL
    assert r_evm["action_gate"]["approved"] is False
    assert r_evm["action_gate"]["reason_code"] == REASON_REJECTED_SEAM_S7_FAILED_HEX
    assert apply_spy_evm.call_count == 0

    # 3. Cliente EVM com conjunção válida S3 && S7 -> E_EXEC com atuação executada
    sim_ok = LocalActionGateSimulator(seam_s7_enabled=True)
    evm_client_ok = ActionGateClient(executor=sim_ok.execute)
    body_ok = SimulatedBody()
    cycle_ok = AgenticCognitiveCycle(
        body=body_ok,
        episodic_memory=EpisodicMemoryAdapter(transport=sim_ok.rpc_transport),
        action_gate_client=evm_client_ok,
        require_authority_token=False,
    )
    with mock.patch.object(body_ok, "apply", wraps=body_ok.apply) as apply_spy_ok:
        r_ok = cycle_ok.step(NOMINAL, external_goal="COMPETENCE")
    assert r_ok["actuation_allowed"] is True
    assert r_ok["terminal_state"] == TERMINAL_STATE_E_EXEC
    assert r_ok["action_gate"]["approved"] is True
    assert apply_spy_ok.call_count == 1


def _encode_abi_gate_result_hex(
    *,
    approved: bool,
    reason_code: str,
    receipt_hash: str,
    chat_seed: str,
    reply_hash: str,
    reply: bytes,
) -> str:
    from arkhe_runtime.action_gate_client import (
        _encode_bytes32,
        _encode_dynamic_bytes,
        _encode_uint256,
    )

    body = (
        _encode_uint256(1 if approved else 0)
        + _encode_bytes32(reason_code)
        + _encode_bytes32(receipt_hash)
        + _encode_bytes32(chat_seed)
        + _encode_bytes32(reply_hash)
        + _encode_uint256(32 * 6)
        + _encode_dynamic_bytes(reply)
    )
    return "0x" + (_encode_uint256(32) + body).hex()


def test_agentic_cycle_rejects_unbound_mined_receipt_and_blocks_actuation() -> None:
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from unittest import mock

    from arkhe_runtime import action_gate_client as agc_mod
    from arkhe_runtime import embodiment as emb_mod
    from arkhe_runtime.action_gate_client import (
        _COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR,
        _EXECUTE_REQUEST_V2_SELECTOR,
        _RECEIPT_ANCHOR_SELECTOR,
        REASON_ANCHOR_ADDRESS_UNBOUND_HEX,
        REASON_APPROVED_HEX,
        REASON_RECEIPT_BINDING_MISMATCH_HEX,
        _encode_bytes32,
        _encode_uint256,
    )
    from arkhe_runtime.embodiment import EtherCatHumanoidBody
    from arkhe_runtime.episodic_memory import RECEIPT_ANCHORED_TOPIC0, compute_mmr_root

    gate_addr = "0x000000000000000000000000000000000000beef"
    anchor_addr = "0x000000000000000000000000000000000000a11c"
    spoof_addr = "0x000000000000000000000000000000000000dead"
    other_gate_addr = "0x000000000000000000000000000000000000cafe"
    zero_addr = "0x0000000000000000000000000000000000000000"

    model_id = keccak256_hex(b"chatevm-binding-model-v1")
    wrong_model_id = keccak256_hex(b"chatevm-spoofed-model-v2")
    receipt_hash = keccak256_hex(b"preflight-bound-receipt")
    wrong_receipt_hash = keccak256_hex(b"tampered-mined-receipt")
    chat_seed = keccak256_hex(b"preflight-bound-seed")
    wrong_chat_seed = keccak256_hex(b"tampered-mined-seed")
    reply = b"bound-actuation-reply"
    reply_hash = keccak256_hex(reply)
    tx_hash = keccak256_hex(b"tx-bound-canonical")
    wrong_tx_hash = keccak256_hex(b"tx-reorg-mismatch")

    preflight_hex = _encode_abi_gate_result_hex(
        approved=True,
        reason_code=REASON_APPROVED_HEX,
        receipt_hash=receipt_hash,
        chat_seed=chat_seed,
        reply_hash=reply_hash,
        reply=reply,
    )

    selector_anchor = "0x" + _RECEIPT_ANCHOR_SELECTOR.hex()
    selector_msg_hash = "0x" + _COMPUTE_REQUEST_V2_MESSAGE_HASH_SELECTOR.hex()
    selector_exec = "0x" + _EXECUTE_REQUEST_V2_SELECTOR.hex()

    def _abi_address_word(addr: str) -> str:
        clean = addr[2:] if addr.startswith("0x") else addr
        return "0x" + ("00" * 12) + clean.lower()

    def _make_receipt(
        *,
        emitter: str = anchor_addr,
        log_receipt_hash: str = receipt_hash,
        log_model_id: str = model_id,
        log_chat_seed: str = chat_seed,
        receipt_tx_hash: str = tx_hash,
        receipt_to: str = gate_addr,
    ) -> dict[str, object]:
        mmr_root = compute_mmr_root([log_receipt_hash])
        log_data = (
            "0x"
            + (
                _encode_bytes32(log_chat_seed) + _encode_uint256(1) + _encode_bytes32(mmr_root)
            ).hex()
        )
        return {
            "status": "0x1",
            "transactionHash": receipt_tx_hash,
            "to": receipt_to,
            "logs": [
                {
                    "address": emitter,
                    "blockNumber": "0x1",
                    "transactionHash": receipt_tx_hash,
                    "topics": [
                        RECEIPT_ANCHORED_TOPIC0,
                        log_receipt_hash,
                        ZERO_BYTES32_HEX,
                        log_model_id,
                    ],
                    "data": log_data,
                }
            ],
        }

    state: dict[str, object] = {
        "anchor_word": _abi_address_word(anchor_addr),
        "tx_receipt": _make_receipt(),
        "methods": [],
    }

    class _RpcHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            del format, args

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            method = req["method"]
            params = req.get("params") or []
            methods = state["methods"]
            assert isinstance(methods, list)
            methods.append(method)

            result: object
            if method == "eth_call":
                call_obj = params[0]
                data = str(call_obj.get("data", "")).lower()
                if data.startswith(selector_anchor):
                    result = state["anchor_word"]
                elif data.startswith(selector_msg_hash):
                    result = keccak256_hex(b"digest-http-jsonrpc")
                elif data.startswith(selector_exec):
                    result = preflight_hex
                else:
                    raise AssertionError(f"eth_call inesperado: {data}")
            elif method == "eth_sendTransaction":
                result = tx_hash
            elif method == "eth_getTransactionReceipt":
                result = state["tx_receipt"]
            else:
                raise AssertionError(f"método JSON-RPC inesperado: {method}")

            payload = json.dumps(
                {"jsonrpc": "2.0", "id": req.get("id", 1), "result": result}
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _RpcHandler)
    port = server.server_address[1]
    rpc_url = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        # 1. Controle positivo: anchor_address=None resolvido via receiptAnchor() e todos os 6 vínculos válidos.
        state["anchor_word"] = _abi_address_word(anchor_addr)
        state["tx_receipt"] = _make_receipt()
        state["methods"] = []

        with mock.patch.object(emb_mod, "_discover_bridge_library", return_value=None):
            ok_body = EtherCatHumanoidBody(allow_simulation_fallback=True)
        ok_client = ActionGateClient(
            rpc_url=rpc_url,
            gate_address=gate_addr,
            anchor_address=None,
            model_id=model_id,
            private_key="0x" + ("11" * 32),
            sender_address="0x" + ("02" * 20),
            receipt_poll_attempts=1,
            receipt_poll_interval_secs=0.0,
        )
        ok_cycle = AgenticCognitiveCycle(
            body=ok_body,
            action_gate_client=ok_client,
            strict_onchain_finality=True,
            require_authority_token=False,
        )
        with (
            mock.patch.object(
                agc_mod, "_sign_digest_secp256k1", return_value=(b"\x01" * 65, b"\x02" * 20)
            ),
            mock.patch.object(ok_body, "apply", wraps=ok_body.apply) as ok_apply_spy,
        ):
            ok_report = ok_cycle.step(NOMINAL, external_goal="COMPETENCE")
        assert ok_report["actuation_allowed"] is True
        assert ok_report["action_gate"]["approved"] is True
        assert ok_apply_spy.call_count == 1
        assert ok_client.anchor_address == anchor_addr

        # 2. Seis casos de adulteração: qualquer remoção de checagem permite body.apply() e falha o teste.
        tamper_cases = [
            ("wrong_emitter", _make_receipt(emitter=spoof_addr)),
            ("wrong_receipt_hash", _make_receipt(log_receipt_hash=wrong_receipt_hash)),
            ("wrong_model_id", _make_receipt(log_model_id=wrong_model_id)),
            ("wrong_chat_seed", _make_receipt(log_chat_seed=wrong_chat_seed)),
            ("wrong_tx_hash", _make_receipt(receipt_tx_hash=wrong_tx_hash)),
            ("wrong_to", _make_receipt(receipt_to=other_gate_addr)),
        ]
        for case_name, tampered_receipt in tamper_cases:
            state["anchor_word"] = _abi_address_word(anchor_addr)
            state["tx_receipt"] = tampered_receipt
            state["methods"] = []

            with mock.patch.object(emb_mod, "_discover_bridge_library", return_value=None):
                body = EtherCatHumanoidBody(allow_simulation_fallback=True)
            client = ActionGateClient(
                rpc_url=rpc_url,
                gate_address=gate_addr,
                anchor_address=None,
                model_id=model_id,
                private_key="0x" + ("11" * 32),
                sender_address="0x" + ("02" * 20),
                receipt_poll_attempts=1,
                receipt_poll_interval_secs=0.0,
            )
            cycle = AgenticCognitiveCycle(
                body=body,
                action_gate_client=client,
                strict_onchain_finality=True,
                require_authority_token=False,
            )
            with (
                mock.patch.object(
                    agc_mod, "_sign_digest_secp256k1", return_value=(b"\x01" * 65, b"\x02" * 20)
                ),
                mock.patch.object(body, "apply", wraps=body.apply) as apply_spy,
            ):
                report = cycle.step(NOMINAL, external_goal="COMPETENCE")

            assert report["actuation_allowed"] is False, f"{case_name} deveria bloquear atuação"
            assert apply_spy.call_count == 0, f"{case_name} não pode invocar body.apply()"
            assert report["action_gate"]["approved"] is False, f"{case_name} deveria rejeitar gate"
            assert report["action_gate"]["reason_code"] == REASON_RECEIPT_BINDING_MISMATCH_HEX, (
                f"{case_name} retornou reason_code inesperado: {report['action_gate']['reason_code']}"
            )
            assert report["action_gate"]["receipt_hash"] is None

        # 3. Âncora não vinculada (address(0)): falha fechada antes de eth_sendTransaction.
        state["anchor_word"] = _abi_address_word(zero_addr)
        state["tx_receipt"] = _make_receipt()
        state["methods"] = []

        with mock.patch.object(emb_mod, "_discover_bridge_library", return_value=None):
            unbound_body = EtherCatHumanoidBody(allow_simulation_fallback=True)
        unbound_client = ActionGateClient(
            rpc_url=rpc_url,
            gate_address=gate_addr,
            anchor_address=None,
            model_id=model_id,
            private_key="0x" + ("11" * 32),
            sender_address="0x" + ("02" * 20),
            receipt_poll_attempts=1,
            receipt_poll_interval_secs=0.0,
        )
        unbound_cycle = AgenticCognitiveCycle(
            body=unbound_body,
            action_gate_client=unbound_client,
            strict_onchain_finality=True,
            require_authority_token=False,
        )
        with (
            mock.patch.object(
                agc_mod, "_sign_digest_secp256k1", return_value=(b"\x01" * 65, b"\x02" * 20)
            ),
            mock.patch.object(unbound_body, "apply", wraps=unbound_body.apply) as unbound_spy,
        ):
            unbound_report = unbound_cycle.step(NOMINAL, external_goal="COMPETENCE")

        assert unbound_report["actuation_allowed"] is False
        assert unbound_spy.call_count == 0
        assert unbound_report["action_gate"]["approved"] is False
        assert unbound_report["action_gate"]["reason_code"] == REASON_ANCHOR_ADDRESS_UNBOUND_HEX
        assert "eth_sendTransaction" not in state["methods"]
    finally:
        server.shutdown()
        server.server_close()


def test_htn_registry_public_api_parity_with_hierarchy_reexports() -> None:
    """Consumidor/integração: valida paridade integral de API pública entre `htn_registry` e `hierarchy`."""
    from arkhe_runtime import hierarchy, htn_registry

    expected_exports = (
        "DEFAULT_MAX_HTN_BRANCHING",
        "DEFAULT_MAX_HTN_DEPTH",
        "EpisodicRecordView",
        "HTNDecompositionResult",
        "HTNMethod",
        "HTNPrecondition",
        "HTNPrimitiveTask",
        "HTNRegistry",
        "HTNState",
        "_default_htn_methods",
        "build_default_htn_registry",
        "normalize_episodic_record",
    )
    for symbol in expected_exports:
        assert getattr(hierarchy, symbol) is getattr(htn_registry, symbol), (
            f"Re-export divergente para {symbol}"
        )

    registry = htn_registry.build_default_htn_registry()
    state = htn_registry.HTNState(
        goal="VIABILITY",
        anchor="CRITICAL_STRESS",
        telemetry=CRITICAL,
        saturation=0.92,
        legal_actions=frozenset({"SHED_LIGHT_LOAD", "SCALE_UP_RESOURCES"}),
    )
    result = registry.decompose("VIABILITY", state)
    assert [p.name for p in result.primitives] == ["REDUCE_LOAD", "RESTORE_HEADROOM"]
    assert result.applied_methods == ("viability_critical", "mitigate_stress_default")
    assert result.max_depth_reached is False

    view = htn_registry.normalize_episodic_record(
        {
            "record_hash": "0x" + "ab" * 32,
            "action": "SHED_LIGHT_LOAD",
            "goal": "VIABILITY",
            "anchor_state": "CRITICAL_STRESS",
            "evm_tx_hash": _tx_hash(99),
            "mmr_root": "0x" + "cd" * 32,
        }
    )
    assert isinstance(view, hierarchy.EpisodicRecordView)
    assert view.is_onchain_finalized is True
    assert view.action == "SHED_LIGHT_LOAD"

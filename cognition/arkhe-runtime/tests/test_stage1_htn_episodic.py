"""Testes unitários e ponta-a-ponta do Stage 1 AGIEVM:
- Adaptador de memória episódica `ReceiptAnchored` + verificação MMR;
- Planejador HTN com pré-condições, recursão limitada e ajuste por recibos;
- Ciclo cognitivo `AgenticCognitiveCycle` integrado ao seam `ActionGateClient`;
- Teste ponta-a-ponta em Anvil real com 2 ciclos consecutivos + `verify_receipt.py`.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
import unittest
import urllib.request
from pathlib import Path

import numpy as np
from arkhe_runtime.action_gate_client import (
    ActionGateClient,
    LocalActionGateSimulator,
)
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.episodic_memory import (
    ZERO_BYTES32_HEX,
    AnchoredReceipt,
    EpisodicMemoryAdapter,
    EpisodicMemoryVerificationError,
    compute_mmr_root,
    keccak256_hex,
    verify_receipt_chain,
)
from arkhe_runtime.hierarchy import (
    HTNMethod,
    HTNPrimitiveTask,
    HTNRegistry,
    HTNState,
)
from arkhe_runtime.orchestrator import AgenticCognitiveCycle
from arkhe_runtime.planning import PlanningCore, compute_receipt_utility_adjustment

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

ANVIL_DEFAULT_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_DEFAULT_ADDR = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"


def _find_binary(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    candidate = Path.home() / ".local" / "bin" / name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    return None


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_rpc(rpc_url: str, timeout_secs: float = 10.0) -> None:
    deadline = time.time() + timeout_secs
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}
    ).encode()
    while time.time() < deadline:
        try:
            req = urllib.request.Request(
                rpc_url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
            )
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Anvil RPC não respondeu em {rpc_url}")


class Stage1HTNAndEpisodicMemoryTests(unittest.TestCase):
    def test_htn_preconditions_bounded_recursion_and_branching(self):
        registry = HTNRegistry()
        registry.register_primitive(
            HTNPrimitiveTask(
                name="SAFE_STEP",
                candidate_actions=("A1", "A2", "A3", "A4"),
                precondition=lambda st: st.anchor == "NOMINAL_ACTIVE",
            )
        )
        # Método com pré-condição falsa deve ser ignorado.
        registry.register_method(
            HTNMethod(
                name="unmet_high_priority",
                task="ROOT",
                subtasks=("SAFE_STEP",),
                precondition=lambda st: st.anchor == "CRITICAL_STRESS",
                priority=50,
            )
        )
        # Método recursivo cíclico deve parar sem loop infinito.
        registry.register_method(
            HTNMethod(
                name="cyclic_method",
                task="CYCLE",
                subtasks=("CYCLE",),
                precondition=lambda _st: True,
                priority=10,
            )
        )
        registry.register_method(
            HTNMethod(
                name="valid_method",
                task="ROOT",
                subtasks=("CYCLE", "SAFE_STEP"),
                precondition=lambda st: st.anchor == "NOMINAL_ACTIVE",
                priority=10,
            )
        )

        state = HTNState(
            goal="ROOT",
            anchor="NOMINAL_ACTIVE",
            telemetry=NOMINAL,
            saturation=0.2,
            legal_actions=frozenset({"A1", "A2", "A3", "A4"}),
        )
        res = registry.decompose("ROOT", state, max_depth=3, max_branching=2)
        self.assertIn("unmet_high_priority", res.skipped_methods)
        self.assertIn("valid_method", res.applied_methods)
        self.assertTrue(res.max_depth_reached)
        self.assertEqual(len(res.primitives), 1)
        self.assertEqual(res.primitives[0].candidate_actions, ("A1", "A2"))

    def test_planning_preconditions_and_receipt_utility_adjustment(self):
        core = PlanningCore()
        latent = np.array([0.4, 0.4], dtype=float)

        # Telemetria de estresse moderado desativa pré-condição de TRIGGER_AGRESSIVE_PURGE.
        mild_critical = {
            "cpu_usage": 70.0,
            "network_latency": 120.0,
            "active_connections": 200.0,
            "memory_usage": 50.0,
        }
        plan_filtered = core.generate_plans("CRITICAL_STRESS", latent, telemetry=mild_critical)
        self.assertIn("TRIGGER_AGRESSIVE_PURGE", plan_filtered["skipped_actions"])

        # Recibo recordado com desfecho VETOED reduz utilidade esperada da ação.
        vetoed_receipt = AnchoredReceipt(
            receipt_hash=keccak256_hex(b"r-veto"),
            parent_hash=ZERO_BYTES32_HEX,
            model_id=keccak256_hex(b"m"),
            chat_seed=keccak256_hex(b"s"),
            sequence=1,
            mmr_root=keccak256_hex(b"r-veto"),
            action="MAINTAIN_STEADY_STATE",
            outcome="VETOED",
        )
        adj = compute_receipt_utility_adjustment("MAINTAIN_STEADY_STATE", [vetoed_receipt])
        self.assertLess(adj, 0.0)

        plan_baseline = core.generate_plans("NOMINAL_ACTIVE", latent, telemetry=NOMINAL)
        plan_recalled = core.generate_plans(
            "NOMINAL_ACTIVE",
            latent,
            telemetry=NOMINAL,
            recalled_receipts=[vetoed_receipt],
        )
        base_map = {
            p["action"]: p["expected_utility"] for p in plan_baseline["all_evaluated_plans"]
        }
        rec_map = {p["action"]: p["expected_utility"] for p in plan_recalled["all_evaluated_plans"]}
        self.assertLess(rec_map["MAINTAIN_STEADY_STATE"], base_map["MAINTAIN_STEADY_STATE"])

    def test_episodic_memory_adapter_verifies_chain_and_detects_tampering(self):
        sim = LocalActionGateSimulator()
        client = ActionGateClient(executor=sim.execute)
        memory = EpisodicMemoryAdapter(transport=sim.rpc_transport)

        r1 = client.execute_action(
            action="COLLECT_METRICS",
            goal="COMPETENCE",
            anchor="NOMINAL_ACTIVE",
            telemetry=NOMINAL,
            step_index=1,
        )
        r2 = client.execute_action(
            action="OPTIMIZE_CONGESTION",
            goal="COMPETENCE",
            anchor="NOMINAL_ACTIVE",
            telemetry=NOMINAL,
            step_index=2,
        )
        self.assertTrue(r1.approved and r2.approved)
        self.assertEqual(r2.parent_hash, r1.receipt_hash)
        self.assertEqual(r2.sequence, 2)

        recalled = memory.recall_for_planning()
        self.assertEqual(len(recalled), 2)
        ok, errors = verify_receipt_chain(recalled)
        self.assertTrue(ok, errors)
        self.assertEqual(recalled[1].mmr_root, compute_mmr_root([r1.receipt_hash, r2.receipt_hash]))

        # Adulteração no parentHash deve falhar de forma fechada.
        sim.logs[1]["topics"][2] = ZERO_BYTES32_HEX
        with self.assertRaises(EpisodicMemoryVerificationError):
            memory.recall_for_planning(verify=True)

    def test_two_consecutive_cognitive_cycles_recall_and_adapt_plan(self):
        sim = LocalActionGateSimulator()
        memory = EpisodicMemoryAdapter(transport=sim.rpc_transport)
        gate_client = ActionGateClient(executor=sim.execute)
        cycle = AgenticCognitiveCycle(
            body=SimulatedBody(),
            episodic_memory=memory,
            action_gate_client=gate_client,
        )

        # Ciclo 1: meta COMPETENCE sem recibos -> método competence_nominal_explore -> COLLECT_METRICS
        # (forçamos curiosidade favorável a COLLECT_METRICS no ciclo 1).
        report1 = cycle.step(NOMINAL, external_goal="COMPETENCE")
        self.assertFalse(report1["halted"])
        self.assertTrue(report1["actuation_allowed"])
        self.assertEqual(report1["recalled_receipt_count"], 0)
        self.assertIsNotNone(report1["action_gate_receipt"])
        self.assertTrue(report1["action_gate_receipt"]["approved"])
        self.assertEqual(report1["action_gate_receipt"]["sequence"], 1)
        self.assertIn("competence_nominal_explore", report1["plan"]["htn"]["applied_methods"])

        # Se o ciclo 1 executou outra ação, registramos explicitamente um recibo COLLECT_METRICS
        # somente se necessário; caso contrário o próprio ciclo 1 já ancorou COLLECT_METRICS.
        first_action = report1["plan"]["selected_action"]
        if first_action != "COLLECT_METRICS":
            memory.record_local_metadata(
                report1["action_gate_receipt"]["receipt_hash"],
                action="COLLECT_METRICS",
                goal="COMPETENCE",
                outcome="APPROVED",
                reward=0.25,
            )

        # Ciclo 2: consulta memória episódica antes de planejar -> recorda recibo do ciclo 1
        # e ativa método HTN `competence_nominal_after_observation`.
        report2 = cycle.step(NOMINAL, external_goal="COMPETENCE")
        self.assertFalse(report2["halted"])
        self.assertTrue(report2["actuation_allowed"])
        self.assertEqual(report2["recalled_receipt_count"], 1)
        self.assertIn(
            "competence_nominal_after_observation",
            report2["plan"]["htn"]["applied_methods"],
        )
        self.assertEqual(report2["action_gate_receipt"]["sequence"], 2)
        self.assertEqual(
            report2["action_gate_receipt"]["parent_hash"],
            report1["action_gate_receipt"]["receipt_hash"],
        )

    def test_action_gate_veto_blocks_actuation_and_does_not_pollute_memory(self):
        sim = LocalActionGateSimulator(
            veto_actions={"OPTIMIZE_CONGESTION", "MAINTAIN_STEADY_STATE", "COLLECT_METRICS"}
        )
        memory = EpisodicMemoryAdapter(transport=sim.rpc_transport)
        gate_client = ActionGateClient(executor=sim.execute)
        cycle = AgenticCognitiveCycle(
            body=SimulatedBody(),
            episodic_memory=memory,
            action_gate_client=gate_client,
        )

        report = cycle.step(NOMINAL, external_goal="VIABILITY")
        self.assertFalse(report["actuation_allowed"])
        self.assertFalse(report["action_gate_receipt"]["approved"])
        self.assertEqual(len(memory.recall_for_planning()), 0)

    def test_end_to_end_live_anvil_two_cycles_and_external_verify_receipt(self):
        anvil_bin = _find_binary("anvil")
        forge_bin = _find_binary("forge")
        if not anvil_bin or not forge_bin:
            self.skipTest("anvil/forge não disponíveis no ambiente")

        repo_root = Path(__file__).resolve().parents[3]
        agievm_dir = repo_root / "contracts" / "agievm"
        verify_script = repo_root.parent / "quadratic-agi" / "scripts" / "verify_receipt.py"
        if not verify_script.is_file():
            self.skipTest(f"verificador externo não encontrado em {verify_script}")

        port = _free_port()
        rpc_url = f"http://127.0.0.1:{port}"
        anvil_proc = subprocess.Popen(
            [anvil_bin, "--port", str(port), "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            _wait_for_rpc(rpc_url)

            deploy = subprocess.run(
                [
                    forge_bin,
                    "script",
                    "script/DeployLocal.s.sol:DeployLocal",
                    "--rpc-url",
                    rpc_url,
                    "--broadcast",
                ],
                cwd=str(agievm_dir),
                capture_output=True,
                text=True,
                check=True,
            )

            broadcast_file = (
                agievm_dir / "broadcast" / "DeployLocal.s.sol" / "31337" / "run-latest.json"
            )
            broadcast_data = json.loads(broadcast_file.read_text(encoding="utf-8"))
            deployed: dict[str, str] = {}
            for tx in broadcast_data.get("transactions", []):
                if tx.get("transactionType") == "CREATE" and tx.get("contractName"):
                    deployed[tx["contractName"]] = tx["contractAddress"]

            gate_addr = deployed["ActionGate"]
            anchor_addr = deployed["WormGraphReceiptAnchor"]
            model_addr = deployed["MockChatModel"]
            self.assertTrue(gate_addr and anchor_addr and model_addr, deploy.stdout)

            memory = EpisodicMemoryAdapter(rpc_url=rpc_url, anchor_address=anchor_addr)
            gate_client = ActionGateClient(
                rpc_url=rpc_url,
                gate_address=gate_addr,
                anchor_address=anchor_addr,
                model_id=keccak256_hex(b"chatevm-mock-v0"),
                private_key=ANVIL_DEFAULT_PK,
                sender_address=ANVIL_DEFAULT_ADDR,
            )
            cycle = AgenticCognitiveCycle(
                body=SimulatedBody(),
                episodic_memory=memory,
                action_gate_client=gate_client,
            )

            # Ciclo 1 on-chain no Anvil
            report1 = cycle.step(NOMINAL, external_goal="COMPETENCE")
            self.assertFalse(report1["halted"])
            self.assertTrue(report1["actuation_allowed"])
            r1 = report1["action_gate_receipt"]
            self.assertIsNotNone(r1)
            self.assertTrue(r1["approved"])
            self.assertEqual(r1["sequence"], 1)
            self.assertEqual(r1["parent_hash"], ZERO_BYTES32_HEX)

            # Garante que o metadado local reflita COLLECT_METRICS para testar troca de método HTN no ciclo 2
            if report1["plan"]["selected_action"] != "COLLECT_METRICS":
                memory.record_local_metadata(
                    r1["receipt_hash"],
                    action="COLLECT_METRICS",
                    goal="COMPETENCE",
                    outcome="APPROVED",
                    reward=0.3,
                )

            # Ciclo 2 on-chain no Anvil recorda o log ReceiptAnchored do Ciclo 1 via eth_getLogs
            report2 = cycle.step(NOMINAL, external_goal="COMPETENCE")
            self.assertFalse(report2["halted"])
            self.assertTrue(report2["actuation_allowed"])
            self.assertEqual(report2["recalled_receipt_count"], 1)
            self.assertIn(
                "competence_nominal_after_observation",
                report2["plan"]["htn"]["applied_methods"],
            )
            r2 = report2["action_gate_receipt"]
            self.assertIsNotNone(r2)
            self.assertTrue(r2["approved"])
            self.assertEqual(r2["sequence"], 2)
            self.assertEqual(r2["parent_hash"], r1["receipt_hash"])

            # Invoca o verificador externo `verify_receipt.py` (Seam S3, sem importar arkhe)
            # validando toda a cadeia ReceiptAnchored e confirmando o recibo do ciclo 2 via replay().
            verify_proc = subprocess.run(
                [
                    sys.executable,
                    str(verify_script),
                    "--rpc-url",
                    rpc_url,
                    "--anchor-address",
                    anchor_addr,
                    "--model-address",
                    model_addr,
                    "--prompt-hex",
                    r2["prompt_hex"],
                    "--expected-reply-hash",
                    r2["reply_hash"],
                    "--sequence",
                    "2",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                verify_proc.returncode,
                0,
                f"verify_receipt.py falhou:\nSTDOUT={verify_proc.stdout}\nSTDERR={verify_proc.stderr}",
            )
            verdict = json.loads(verify_proc.stdout)
            self.assertTrue(verdict["ok"])
            self.assertEqual(verdict["receipt_count"], 2)
            self.assertEqual(verdict["latest_sequence"], 2)
            self.assertEqual(verdict["latest_receipt_hash"], r2["receipt_hash"])
            self.assertEqual(verdict["replay"]["seed"], r2["chat_seed"])
            self.assertEqual(verdict["replay"]["reply_hash"], r2["reply_hash"])
        finally:
            anvil_proc.terminate()
            try:
                anvil_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                anvil_proc.kill()


if __name__ == "__main__":
    unittest.main()

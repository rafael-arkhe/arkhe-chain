"""Testes unitários e ponta-a-ponta (Anvil real) do subpacote `arkhe_runtime.agi_n1_copilot`."""

from __future__ import annotations

import ast
import json
import os
import shutil
import socket
import subprocess
import time
import unittest
import urllib.request
from pathlib import Path

from arkhe_runtime.agi_n1_copilot.mock_backend import (
    ANVIL_DEFAULT_ADDR,
    ANVIL_DEFAULT_PK,
    DEFAULT_ACTION_SAFETY_BLOCKED,
    DEFAULT_ACTION_WRITE_DENIED,
    DEFAULT_CONSENT_SCOPE,
    MockAgiN1Backend,
    MockAnvilRpcServer,
)
from arkhe_runtime.agi_n1_copilot.propose import (
    AgiN1CopilotClient,
    compute_receipt_hash_local,
    load_action_gate_abi,
)
from arkhe_runtime.agi_n1_copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    GateDecisionRecord,
    HumanDecision,
    PiiExposureError,
    ProposalRejectedError,
)
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX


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
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []}).encode(
        "utf-8"
    )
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


class AgiN1CopilotUnitTests(unittest.TestCase):
    def test_domain_isolation_from_htn_action_gate_client(self) -> None:
        """Garante que `action_gate_client.py` não importa `agi_n1_copilot` nem `HumanDecision`."""
        runtime_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime"
        source = (runtime_dir / "action_gate_client.py").read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn("agi_n1_copilot", alias.name)
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                self.assertNotIn("agi_n1_copilot", module)
        self.assertNotIn("HumanDecision", source)
        self.assertNotIn("N1Proposal", source)

    def test_foundry_abi_loaded_and_in_sync_with_packaged_copy(self) -> None:
        repo_root = Path(__file__).resolve().parents[3]
        foundry_abi = repo_root / "contracts" / "agi-n1" / "abi" / "AgiN1GateFacade.json"
        manifest_path = repo_root / "contracts" / "agi-n1" / "abi" / "manifest.json"
        packaged_abi = (
            Path(__file__).resolve().parents[1]
            / "arkhe_runtime"
            / "agi_n1_copilot"
            / "abi"
            / "AgiN1GateFacade.json"
        )
        self.assertTrue(foundry_abi.is_file(), f"ABI Foundry ausente: {foundry_abi}")
        self.assertTrue(packaged_abi.is_file(), f"ABI empacotado ausente: {packaged_abi}")
        self.assertEqual(
            foundry_abi.read_text(encoding="utf-8"),
            packaged_abi.read_text(encoding="utf-8"),
        )
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        loaded = load_action_gate_abi()
        self.assertEqual(
            loaded["abi_sha256"],
            manifest["contracts"]["AgiN1GateFacade"]["abi_sha256"],
        )

    def test_lgpd_blocks_cleartext_pii_in_payload(self) -> None:
        backend = MockAgiN1Backend()
        with self.assertRaises(PiiExposureError):
            backend.build_proposal(
                ticket_id="TKT-PII-01",
                summary_code="CPF 123.456.789-01 em texto claro",
            )
        with self.assertRaises(PiiExposureError):
            backend.build_proposal(
                ticket_id="TKT-PII-02",
                intent_category="contato cidadao@exemplo.gov.br",
            )

    def test_mock_rpc_approved_reaches_human_decision_and_rejections_block_before_it(self) -> None:
        backend = MockAgiN1Backend()
        with MockAnvilRpcServer() as server:
            client = AgiN1CopilotClient(
                rpc_url=server.rpc_url,
                gate_address=server.simulator.gate_address,
                private_key=ANVIL_DEFAULT_PK,
                sender_address=ANVIL_DEFAULT_ADDR,
            )

            called: list[str] = []

            def _accept(gd: GateDecisionRecord) -> HumanDecision:
                called.append(gd.receipt.receipt_hash)
                return HumanDecision.from_gate_decision(
                    gd, decision="ACCEPT", attendant_id="atendente-n1-007"
                )

            ok_proposal = backend.build_proposal(
                ticket_id="TKT-OK-100",
                pii_exposed=True,
                consent_scope=DEFAULT_CONSENT_SCOPE,
            )
            ok_compliance = backend.build_compliance(
                consent_scope=DEFAULT_CONSENT_SCOPE,
                pii_exposed=True,
            )
            res_ok, human_ok = client.propose_and_route(
                ok_proposal,
                compliance=ok_compliance,
                human_decision_handler=_accept,
            )
            self.assertTrue(res_ok.approved)
            self.assertEqual(res_ok.gate_decision.reason_code, REASON_APPROVED)
            self.assertEqual(res_ok.receipt.consent_scope, DEFAULT_CONSENT_SCOPE)
            self.assertNotEqual(res_ok.receipt.pinned_model_id, ZERO_BYTES32_HEX)
            self.assertIsNotNone(human_ok)
            assert human_ok is not None
            self.assertEqual(human_ok.decision, "ACCEPT")
            self.assertEqual(called, [res_ok.receipt.receipt_hash])

            rejected_cases = [
                (
                    "g1_sig",
                    backend.build_proposal(ticket_id="TKT-G1"),
                    None,
                    bytes([0x11] * 65),
                    REASON_REJECTED_INVALID_SIGNATURE,
                ),
                (
                    "g2_safety",
                    backend.build_proposal(
                        ticket_id="TKT-G2", action_type=DEFAULT_ACTION_SAFETY_BLOCKED
                    ),
                    None,
                    None,
                    REASON_REJECTED_SAFETY_VETO,
                ),
                (
                    "g2_pii_sem_consentimento",
                    backend.build_proposal(
                        ticket_id="TKT-G2-PII", pii_exposed=True, consent_scope=ZERO_BYTES32_HEX
                    ),
                    backend.build_compliance(consent_scope=ZERO_BYTES32_HEX, pii_exposed=True),
                    None,
                    REASON_REJECTED_COMPLIANCE_VIOLATION,
                ),
                (
                    "g3_risco",
                    backend.build_proposal(ticket_id="TKT-G3-RISK", risk_score=6500),
                    None,
                    None,
                    REASON_REJECTED_POLICY_VIOLATION,
                ),
                (
                    "g3_write_nao_permitido",
                    backend.build_proposal(
                        ticket_id="TKT-G3-WRITE",
                        action_type=DEFAULT_ACTION_WRITE_DENIED,
                        is_write_action=True,
                    ),
                    None,
                    None,
                    REASON_REJECTED_POLICY_VIOLATION,
                ),
                (
                    "g4_sem_evidencia",
                    backend.build_proposal(ticket_id="TKT-G4", evidence_ids=()),
                    None,
                    None,
                    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
                ),
            ]
            for label, prop, comp, sig_override, expected_reason in rejected_cases:
                with self.subTest(case=label):
                    handler_called = False

                    def _must_not_run(gd: GateDecisionRecord) -> HumanDecision:
                        nonlocal handler_called
                        handler_called = True
                        return HumanDecision.from_gate_decision(
                            gd, decision="ACCEPT", attendant_id="atendente-n1-007"
                        )

                    res, human = client.propose_and_route(
                        prop,
                        compliance=comp,
                        human_decision_handler=_must_not_run,
                        signature_override=sig_override,
                    )
                    self.assertFalse(res.approved)
                    self.assertEqual(res.gate_decision.reason_code, expected_reason)
                    self.assertIsNone(human)
                    self.assertFalse(handler_called)
                    with self.assertRaises(ProposalRejectedError):
                        HumanDecision.from_gate_decision(
                            res.gate_decision, decision="ACCEPT", attendant_id="atendente-n1-007"
                        )

    def test_live_anvil_agi_n1_action_gate_end_to_end(self) -> None:
        """Executa submissão real contra `AgiN1GateFacade.sol` em Anvil via `DeployLocal.s.sol`."""
        anvil_bin = _find_binary("anvil")
        forge_bin = _find_binary("forge")
        if not anvil_bin or not forge_bin:
            self.skipTest("anvil/forge não disponíveis no ambiente")

        repo_root = Path(__file__).resolve().parents[3]
        agi_n1_dir = repo_root / "contracts" / "agi-n1"
        port = _free_port()
        rpc_url = f"http://127.0.0.1:{port}"
        anvil_proc = subprocess.Popen(
            [anvil_bin, "--port", str(port), "--silent"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        try:
            _wait_for_rpc(rpc_url)
            subprocess.run(
                [
                    forge_bin,
                    "script",
                    "script/DeployLocal.s.sol:DeployLocal",
                    "--rpc-url",
                    rpc_url,
                    "--broadcast",
                ],
                cwd=str(agi_n1_dir),
                capture_output=True,
                text=True,
                check=True,
            )

            broadcast_file = (
                agi_n1_dir / "broadcast" / "DeployLocal.s.sol" / "31337" / "run-latest.json"
            )
            broadcast_data = json.loads(broadcast_file.read_text(encoding="utf-8"))
            deployed: dict[str, str] = {}
            for tx in broadcast_data.get("transactions", []):
                if tx.get("transactionType") == "CREATE" and tx.get("contractName"):
                    deployed[tx["contractName"]] = tx["contractAddress"]

            gate_addr = deployed["AgiN1GateFacade"]
            backend = MockAgiN1Backend()
            client = AgiN1CopilotClient(
                rpc_url=rpc_url,
                gate_address=gate_addr,
                private_key=ANVIL_DEFAULT_PK,
                sender_address=ANVIL_DEFAULT_ADDR,
            )

            # 1. Proposta válida aprovada no Anvil real com conformidade M6
            valid_prop = backend.build_proposal(
                ticket_id="TKT-ANVIL-001",
                pii_exposed=True,
                consent_scope=DEFAULT_CONSENT_SCOPE,
            )
            valid_comp = backend.build_compliance(
                consent_scope=DEFAULT_CONSENT_SCOPE,
                pii_exposed=True,
            )
            res_ok, human_ok = client.propose_and_route(
                valid_prop,
                compliance=valid_comp,
                human_decision_handler=lambda gd: HumanDecision.from_gate_decision(
                    gd, decision="ACCEPT", attendant_id="atendente-anvil-1"
                ),
            )
            self.assertTrue(res_ok.approved)
            self.assertEqual(res_ok.gate_decision.reason_code, REASON_APPROVED)
            self.assertIsNotNone(human_ok)
            self.assertEqual(res_ok.receipt.model_version, "1.0.0")
            self.assertEqual(res_ok.receipt.consent_scope, DEFAULT_CONSENT_SCOPE)
            self.assertNotEqual(res_ok.receipt.pinned_model_id, ZERO_BYTES32_HEX)

            # Confirma paridade bit-a-bit do receiptHash com AgiN1GateFacade._finalize
            recomputed = compute_receipt_hash_local(
                chain_id=res_ok.receipt.chain_id or 31337,
                gate_address=gate_addr,
                proposal_hash=res_ok.receipt.proposal_hash,
                model_id=res_ok.receipt.model_id,
                model_name=res_ok.receipt.model_name,
                model_version=res_ok.receipt.model_version,
                policy_id=res_ok.receipt.policy_id,
                policy_version=res_ok.receipt.policy_version,
                context_hash=res_ok.receipt.context_hash,
                evidence_coverage=res_ok.receipt.evidence_coverage,
                risk_score=res_ok.receipt.risk_score,
                safety_approved=res_ok.receipt.safety_plane_decision.approved,
                safety_reason_code=res_ok.receipt.safety_plane_decision.reason_code,
                safety_veto_hash=res_ok.receipt.safety_plane_decision.veto_hash,
                decision_code=res_ok.receipt.decision_code,
                consent_scope=res_ok.receipt.consent_scope,
                pii_commitment=res_ok.receipt.pii_commitment,
                regulatory_trail_hash=res_ok.receipt.regulatory_trail_hash,
                pinned_model_id=res_ok.receipt.pinned_model_id,
            )
            self.assertEqual(recomputed, res_ok.receipt.receipt_hash)

            # 2. Proposta com PII sem consent_scope vetada pelo SafetyPlane (G2) no Anvil real
            veto_prop = backend.build_proposal(
                ticket_id="TKT-ANVIL-VETO",
                pii_exposed=True,
                consent_scope=ZERO_BYTES32_HEX,
            )
            veto_comp = backend.build_compliance(
                consent_scope=ZERO_BYTES32_HEX,
                pii_exposed=True,
            )
            veto_handler_called = False

            def _veto_handler(gd: GateDecisionRecord) -> HumanDecision:
                nonlocal veto_handler_called
                veto_handler_called = True
                return HumanDecision.from_gate_decision(
                    gd, decision="ACCEPT", attendant_id="atendente-anvil-1"
                )

            res_veto, human_veto = client.propose_and_route(
                veto_prop, compliance=veto_comp, human_decision_handler=_veto_handler
            )
            self.assertFalse(res_veto.approved)
            self.assertEqual(
                res_veto.gate_decision.reason_code, REASON_REJECTED_COMPLIANCE_VIOLATION
            )
            self.assertIsNone(human_veto)
            self.assertFalse(veto_handler_called)
            self.assertNotEqual(res_veto.receipt.safety_plane_decision.veto_hash, ZERO_BYTES32_HEX)
        finally:
            anvil_proc.terminate()
            try:
                anvil_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                anvil_proc.kill()


if __name__ == "__main__":
    unittest.main()

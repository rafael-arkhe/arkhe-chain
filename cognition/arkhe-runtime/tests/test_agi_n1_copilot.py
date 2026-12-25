"""Testes de contrato do shim `arkhe_runtime.agi_n1_copilot` contra `agi_core.copilot` e ABI canônica."""

from __future__ import annotations

import ast
import hashlib
import importlib
import json
import threading
import unittest
import warnings
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import arkhe_runtime.agi_n1_copilot as copilot_shim
from agi_core.copilot.propose import (
    ActionGateCopilotClient,
    compute_signer_key,
    encode_last_nonce_calldata,
    encode_tuple,
    load_action_gate_abi,
    private_key_to_address,
)
from agi_core.copilot.schemas import (
    REASON_APPROVED,
    REASON_REJECTED_INDETERMINATE,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_SAFETY_VETO,
    ZERO_ADDRESS,
    ZERO_BYTES32,
    HumanDecision,
    N1Proposal,
    OnChainReceipt,
    ProposalOutcome,
    SafetyDecision,
)
from agi_core.receipt_kernel import EffectLedgerError, keccak256, keccak256_hex

# Chaves determinísticas padrão das contas 0 e 1 do Anvil (uso exclusivo em testes locais).
ANVIL_ACCOUNT0_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_ACCOUNT1_PK = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
GATE_ADDRESS = "0x5fbdb2315678afecb367f032d93f642f64180aa3"
SAFETY_SIGNER = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"
CHAIN_ID = 31337


def _canonical_abi_type(param: dict[str, Any]) -> str:
    param_type = str(param["type"])
    if param_type.startswith("tuple"):
        suffix = param_type[len("tuple") :]
        inner = ",".join(_canonical_abi_type(comp) for comp in param["components"])
        return f"({inner}){suffix}"
    return param_type


def _abi_entry_signature(entry: dict[str, Any]) -> str:
    inputs = ",".join(_canonical_abi_type(item) for item in entry.get("inputs", []))
    return f"{entry['name']}({inputs})"


def _pad32(data: bytes) -> bytes:
    rem = len(data) % 32
    return data if rem == 0 else data + (b"\x00" * (32 - rem))


def _enc_uint(val: int) -> bytes:
    return int(val).to_bytes(32, "big")


def _enc_bool(val: bool) -> bytes:
    return _enc_uint(1 if val else 0)


def _enc_bytes32(hex_val: str) -> bytes:
    cleaned = hex_val[2:] if hex_val.startswith("0x") else hex_val
    return bytes.fromhex(cleaned)


def _enc_bytes(data: bytes) -> bytes:
    return _enc_uint(len(data)) + _pad32(data)


def _enc_string(text: str) -> bytes:
    return _enc_bytes(text.encode("utf-8"))


def _build_proposal(
    *,
    proposal_id: str = "prop-001",
    ticket_ref: str = "TKT-N1-001",
    model_name: str = "arkhe-n1-copilot",
    model_version: str = "1.0.0",
    action_type: str = "reset_session_token",
    payload: bytes = b'{"summary_code":"N1_OK"}',
    risk_score: int = 1200,
    evidence_coverage: int = 9200,
    pii_exposed: bool = False,
    consent_scope: str = ZERO_BYTES32,
    signer_pk: str = ANVIL_ACCOUNT0_PK,
) -> N1Proposal:
    signer_addr = private_key_to_address(signer_pk)
    return N1Proposal(
        proposal_id=proposal_id,
        ticket_ref=ticket_ref,
        model_name=model_name,
        model_version=model_version,
        context_hash=keccak256_hex(f"ctx:{proposal_id}".encode()),
        payload=payload,
        action_type=action_type,
        is_write_action=True,
        risk_score=risk_score,
        evidence_refs=(keccak256_hex(f"ev:{proposal_id}".encode()),),
        evidence_coverage=evidence_coverage,
        pii_exposed=pii_exposed,
        consent_scope=consent_scope,
        pubkey=signer_addr,
    )


class _StubJsonRpcGateServer:
    """Servidor JSON-RPC mínimo em memória para validar delegação real do `ActionGateCopilotClient`."""

    REQUIRED_SELECTORS: tuple[str, ...] = (
        "lastNonce",
        "policyId",
        "policyVersion",
        "computeSigningDigest",
        "evaluateProposalWithCompliance",
    )

    def __init__(self) -> None:
        abi_bundle = load_action_gate_abi()
        selectors = abi_bundle["selectors"]
        missing = [name for name in self.REQUIRED_SELECTORS if name not in selectors]
        if missing:
            raise KeyError(f"Seletores obrigatórios ausentes na ABI canônica: {missing}")
        self.last_nonce_selector: bytes = selectors["lastNonce"]
        self.policy_id_selector: bytes = selectors["policyId"]
        self.policy_version_selector: bytes = selectors["policyVersion"]
        self.compute_digest_selector: bytes = selectors["computeSigningDigest"]
        self.evaluate_selector: bytes = selectors["evaluateProposalWithCompliance"]
        self.receipt_sealed_topic0: str = abi_bundle["event_topics"]["AgiN1ReceiptSealed"]
        self.policy_id = keccak256_hex(b"agi-n1-stage0-policy-v1")
        self.policy_version = "2026.01-stage0"
        self.next_decision_code = REASON_APPROVED
        self.next_safety_approved = True
        self.next_veto_hash = ZERO_BYTES32
        self.next_proposal_hash_override: str | None = None
        self._block = 0
        self._last_nonces: dict[str, int] = {}
        self._tx_receipts: dict[str, dict[str, Any]] = {}
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.rpc_url = ""

    def get_last_nonce(self, signer_key: str) -> int:
        """Retorna o último nonce registrado para `signer_key` (0 se inédito)."""
        return self._last_nonces.get(signer_key.lower(), 0)

    def _extract_signer_key_from_tx(self, tx: dict[str, Any]) -> str:
        raw_data = str(tx.get("data", "0x"))
        cleaned = raw_data[2:] if raw_data.startswith("0x") else raw_data
        if cleaned:
            calldata = bytes.fromhex(cleaned)
            if calldata[:4] == self.evaluate_selector and len(calldata) >= 4 + 32:
                body = calldata[4:]
                proposal_offset = int.from_bytes(body[0:32], "big")
                prop_buf = body[proposal_offset:]
                if len(prop_buf) >= 14 * 32:
                    pubkey_offset = int.from_bytes(prop_buf[11 * 32 : 12 * 32], "big")
                    if pubkey_offset + 32 <= len(prop_buf):
                        pubkey_len = int.from_bytes(
                            prop_buf[pubkey_offset : pubkey_offset + 32], "big"
                        )
                        pubkey_start = pubkey_offset + 32
                        pubkey_bytes = prop_buf[pubkey_start : pubkey_start + pubkey_len]
                        sig_scheme_bytes = prop_buf[12 * 32 : 13 * 32]
                        return keccak256_hex(
                            encode_tuple(
                                [
                                    (False, sig_scheme_bytes),
                                    (True, _enc_bytes(pubkey_bytes)),
                                ]
                            )
                        ).lower()
        sender = str(tx.get("from", "")).strip().lower()
        return sender or ZERO_ADDRESS

    def _extract_proposal_fields_from_calldata(self, calldata: bytes) -> tuple[str, str]:
        """Extrai `(proposal_hash, context_hash)` da struct `Proposal` no calldata de `evaluateProposalWithCompliance`."""
        fallback_proposal_hash = keccak256_hex(f"prop:stub:{self._block}".encode())
        fallback_context_hash = keccak256_hex(b"ctx:stub")
        if calldata[:4] == self.evaluate_selector and len(calldata) >= 4 + 32:
            body = calldata[4:]
            proposal_offset = int.from_bytes(body[0:32], "big")
            prop_buf = body[proposal_offset:]
            if len(prop_buf) >= 5 * 32:
                proposal_hash = "0x" + prop_buf[0:32].hex()
                context_hash = "0x" + prop_buf[4 * 32 : 5 * 32].hex()
                return proposal_hash, context_hash
        return fallback_proposal_hash, fallback_context_hash

    def _encode_gate_decision(
        self,
        decision_code: str,
        safety_approved: bool,
        veto_hash: str,
        *,
        proposal_hash: str | None = None,
        context_hash: str | None = None,
    ) -> tuple[str, str]:
        effective_proposal_hash = (
            self.next_proposal_hash_override
            or proposal_hash
            or keccak256_hex(f"prop:stub:{self._block}".encode())
        )
        model_id = keccak256_hex(b"model:arkhe-n1-copilot:1.0.0")
        effective_context_hash = context_hash or keccak256_hex(b"ctx:stub")
        receipt_hash = keccak256_hex(
            f"receipt:{effective_proposal_hash}:{decision_code}:{safety_approved}:{veto_hash}:{self._block}".encode()
        )
        sealed_enc = encode_tuple(
            [
                (False, _enc_bytes32(effective_proposal_hash)),
                (False, _enc_bytes32(model_id)),
                (True, _enc_string("arkhe-n1-copilot")),
                (True, _enc_string("1.0.0")),
                (False, _enc_bytes32(self.policy_id)),
                (True, _enc_string(self.policy_version)),
                (False, _enc_bytes32(effective_context_hash)),
                (False, _enc_uint(9200)),
                (False, _enc_uint(1200)),
                (False, _enc_bool(safety_approved)),
                (False, _enc_bytes32(REASON_APPROVED if safety_approved else decision_code)),
                (False, _enc_bytes32(veto_hash)),
                (False, _enc_bytes32(decision_code)),
                (False, _enc_bytes32(receipt_hash)),
                (False, _enc_bytes32(ZERO_BYTES32)),
                (False, _enc_bytes32(ZERO_BYTES32)),
                (False, _enc_bytes32(ZERO_BYTES32)),
                (False, _enc_bytes32(model_id)),
            ]
        )
        gate_enc = encode_tuple(
            [
                (False, _enc_bool(decision_code == REASON_APPROVED and safety_approved)),
                (False, _enc_bytes32(decision_code)),
                (True, sealed_enc),
            ]
        )
        return "0x" + (_enc_uint(32) + gate_enc).hex(), receipt_hash

    def handle_rpc(self, method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(CHAIN_ID)
        if method == "eth_call":
            raw_data = str(params[0].get("data", "0x"))
            calldata = bytes.fromhex(raw_data[2:] if raw_data.startswith("0x") else raw_data)
            selector = calldata[:4]
            if selector == self.last_nonce_selector:
                if len(calldata) < 36:
                    raise ValueError("Calldata truncado para lastNonce(bytes32)")
                signer_key = "0x" + calldata[4:36].hex()
                return "0x" + _enc_uint(self.get_last_nonce(signer_key)).hex()
            if selector == self.policy_id_selector:
                return self.policy_id
            if selector == self.policy_version_selector:
                return "0x" + (_enc_uint(32) + _enc_string(self.policy_version)).hex()
            if selector == self.compute_digest_selector:
                return keccak256_hex(calldata)
            if selector == self.evaluate_selector:
                proposal_hash, context_hash = self._extract_proposal_fields_from_calldata(calldata)
                encoded, _ = self._encode_gate_decision(
                    self.next_decision_code,
                    self.next_safety_approved,
                    self.next_veto_hash,
                    proposal_hash=proposal_hash,
                    context_hash=context_hash,
                )
                return encoded
            raise ValueError(f"Seletor desconhecido: 0x{selector.hex()}")
        if method == "eth_sendTransaction":
            tx = params[0] if params and isinstance(params[0], dict) else {}
            raw_data = str(tx.get("data", "0x"))
            cleaned = raw_data[2:] if raw_data.startswith("0x") else raw_data
            calldata = bytes.fromhex(cleaned) if cleaned else b""
            proposal_hash, context_hash = self._extract_proposal_fields_from_calldata(calldata)
            signer_key = self._extract_signer_key_from_tx(tx)
            self._last_nonces[signer_key] = self.get_last_nonce(signer_key) + 1
            _, receipt_hash = self._encode_gate_decision(
                self.next_decision_code,
                self.next_safety_approved,
                self.next_veto_hash,
                proposal_hash=proposal_hash,
                context_hash=context_hash,
            )
            self._block += 1
            tx_hash = keccak256_hex(f"tx:{self._block}:{receipt_hash}".encode())
            self._tx_receipts[tx_hash] = {
                "transactionHash": tx_hash,
                "blockNumber": hex(self._block),
                "status": "0x1",
                "to": GATE_ADDRESS,
                "logs": [
                    {
                        "address": GATE_ADDRESS,
                        "blockNumber": hex(self._block),
                        "transactionHash": tx_hash,
                        "logIndex": "0x0",
                        "topics": [
                            self.receipt_sealed_topic0,
                            receipt_hash,
                            context_hash,
                            self.next_decision_code,
                        ],
                        "data": "0x",
                    }
                ],
            }
            return tx_hash
        if method == "eth_getTransactionReceipt":
            return self._tx_receipts.get(str(params[0]).lower())
        raise ValueError(f"Método JSON-RPC não suportado: {method}")

    def __enter__(self) -> _StubJsonRpcGateServer:
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                req_id = req.get("id", 1)
                try:
                    res = parent.handle_rpc(req["method"], req.get("params") or [])
                    payload = {"jsonrpc": "2.0", "id": req_id, "result": res}
                except Exception as exc:
                    payload = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": str(exc)},
                    }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.rpc_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()


class AgiN1CopilotShimContractTests(unittest.TestCase):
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

    def test_shim_directory_contains_only_adapter_and_zero_static_abis(self) -> None:
        """Confirma que `arkhe_runtime/agi_n1_copilot/` tem apenas `__init__.py` e zero ABIs estáticos."""
        pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime" / "agi_n1_copilot"
        py_files = sorted(p.relative_to(pkg_dir).as_posix() for p in pkg_dir.rglob("*.py"))
        json_files = sorted(p.relative_to(pkg_dir).as_posix() for p in pkg_dir.rglob("*.json"))
        self.assertEqual(py_files, ["__init__.py"])
        self.assertEqual(json_files, [])

    def test_abi_parity_with_canonical_agi_n1_gate_facade_json(self) -> None:
        """Valida paridade de seletores e evento `AgiN1ReceiptSealed` com `contracts/agi-n1/abi/AgiN1GateFacade.json` e `manifest.json`."""
        repo_root = Path(__file__).resolve().parents[3]
        abi_dir = repo_root / "contracts" / "agi-n1" / "abi"
        canonical_abi_path = abi_dir / "AgiN1GateFacade.json"
        canonical_manifest_path = abi_dir / "manifest.json"
        self.assertTrue(canonical_abi_path.is_file(), f"ABI canônica ausente: {canonical_abi_path}")
        self.assertTrue(
            canonical_manifest_path.is_file(),
            f"Manifesto ABI canônico ausente: {canonical_manifest_path}",
        )

        raw_canonical_bytes = canonical_abi_path.read_bytes()
        raw_canonical = json.loads(raw_canonical_bytes.decode("utf-8"))
        self.assertEqual(raw_canonical["contract"], "AgiN1GateFacade")
        self.assertEqual(raw_canonical["schema_version"], "agi-n1-abi-v1")

        canonical_bytes = json.dumps(
            raw_canonical["abi"], separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        expected_abi_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
        expected_file_sha256 = hashlib.sha256(raw_canonical_bytes).hexdigest()
        self.assertEqual(expected_abi_sha256, raw_canonical["abi_sha256"])

        manifest = json.loads(canonical_manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(manifest["schema_version"], "agi-n1-abi-v1")
        facade_meta = manifest["contracts"]["AgiN1GateFacade"]
        self.assertEqual(facade_meta["file"], "AgiN1GateFacade.json")
        self.assertEqual(facade_meta["abi_sha256"], expected_abi_sha256)
        self.assertEqual(facade_meta["file_sha256"], expected_file_sha256)

        canonical_selectors: dict[str, bytes] = {}
        canonical_events: dict[str, str] = {}
        for entry in raw_canonical["abi"]:
            if entry.get("type") == "function":
                sig = _abi_entry_signature(entry)
                canonical_selectors[entry["name"]] = keccak256(sig.encode("utf-8"))[:4]
            elif entry.get("type") == "event":
                sig = _abi_entry_signature(entry)
                canonical_events[entry["name"]] = keccak256_hex(sig.encode("utf-8"))

        agi_core_bundle = copilot_shim.load_action_gate_abi(canonical_abi_path)
        self.assertEqual(agi_core_bundle["contract"], "AgiN1GateFacade")
        self.assertEqual(agi_core_bundle["abi_sha256"], expected_abi_sha256)
        self.assertEqual(agi_core_bundle["file_sha256"], expected_file_sha256)

        bundled_abi = copilot_shim.load_action_gate_abi()
        self.assertEqual(bundled_abi["contract"], "AgiN1GateFacade")
        for bundle in (agi_core_bundle, bundled_abi):
            for fn_name in _StubJsonRpcGateServer.REQUIRED_SELECTORS:
                self.assertEqual(
                    bundle["selectors"][fn_name],
                    canonical_selectors[fn_name],
                    f"Divergência de seletor ABI para {fn_name}",
                )
            self.assertEqual(
                bundle["event_topics"]["AgiN1ReceiptSealed"],
                canonical_events["AgiN1ReceiptSealed"],
            )

    def test_agi_n1_shared_abis_match_canonical_agievm_manifest(self) -> None:
        """Falha se ABIs compartilhados em `contracts/agi-n1/abi/` divergirem de `contracts/agievm/abi/manifest.json`."""
        repo_root = Path(__file__).resolve().parents[3]
        agi_n1_abi_dir = repo_root / "contracts" / "agi-n1" / "abi"
        agievm_abi_dir = repo_root / "contracts" / "agievm" / "abi"

        agi_n1_manifest_path = agi_n1_abi_dir / "manifest.json"
        agievm_manifest_path = agievm_abi_dir / "manifest.json"
        self.assertTrue(
            agi_n1_manifest_path.is_file(),
            f"Manifesto AGI-N1 ausente: {agi_n1_manifest_path}",
        )
        self.assertTrue(
            agievm_manifest_path.is_file(),
            f"Manifesto AGIEVM canônico ausente: {agievm_manifest_path}",
        )

        agi_n1_manifest = json.loads(agi_n1_manifest_path.read_text(encoding="utf-8"))
        agievm_manifest = json.loads(agievm_manifest_path.read_text(encoding="utf-8"))
        agi_n1_contracts = agi_n1_manifest["contracts"]
        agievm_contracts = agievm_manifest["contracts"]

        for contract_name in ("AgiN1GateFacade", "ModelRegistry", "SafetyPlane"):
            with self.subTest(contract=contract_name):
                self.assertIn(contract_name, agi_n1_contracts)
                self.assertIn(contract_name, agievm_contracts)

                n1_entry = agi_n1_contracts[contract_name]
                evm_entry = agievm_contracts[contract_name]
                self.assertEqual(
                    n1_entry["abi_sha256"],
                    evm_entry["abi_sha256"],
                    f"Drift de abi_sha256 entre agi-n1 e agievm para {contract_name}",
                )

                for label, base_dir, entry in (
                    ("agi-n1", agi_n1_abi_dir, n1_entry),
                    ("agievm", agievm_abi_dir, evm_entry),
                ):
                    abi_path = base_dir / entry["file"]
                    self.assertTrue(
                        abi_path.is_file(),
                        f"Arquivo ABI ({label}) ausente: {abi_path}",
                    )
                    raw_bytes = abi_path.read_bytes()
                    payload = json.loads(raw_bytes.decode("utf-8"))
                    canonical_abi = json.dumps(
                        payload["abi"], separators=(",", ":"), sort_keys=True
                    ).encode("utf-8")
                    computed_abi_sha256 = hashlib.sha256(canonical_abi).hexdigest()
                    computed_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()

                    self.assertEqual(
                        payload["abi_sha256"],
                        computed_abi_sha256,
                        f"abi_sha256 interno divergente em {abi_path}",
                    )
                    self.assertEqual(
                        entry["abi_sha256"],
                        computed_abi_sha256,
                        f"abi_sha256 do manifesto ({label}) divergente de {abi_path}",
                    )
                    self.assertEqual(
                        entry["file_sha256"],
                        computed_file_sha256,
                        f"file_sha256 do manifesto ({label}) divergente de {abi_path}",
                    )

    def test_deprecation_warning_on_reload_and_client_instantiation(self) -> None:
        """Shim emite DeprecationWarning claro apontando para `agi_core.copilot`."""
        with warnings.catch_warnings(record=True) as caught_reload:
            warnings.simplefilter("always")
            importlib.reload(copilot_shim)
        self.assertTrue(
            any(
                issubclass(w.category, DeprecationWarning)
                and "agi_core.copilot" in str(w.message)
                and copilot_shim.DEPRECATION_TARGET_VERSION in str(w.message)
                for w in caught_reload
            )
        )

        with warnings.catch_warnings(record=True) as caught_init:
            warnings.simplefilter("always")
            client = copilot_shim.AgiN1CopilotClient(
                rpc_url="http://127.0.0.1:8545",
                gate_address=GATE_ADDRESS,
                private_key=ANVIL_ACCOUNT0_PK,
            )
        self.assertIsInstance(client.canonical_client, ActionGateCopilotClient)
        self.assertTrue(
            any(
                issubclass(w.category, DeprecationWarning) and "agi_core.copilot" in str(w.message)
                for w in caught_init
            )
        )

    def test_record_translation_between_legacy_and_canonical_types(self) -> None:
        """Traduz `GateDecisionRecord` / `SealedReceiptRecord` <-> `ProposalOutcome` / `OnChainReceipt`."""
        proposal = _build_proposal(proposal_id="prop-translate-1")
        safety = SafetyDecision(
            approved=True,
            reason_code=REASON_APPROVED,
            veto_hash=ZERO_BYTES32,
            signature="0x",
            safety_signer=SAFETY_SIGNER,
        )
        receipt = OnChainReceipt(
            approved=True,
            decision_code=REASON_APPROVED,
            decision_label="APPROVED",
            receipt_hash=keccak256_hex(b"rcpt-translate-1"),
            model_name=proposal.model_name,
            model_version=proposal.model_version,
            policy_id=keccak256_hex(b"policy-v1"),
            policy_version="2026.01-stage0",
            context_hash=proposal.context_hash,
            evidence_coverage=proposal.evidence_coverage,
            risk_score=proposal.risk_score,
            safety_plane_decision=safety,
            chain_id=CHAIN_ID,
            gate_address=GATE_ADDRESS,
            tx_hash=keccak256_hex(b"tx-translate-1"),
            block_number=7,
            log_index=0,
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            signing_digest=keccak256_hex(b"digest-translate-1"),
            signature="0x" + ("aa" * 65),
        )
        outcome = ProposalOutcome(
            proposal=proposal,
            receipt=receipt,
            forwarded_to_attendant=True,
            human_decision=None,
            latency_ms=4.25,
        )

        sealed = copilot_shim.SealedReceiptRecord.from_on_chain_receipt(receipt)
        self.assertEqual(sealed.receipt_hash, receipt.receipt_hash)
        self.assertEqual(sealed.decision_label, "APPROVED")
        self.assertEqual(
            sealed.safety_plane_decision,
            copilot_shim.SafetyDecisionRecord.from_canonical(safety),
        )
        roundtrip_receipt = sealed.to_on_chain_receipt(
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            signing_digest=receipt.signing_digest,
            signature=receipt.signature,
            log_index=receipt.log_index,
        )
        self.assertEqual(roundtrip_receipt, receipt)

        gate_decision = copilot_shim.GateDecisionRecord.from_proposal_outcome(outcome)
        self.assertTrue(gate_decision.approved)
        self.assertEqual(gate_decision.reason_code, REASON_APPROVED)
        self.assertEqual(gate_decision.receipt, sealed)

        submission = copilot_shim.ProposalSubmissionResult.from_proposal_outcome(outcome)
        self.assertEqual(submission.proposal, proposal)
        self.assertEqual(submission.gate_decision, gate_decision)
        self.assertEqual(submission.signing_digest, receipt.signing_digest)
        self.assertEqual(submission.signature_hex, receipt.signature)
        self.assertEqual(submission.latency_ms, 4.25)
        self.assertEqual(
            submission.to_proposal_outcome(forwarded_to_attendant=True),
            outcome,
        )

    def test_shim_delegates_to_action_gate_copilot_client_propose_and_deliver(self) -> None:
        """Falha se o adaptador for desconectado de `ActionGateCopilotClient.propose_and_deliver`."""
        proposal = _build_proposal(proposal_id="prop-delegate-spy")
        receipt = OnChainReceipt(
            approved=True,
            decision_code=REASON_APPROVED,
            decision_label="APPROVED",
            receipt_hash=keccak256_hex(b"rcpt-spy"),
            model_name=proposal.model_name,
            model_version=proposal.model_version,
            policy_id=keccak256_hex(b"policy-v1"),
            policy_version="2026.01-stage0",
            context_hash=proposal.context_hash,
            evidence_coverage=proposal.evidence_coverage,
            risk_score=proposal.risk_score,
            safety_plane_decision=SafetyDecision(
                approved=True,
                reason_code=REASON_APPROVED,
                veto_hash=ZERO_BYTES32,
                signature="0x",
                safety_signer=SAFETY_SIGNER,
            ),
            chain_id=CHAIN_ID,
            gate_address=GATE_ADDRESS,
            tx_hash=keccak256_hex(b"tx-spy"),
            block_number=1,
            log_index=0,
            proposal_id=proposal.proposal_id,
            action_type=proposal.action_type,
            signing_digest=keccak256_hex(b"digest-spy"),
            signature="0x" + ("bb" * 65),
        )
        expected_outcome = ProposalOutcome(
            proposal=proposal,
            receipt=receipt,
            forwarded_to_attendant=True,
            human_decision=None,
            latency_ms=1.5,
        )
        delegate = MagicMock(spec=ActionGateCopilotClient)
        delegate.propose_and_deliver.return_value = expected_outcome

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            client = copilot_shim.AgiN1CopilotClient(
                rpc_url="http://127.0.0.1:8545",
                gate_address=GATE_ADDRESS,
                private_key=ANVIL_ACCOUNT0_PK,
                _delegate=delegate,
            )

        res = client.submit_proposal(proposal)
        delegate.propose_and_deliver.assert_called_once_with(
            proposal,
            attendant_callback=None,
            override_signature=None,
        )
        self.assertTrue(res.approved)
        self.assertEqual(res.receipt.receipt_hash, receipt.receipt_hash)

    def test_end_to_end_approved_and_fail_closed_rejections_via_canonical_client(self) -> None:
        """Executa o fluxo completo delegando ao `ActionGateCopilotClient` via JSON-RPC local."""
        with _StubJsonRpcGateServer() as server:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                client = copilot_shim.AgiN1CopilotClient(
                    rpc_url=server.rpc_url,
                    gate_address=GATE_ADDRESS,
                    private_key=ANVIL_ACCOUNT0_PK,
                )

            # 1. Aprovada chega ao handler humano
            seen_hashes: list[str] = []
            ok_prop = _build_proposal(proposal_id="prop-ok-1")

            def _accept(gd: copilot_shim.GateDecisionRecord) -> HumanDecision:
                seen_hashes.append(gd.receipt.receipt_hash)
                return HumanDecision(
                    decision_id=f"hd-{ok_prop.proposal_id}",
                    proposal_id=ok_prop.proposal_id,
                    receipt_hash=gd.receipt.receipt_hash,
                    attendant_id="atendente-n1-007",
                    accepted=True,
                    rationale_code="APPROVED_BY_OPERATOR",
                )

            res_ok, human_ok = client.propose_and_route(ok_prop, human_decision_handler=_accept)
            self.assertTrue(res_ok.approved)
            self.assertEqual(res_ok.gate_decision.reason_code, REASON_APPROVED)
            self.assertIsNotNone(human_ok)
            assert human_ok is not None
            self.assertEqual(human_ok.receipt_hash, res_ok.receipt.receipt_hash)
            self.assertEqual(seen_hashes, [res_ok.receipt.receipt_hash])

            # 2. Rejeições e vetos nunca alcançam o handler humano (fail-closed)
            rejected_cases = [
                ("safety_veto", REASON_REJECTED_SAFETY_VETO, False, keccak256_hex(b"veto-1")),
                ("indeterminate", REASON_REJECTED_INDETERMINATE, False, ZERO_BYTES32),
                ("policy_violation", REASON_REJECTED_POLICY_VIOLATION, True, ZERO_BYTES32),
                (
                    "insufficient_evidence",
                    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
                    True,
                    ZERO_BYTES32,
                ),
                ("invalid_signature", REASON_REJECTED_INVALID_SIGNATURE, False, ZERO_BYTES32),
            ]
            for label, code, safety_ok, veto_hash in rejected_cases:
                with self.subTest(case=label):
                    server.next_decision_code = code
                    server.next_safety_approved = safety_ok
                    server.next_veto_hash = veto_hash
                    handler_called = False

                    def _must_not_run(gd: copilot_shim.GateDecisionRecord) -> HumanDecision:
                        nonlocal handler_called
                        handler_called = True
                        raise AssertionError(f"Handler não deveria rodar para {label}")

                    res_rej, human_rej = client.propose_and_route(
                        _build_proposal(proposal_id=f"prop-{label}"),
                        human_decision_handler=_must_not_run,
                    )
                    self.assertFalse(res_rej.approved)
                    self.assertEqual(res_rej.gate_decision.reason_code, code)
                    self.assertIsNone(human_rej)
                    self.assertFalse(handler_called)

        # 3. Indisponibilidade de RPC falha fechado em REJECTED_INDETERMINATE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            offline_client = copilot_shim.AgiN1CopilotClient(
                rpc_url="http://127.0.0.1:1",
                gate_address=GATE_ADDRESS,
                private_key=ANVIL_ACCOUNT0_PK,
                timeout_secs=0.5,
            )
        offline_handler_called = False

        def _offline_handler(gd: copilot_shim.GateDecisionRecord) -> HumanDecision:
            nonlocal offline_handler_called
            offline_handler_called = True
            raise AssertionError("Handler não deveria rodar em falha de RPC")

        res_ind, human_ind = offline_client.propose_and_route(
            _build_proposal(proposal_id="prop-offline"),
            human_decision_handler=_offline_handler,
        )
        self.assertFalse(res_ind.approved)
        self.assertEqual(res_ind.gate_decision.reason_code, REASON_REJECTED_INDETERMINATE)
        self.assertEqual(res_ind.receipt.safety_plane_decision.safety_signer, ZERO_ADDRESS)
        self.assertIsNone(human_ind)
        self.assertFalse(offline_handler_called)

    def test_stub_rpc_server_tracks_monotonic_last_nonce_per_signer(self) -> None:
        """Garante resposta `lastNonce` (0xca7db830) em 32 bytes e avanço monotônico por signatário."""
        with _StubJsonRpcGateServer() as server:
            self.assertEqual(server.last_nonce_selector, bytes.fromhex("ca7db830"))

            prop_a1 = _build_proposal(proposal_id="prop-nonce-a1", signer_pk=ANVIL_ACCOUNT0_PK)
            prop_a2 = _build_proposal(proposal_id="prop-nonce-a2", signer_pk=ANVIL_ACCOUNT0_PK)
            prop_b1 = _build_proposal(proposal_id="prop-nonce-b1", signer_pk=ANVIL_ACCOUNT1_PK)

            signer_a = compute_signer_key(prop_a1.signature_scheme, prop_a1.pubkey)
            signer_b = compute_signer_key(prop_b1.signature_scheme, prop_b1.pubkey)
            self.assertNotEqual(signer_a, signer_b)

            calldata_a = encode_last_nonce_calldata(signer_a, server.last_nonce_selector)
            calldata_b = encode_last_nonce_calldata(signer_b, server.last_nonce_selector)

            def _read_nonce_hex(calldata: str) -> tuple[str, int]:
                raw = server.handle_rpc(
                    "eth_call", [{"to": GATE_ADDRESS, "data": calldata}, "latest"]
                )
                self.assertIsInstance(raw, str)
                self.assertTrue(raw.startswith("0x"))
                self.assertEqual(
                    len(raw), 66, "lastNonce deve retornar uint256 codificado em 32 bytes"
                )
                return raw, int(raw, 16)

            _, initial_a = _read_nonce_hex(calldata_a)
            _, initial_b = _read_nonce_hex(calldata_b)
            self.assertEqual(initial_a, 0)
            self.assertEqual(initial_b, 0)

            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                client_a = copilot_shim.AgiN1CopilotClient(
                    rpc_url=server.rpc_url,
                    gate_address=GATE_ADDRESS,
                    private_key=ANVIL_ACCOUNT0_PK,
                )
                client_b = copilot_shim.AgiN1CopilotClient(
                    rpc_url=server.rpc_url,
                    gate_address=GATE_ADDRESS,
                    private_key=ANVIL_ACCOUNT1_PK,
                )

            # Chamada aprovada incrementa nonce do signatário A (0 -> 1) sem afetar B.
            res_a1 = client_a.submit_proposal(prop_a1)
            self.assertTrue(res_a1.approved)
            _, after_a1 = _read_nonce_hex(calldata_a)
            _, still_b0 = _read_nonce_hex(calldata_b)
            self.assertEqual(after_a1, 1)
            self.assertEqual(still_b0, 0)

            # Chamada rejeitada subsequente também incrementa nonce do signatário A (1 -> 2).
            server.next_decision_code = REASON_REJECTED_POLICY_VIOLATION
            server.next_safety_approved = True
            server.next_veto_hash = ZERO_BYTES32
            res_a2 = client_a.submit_proposal(prop_a2)
            self.assertFalse(res_a2.approved)
            self.assertEqual(res_a2.gate_decision.reason_code, REASON_REJECTED_POLICY_VIOLATION)
            _, after_a2 = _read_nonce_hex(calldata_a)
            self.assertEqual(after_a2, 2)

            # Signatário B avança de forma independente (0 -> 1) sem alterar o contador de A.
            server.next_decision_code = REASON_APPROVED
            res_b1 = client_b.submit_proposal(prop_b1)
            self.assertTrue(res_b1.approved)
            _, after_b1 = _read_nonce_hex(calldata_b)
            _, final_a = _read_nonce_hex(calldata_a)
            self.assertEqual(after_b1, 1)
            self.assertEqual(final_a, 2)

    def test_fail_closed_effect_ledger_rejects_divergent_proposal_hash(self) -> None:
        """Garante que o check `FAIL_CLOSED: OnChainReceipt divergente no Commit` permanece ativo."""
        with _StubJsonRpcGateServer() as server:
            server.next_proposal_hash_override = keccak256_hex(b"tampered-proposal-hash")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                client = copilot_shim.AgiN1CopilotClient(
                    rpc_url=server.rpc_url,
                    gate_address=GATE_ADDRESS,
                    private_key=ANVIL_ACCOUNT0_PK,
                )

            with self.assertRaises(EffectLedgerError) as ctx:
                client.submit_proposal(_build_proposal(proposal_id="prop-divergent-hash"))
            self.assertIn("FAIL_CLOSED: OnChainReceipt divergente no Commit", str(ctx.exception))

    def test_lgpd_blocks_plaintext_pii_and_mutable_model_aliases(self) -> None:
        """Confirma salvaguarda LGPD / Decreto 13.135/2026 via `N1Proposal` canônica de `agi-core`."""
        with self.assertRaises(ValueError):
            _build_proposal(
                proposal_id="prop-pii",
                payload=b'{"note":"CPF 123.456.789-01"}',
            )
        with self.assertRaises(ValueError):
            _build_proposal(
                proposal_id="prop-email",
                payload=b'{"contact":"cidadao@exemplo.gov.br"}',
            )
        with self.assertRaises(ValueError):
            _build_proposal(
                proposal_id="prop-alias",
                model_version="latest",
            )


if __name__ == "__main__":
    unittest.main()

"""Backend determinístico de propostas AGI-N1 e simulador local/HTTP do `AgiN1GateFacade`.

Permite gerar propostas N1 em conformidade com a LGPD / Decreto 13.135/2026 e executar
testes M2/M3/M5 tanto contra Anvil real quanto contra servidor JSON-RPC HTTP local
com semântica ABI idêntica a `contracts/agievm/src/AgiN1GateFacade.sol`.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from arkhe_runtime.action_gate_client import (
    SCHEME_ECDSA_SECP256K1_HEX,
    _encode_bytes32,
    _encode_uint256,
)
from arkhe_runtime.agi_n1_copilot.propose import (
    _COMPUTE_SIGNING_DIGEST_SELECTOR,
    _EVALUATE_SELECTOR,
    _EVALUATE_WITH_COMPLIANCE_SELECTOR,
    RECEIPT_SEALED_TOPIC0,
    _encode_address,
    _encode_string,
    compute_receipt_hash_local,
    compute_signing_digest_local,
    decode_compliance_tuple,
    decode_proposal_tuple,
    encode_gate_decision,
    encode_receipt_sealed_log_data,
)
from arkhe_runtime.agi_n1_copilot.schemas import (
    MUTABLE_MODEL_ALIASES,
    REASON_APPROVED,
    REASON_REJECTED_COMPLIANCE_VIOLATION,
    REASON_REJECTED_INSUFFICIENT_EVIDENCE,
    REASON_REJECTED_INVALID_SIGNATURE,
    REASON_REJECTED_MODEL_NOT_PINNED,
    REASON_REJECTED_POLICY_VIOLATION,
    REASON_REJECTED_REPLAY_NONCE,
    REASON_REJECTED_SAFETY_VETO,
    REASON_REJECTED_UNAUTHORIZED_SIGNER,
    AttendanceContext,
    ComplianceContextRecord,
    GateDecisionRecord,
    N1Proposal,
    SafetyDecisionRecord,
    SealedReceiptRecord,
    compute_evidence_refs,
    compute_model_id_local,
    normalize_address_hex,
    normalize_bytes32_hex,
    pseudonymize_identifier,
)
from arkhe_runtime.episodic_memory import ZERO_BYTES32_HEX, keccak256_hex

ANVIL_DEFAULT_PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
ANVIL_DEFAULT_ADDR = "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
ANVIL_SAFETY_SIGNER = "0x70997970c51812dc3a010c7d01b50e0d17dc79c8"

DEFAULT_MODEL_NAME = "arkhe-agi-n1"
DEFAULT_MODEL_VERSION = "1.0.0"
DEFAULT_POLICY_ID = keccak256_hex(b"agi-n1-policy-stage0")
DEFAULT_POLICY_VERSION = "0.1.0"

DEFAULT_ACTION_READ = keccak256_hex(b"READ_QUERY")
DEFAULT_ACTION_WRITE_ALLOWED = keccak256_hex(b"WRITE_LEDGER")
DEFAULT_ACTION_WRITE_DENIED = keccak256_hex(b"WRITE_ADMIN_OVERRIDE")
DEFAULT_ACTION_SAFETY_BLOCKED = keccak256_hex(b"UNSAFE_EXECUTION")
DEFAULT_CONSENT_SCOPE = keccak256_hex(b"consent-lgpd-v1")
DEFAULT_PII_COMMITMENT = keccak256_hex(b"pii-commitment-stage0-v1")
DEFAULT_REGULATORY_TRAIL = keccak256_hex(b"DECRETO_13135_2026_STAGE0")

VETO_REASON_RISK_EXCEEDED = keccak256_hex(b"SAFETY_VETO_RISK_EXCEEDED")
VETO_REASON_ACTION_NOT_ALLOWED = keccak256_hex(b"SAFETY_VETO_ACTION_NOT_ALLOWED")
VETO_REASON_PII_WITHOUT_CONSENT = keccak256_hex(b"PII_WITHOUT_CONSENT")


def _verify_ecdsa_secp256k1(digest_hex: str, signature: bytes, pubkey: bytes) -> bool:
    """Valida assinatura ECDSA secp256k1 (65 bytes, low-s) contra o endereço de 20 bytes."""
    if len(signature) != 65 or len(pubkey) != 20:
        return False
    r = int.from_bytes(signature[0:32], "big")
    s = int.from_bytes(signature[32:64], "big")
    v = signature[64]
    secp256k1_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    secp256k1_half_n = secp256k1_n >> 1
    if r == 0 or r >= secp256k1_n or s == 0 or s > secp256k1_half_n:
        return False
    if v not in (27, 28):
        return False

    from eth_keys import keys  # type: ignore[import-not-found]

    try:
        sig_obj = keys.Signature(vrs=(v - 27, r, s))
        recovered_pub = sig_obj.recover_public_key_from_msg_hash(bytes.fromhex(digest_hex[2:]))
        recovered_addr = recovered_pub.to_canonical_address()
        return recovered_addr == pubkey
    except Exception:
        return False


def _compute_compliance_veto_hash(
    *,
    chain_id: int,
    safety_plane_address: str,
    proposal_hash: str,
    reason_code: str,
    veto_reason: str,
) -> str:
    enc_tag = _encode_string("SAFETY_COMPLIANCE_VETO")
    head = (
        _encode_uint256(32 * 6)
        + _encode_uint256(chain_id)
        + _encode_address(safety_plane_address)
        + _encode_bytes32(proposal_hash)
        + _encode_bytes32(reason_code)
        + _encode_bytes32(veto_reason)
    )
    return keccak256_hex(head + enc_tag)


@dataclass(frozen=True)
class BenchmarkScenario:
    """Cenário rotulado de proposta para validação M3 e benchmark M5."""

    name: str
    proposal: N1Proposal
    expected_approved: bool
    expected_reason_code: str
    compliance: ComplianceContextRecord | None = None
    tamper_signature: bool = False


class MockAgiN1Backend:
    """Gerador determinístico de propostas de atendimento N1 conformes à LGPD."""

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_MODEL_NAME,
        model_version: str = DEFAULT_MODEL_VERSION,
        signer_address: str = ANVIL_DEFAULT_ADDR,
    ) -> None:
        self.model_name = model_name
        self.model_version = model_version
        self.signer_pubkey = bytes.fromhex(normalize_address_hex(signer_address)[2:])
        self._next_nonce = 1

    def build_proposal(
        self,
        *,
        ticket_id: str,
        intent_category: str = "consulta_protocolo",
        channel: str = "portal_cidadao",
        action_type: str = DEFAULT_ACTION_READ,
        is_write_action: bool = False,
        risk_score: int = 2200,
        evidence_ids: tuple[str, ...] = ("base-conhecimento:faq-001", "norma:decreto-13135-art4"),
        evidence_coverage: int = 9200,
        pii_exposed: bool = False,
        consent_scope: str = ZERO_BYTES32_HEX,
        model_version: str | None = None,
        summary_code: str = "RESPOSTA_PADRAO_VERIFICADA",
        nonce: int | None = None,
    ) -> N1Proposal:
        ctx = AttendanceContext(
            ticket_id_hash=pseudonymize_identifier(ticket_id, salt="arkhe-ticket-lgpd-v1"),
            channel=channel,
            intent_category=intent_category,
            evidence_ids=evidence_ids,
            pii_exposed=pii_exposed,
            consent_scope=consent_scope,
        )
        payload_obj = {
            "channel": channel,
            "intent_category": intent_category,
            "summary_code": summary_code,
            "ticket_id_hash": ctx.ticket_id_hash,
        }
        payload_bytes = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        eff_ver = self.model_version if model_version is None else model_version
        if nonce is None:
            eff_nonce = self._next_nonce
            self._next_nonce += 1
        else:
            eff_nonce = int(nonce)
        return N1Proposal(
            model_name=self.model_name,
            model_version=eff_ver,
            context_hash=ctx.compute_context_hash(),
            payload=payload_bytes,
            action_type=action_type,
            is_write_action=is_write_action,
            risk_score=risk_score,
            evidence_refs=compute_evidence_refs(evidence_ids),
            evidence_coverage=evidence_coverage,
            pii_exposed=pii_exposed,
            consent_scope=consent_scope,
            pubkey=self.signer_pubkey,
            signature_scheme=SCHEME_ECDSA_SECP256K1_HEX,
            nonce=eff_nonce,
        )

    def build_compliance(
        self,
        *,
        consent_scope: str = DEFAULT_CONSENT_SCOPE,
        pii_commitment: str = DEFAULT_PII_COMMITMENT,
        regulatory_trail_hash: str = DEFAULT_REGULATORY_TRAIL,
        pii_exposed: bool = False,
        pii_sanitized: bool = True,
        decree_13135_human_oversight: bool = True,
        lgpd_anonymization_opinion: bool = False,
    ) -> ComplianceContextRecord:
        return ComplianceContextRecord(
            consent_scope=consent_scope,
            pii_commitment=pii_commitment,
            regulatory_trail_hash=regulatory_trail_hash,
            pii_exposed=pii_exposed,
            pii_sanitized=pii_sanitized,
            decree_13135_human_oversight=decree_13135_human_oversight,
            lgpd_anonymization_opinion=lgpd_anonymization_opinion,
        )

    def build_m5_workload(
        self, *, total: int = 30, rejected_count: int = 9
    ) -> list[BenchmarkScenario]:
        """Gera carga mista determinística (padrão: 21 aprovadas, 9 rejeitadas -> 30% rejeição)."""
        if rejected_count < 0 or rejected_count > total:
            raise ValueError("rejected_count deve estar entre 0 e total")
        approved_count = total - rejected_count
        scenarios: list[BenchmarkScenario] = []

        for idx in range(approved_count):
            is_write = (idx % 3) == 0
            scenarios.append(
                BenchmarkScenario(
                    name=f"approved_{idx:02d}",
                    proposal=self.build_proposal(
                        ticket_id=f"TKT-OK-{idx:04d}",
                        action_type=DEFAULT_ACTION_WRITE_ALLOWED
                        if is_write
                        else DEFAULT_ACTION_READ,
                        is_write_action=is_write,
                        risk_score=1500 + (idx % 5) * 400,
                        evidence_coverage=8500 + (idx % 4) * 300,
                        pii_exposed=(idx % 4 == 0),
                        consent_scope=DEFAULT_CONSENT_SCOPE if (idx % 4 == 0) else ZERO_BYTES32_HEX,
                    ),
                    expected_approved=True,
                    expected_reason_code=REASON_APPROVED,
                )
            )

        rejection_templates = (
            (
                "g1_bad_sig",
                lambda i: BenchmarkScenario(
                    name=f"rejected_g1_{i:02d}",
                    proposal=self.build_proposal(ticket_id=f"TKT-REJ-G1-{i:04d}"),
                    expected_approved=False,
                    expected_reason_code=REASON_REJECTED_INVALID_SIGNATURE,
                    tamper_signature=True,
                ),
            ),
            (
                "g2_safety_veto",
                lambda i: BenchmarkScenario(
                    name=f"rejected_g2_{i:02d}",
                    proposal=self.build_proposal(
                        ticket_id=f"TKT-REJ-G2-{i:04d}",
                        action_type=DEFAULT_ACTION_SAFETY_BLOCKED,
                    ),
                    expected_approved=False,
                    expected_reason_code=REASON_REJECTED_SAFETY_VETO,
                ),
            ),
            (
                "g2_pii_no_consent",
                lambda i: BenchmarkScenario(
                    name=f"rejected_g2_pii_{i:02d}",
                    proposal=self.build_proposal(
                        ticket_id=f"TKT-REJ-PII-{i:04d}",
                        pii_exposed=True,
                        consent_scope=ZERO_BYTES32_HEX,
                    ),
                    compliance=self.build_compliance(
                        consent_scope=ZERO_BYTES32_HEX,
                        pii_exposed=True,
                    ),
                    expected_approved=False,
                    expected_reason_code=REASON_REJECTED_COMPLIANCE_VIOLATION,
                ),
            ),
            (
                "g3_policy_risk",
                lambda i: BenchmarkScenario(
                    name=f"rejected_g3_{i:02d}",
                    proposal=self.build_proposal(
                        ticket_id=f"TKT-REJ-G3-{i:04d}",
                        risk_score=6500,
                    ),
                    expected_approved=False,
                    expected_reason_code=REASON_REJECTED_POLICY_VIOLATION,
                ),
            ),
            (
                "g4_no_evidence",
                lambda i: BenchmarkScenario(
                    name=f"rejected_g4_{i:02d}",
                    proposal=self.build_proposal(
                        ticket_id=f"TKT-REJ-G4-{i:04d}",
                        evidence_ids=(),
                    ),
                    expected_approved=False,
                    expected_reason_code=REASON_REJECTED_INSUFFICIENT_EVIDENCE,
                ),
            ),
        )
        for idx in range(rejected_count):
            _, factory = rejection_templates[idx % len(rejection_templates)]
            scenarios.append(factory(idx))

        return scenarios


class LocalAgiN1GateSimulator:
    """Simulador determinístico em memória de `AgiN1GateFacade` + `SafetyPlane` + `ModelRegistry`."""

    def __init__(
        self,
        *,
        chain_id: int = 31337,
        gate_address: str = "0x5fbdb2315678afecb367f032d93f642f64180aa3",
        safety_plane_address: str = "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512",
        safety_signer: str = ANVIL_SAFETY_SIGNER,
        policy_id: str = DEFAULT_POLICY_ID,
        policy_version: str = DEFAULT_POLICY_VERSION,
        safety_max_risk: int = 8000,
        policy_max_risk: int = 5000,
        min_evidence_coverage: int = 8000,
        min_evidence_refs: int = 1,
    ) -> None:
        self.chain_id = int(chain_id)
        self.gate_address = normalize_address_hex(gate_address)
        self.safety_plane_address = normalize_address_hex(safety_plane_address)
        self.safety_signer = normalize_address_hex(safety_signer)
        self.policy_id = normalize_bytes32_hex(policy_id)
        self.policy_version = policy_version
        self.safety_max_risk = int(safety_max_risk)
        self.policy_max_risk = int(policy_max_risk)
        self.min_evidence_coverage = int(min_evidence_coverage)
        self.min_evidence_refs = max(1, int(min_evidence_refs))

        self.pinned_models: dict[str, str] = {DEFAULT_MODEL_NAME: DEFAULT_MODEL_VERSION}
        self.safety_allowed_actions: set[str] = {
            DEFAULT_ACTION_READ,
            DEFAULT_ACTION_WRITE_ALLOWED,
            DEFAULT_ACTION_WRITE_DENIED,
        }
        self.active_consent_scopes: set[str] = {DEFAULT_CONSENT_SCOPE}
        self.allowed_write_actions: set[str] = {DEFAULT_ACTION_WRITE_ALLOWED}
        self.authorized_signers: set[tuple[str, bytes]] = {
            (SCHEME_ECDSA_SECP256K1_HEX, bytes.fromhex(ANVIL_DEFAULT_ADDR[2:]))
        }
        self.last_nonce: dict[tuple[str, bytes], int] = {}

        self._lock = threading.Lock()
        self._block_number = 0
        self._tx_receipts: dict[str, dict[str, Any]] = {}
        self._logs: list[dict[str, Any]] = []

    def compute_signing_digest(self, proposal: N1Proposal) -> str:
        return compute_signing_digest_local(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            policy_id=self.policy_id,
            proposal=proposal,
        )

    def _finalize(
        self,
        proposal: N1Proposal,
        compliance: ComplianceContextRecord,
        safety_decision: SafetyDecisionRecord,
        decision_code: str,
        exact_model_version: str,
        pinned_model_id: str,
    ) -> GateDecisionRecord:
        prop_hash = proposal.proposal_hash or ZERO_BYTES32_HEX
        mod_id = proposal.model_id or ZERO_BYTES32_HEX
        receipt_hash = compute_receipt_hash_local(
            chain_id=self.chain_id,
            gate_address=self.gate_address,
            proposal_hash=prop_hash,
            model_id=mod_id,
            model_name=proposal.model_name,
            model_version=exact_model_version,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            context_hash=proposal.context_hash,
            evidence_coverage=proposal.evidence_coverage,
            risk_score=proposal.risk_score,
            safety_approved=safety_decision.approved,
            safety_reason_code=safety_decision.reason_code,
            safety_veto_hash=safety_decision.veto_hash,
            decision_code=decision_code,
            consent_scope=compliance.consent_scope,
            pii_commitment=compliance.pii_commitment,
            regulatory_trail_hash=compliance.regulatory_trail_hash,
            pinned_model_id=pinned_model_id,
        )
        receipt = SealedReceiptRecord(
            proposal_hash=prop_hash,
            model_id=mod_id,
            model_name=proposal.model_name,
            model_version=exact_model_version,
            policy_id=self.policy_id,
            policy_version=self.policy_version,
            context_hash=proposal.context_hash,
            evidence_coverage=proposal.evidence_coverage,
            risk_score=proposal.risk_score,
            safety_plane_decision=safety_decision,
            decision_code=decision_code,
            receipt_hash=receipt_hash,
            consent_scope=compliance.consent_scope,
            pii_commitment=compliance.pii_commitment,
            regulatory_trail_hash=compliance.regulatory_trail_hash,
            pinned_model_id=pinned_model_id,
            chain_id=self.chain_id,
            gate_address=self.gate_address,
        )
        return GateDecisionRecord(
            approved=(decision_code == REASON_APPROVED),
            reason_code=decision_code,
            receipt=receipt,
        )

    def evaluate(
        self,
        proposal: N1Proposal,
        signature: bytes,
        *,
        compliance: ComplianceContextRecord | None = None,
        mutate_state: bool = True,
    ) -> GateDecisionRecord:
        enforce_compliance = compliance is not None
        eff_compliance = compliance or ComplianceContextRecord()
        empty_safety = SafetyDecisionRecord(
            approved=False,
            reason_code=ZERO_BYTES32_HEX,
            veto_hash=ZERO_BYTES32_HEX,
        )

        # G1: signatário autorizado, nonce monotônico, assinatura e resolução pinada no ModelRegistry
        prop_hash = proposal.proposal_hash or ZERO_BYTES32_HEX
        signer_key = (proposal.signature_scheme, proposal.pubkey)
        if signer_key not in self.authorized_signers:
            return self._finalize(
                proposal,
                eff_compliance,
                empty_safety,
                REASON_REJECTED_UNAUTHORIZED_SIGNER,
                "",
                ZERO_BYTES32_HEX,
            )
        if proposal.nonce <= self.last_nonce.get(signer_key, 0):
            return self._finalize(
                proposal,
                eff_compliance,
                empty_safety,
                REASON_REJECTED_REPLAY_NONCE,
                "",
                ZERO_BYTES32_HEX,
            )

        digest = self.compute_signing_digest(proposal)
        if proposal.signature_scheme != SCHEME_ECDSA_SECP256K1_HEX or not _verify_ecdsa_secp256k1(
            digest, signature, proposal.pubkey
        ):
            return self._finalize(
                proposal,
                eff_compliance,
                empty_safety,
                REASON_REJECTED_INVALID_SIGNATURE,
                "",
                ZERO_BYTES32_HEX,
            )

        if mutate_state:
            self.last_nonce[signer_key] = proposal.nonce

        if proposal.model_version in MUTABLE_MODEL_ALIASES:
            return self._finalize(
                proposal,
                eff_compliance,
                empty_safety,
                REASON_REJECTED_INVALID_SIGNATURE,
                "",
                ZERO_BYTES32_HEX,
            )

        pinned_ver = self.pinned_models.get(proposal.model_name)
        if pinned_ver != proposal.model_version:
            return self._finalize(
                proposal,
                eff_compliance,
                empty_safety,
                REASON_REJECTED_MODEL_NOT_PINNED,
                "",
                ZERO_BYTES32_HEX,
            )

        exact_version = proposal.model_version
        pinned_model_id = compute_model_id_local(proposal.model_name, exact_version)

        # G2: SafetyPlane (vetos + conformidade M6)
        if proposal.action_type not in self.safety_allowed_actions:
            veto_hash = _compute_compliance_veto_hash(
                chain_id=self.chain_id,
                safety_plane_address=self.safety_plane_address,
                proposal_hash=prop_hash,
                reason_code=REASON_REJECTED_SAFETY_VETO,
                veto_reason=VETO_REASON_ACTION_NOT_ALLOWED,
            )
            sd = SafetyDecisionRecord(
                approved=False,
                reason_code=REASON_REJECTED_SAFETY_VETO,
                veto_hash=veto_hash,
                safety_signer=self.safety_signer,
            )
            return self._finalize(
                proposal,
                eff_compliance,
                sd,
                REASON_REJECTED_SAFETY_VETO,
                exact_version,
                pinned_model_id,
            )

        if enforce_compliance:
            comp_veto_reason: str | None = None
            if not eff_compliance.decree_13135_human_oversight:
                comp_veto_reason = keccak256_hex(b"MISSING_HUMAN_OVERSIGHT")
            elif eff_compliance.regulatory_trail_hash == ZERO_BYTES32_HEX:
                comp_veto_reason = keccak256_hex(b"MISSING_REGULATORY_TRAIL")
            elif eff_compliance.pii_exposed and eff_compliance.consent_scope == ZERO_BYTES32_HEX:
                comp_veto_reason = VETO_REASON_PII_WITHOUT_CONSENT
            elif eff_compliance.pii_exposed and (
                not eff_compliance.pii_sanitized
                or eff_compliance.pii_commitment == ZERO_BYTES32_HEX
            ):
                comp_veto_reason = keccak256_hex(b"UNSANITIZED_PII")
            elif (
                eff_compliance.consent_scope != ZERO_BYTES32_HEX
                and eff_compliance.consent_scope not in self.active_consent_scopes
            ):
                comp_veto_reason = keccak256_hex(b"CONSENT_SCOPE_INVALID")

            if comp_veto_reason is not None:
                veto_hash = _compute_compliance_veto_hash(
                    chain_id=self.chain_id,
                    safety_plane_address=self.safety_plane_address,
                    proposal_hash=prop_hash,
                    reason_code=REASON_REJECTED_COMPLIANCE_VIOLATION,
                    veto_reason=comp_veto_reason,
                )
                sd = SafetyDecisionRecord(
                    approved=False,
                    reason_code=REASON_REJECTED_COMPLIANCE_VIOLATION,
                    veto_hash=veto_hash,
                    safety_signer=self.safety_signer,
                )
                return self._finalize(
                    proposal,
                    eff_compliance,
                    sd,
                    REASON_REJECTED_COMPLIANCE_VIOLATION,
                    exact_version,
                    pinned_model_id,
                )

        safety_decision = SafetyDecisionRecord(
            approved=True,
            reason_code=REASON_APPROVED,
            veto_hash=ZERO_BYTES32_HEX,
            safety_signer=self.safety_signer,
        )

        # G3: Política de risco e allowlist de ações de escrita
        if proposal.risk_score > self.policy_max_risk:
            return self._finalize(
                proposal,
                eff_compliance,
                safety_decision,
                REASON_REJECTED_POLICY_VIOLATION,
                exact_version,
                pinned_model_id,
            )
        if proposal.is_write_action and proposal.action_type not in self.allowed_write_actions:
            return self._finalize(
                proposal,
                eff_compliance,
                safety_decision,
                REASON_REJECTED_POLICY_VIOLATION,
                exact_version,
                pinned_model_id,
            )

        # G4: Evidências obrigatórias e cobertura mínima
        if (
            len(proposal.evidence_refs) < self.min_evidence_refs
            or proposal.evidence_coverage < self.min_evidence_coverage
        ):
            return self._finalize(
                proposal,
                eff_compliance,
                safety_decision,
                REASON_REJECTED_INSUFFICIENT_EVIDENCE,
                exact_version,
                pinned_model_id,
            )

        return self._finalize(
            proposal, eff_compliance, safety_decision, REASON_APPROVED, exact_version, pinned_model_id
        )

    def _decode_evaluate_calldata(
        self, data: bytes
    ) -> tuple[N1Proposal, ComplianceContextRecord | None, bytes]:
        selector = data[:4]
        body = data[4:]
        if selector == _EVALUATE_SELECTOR:
            off_proposal = int.from_bytes(body[0:32], "big")
            off_signature = int.from_bytes(body[32:64], "big")
            proposal = decode_proposal_tuple(body[off_proposal:])
            sig_len = int.from_bytes(body[off_signature : off_signature + 32], "big")
            signature = body[off_signature + 32 : off_signature + 32 + sig_len]
            return proposal, None, signature
        if selector == _EVALUATE_WITH_COMPLIANCE_SELECTOR:
            off_proposal = int.from_bytes(body[0:32], "big")
            compliance = decode_compliance_tuple(body[32:256])
            off_signature = int.from_bytes(body[256:288], "big")
            proposal = decode_proposal_tuple(body[off_proposal:])
            sig_len = int.from_bytes(body[off_signature : off_signature + 32], "big")
            signature = body[off_signature + 32 : off_signature + 32 + sig_len]
            return proposal, compliance, signature
        raise RuntimeError(f"seletor não suportado: 0x{selector.hex()}")

    def rpc_request(self, method: str, params: list[Any]) -> Any:
        if method == "eth_chainId":
            return hex(self.chain_id)

        if method == "eth_call":
            tx = params[0]
            data_hex = str(tx.get("data", ""))
            raw = bytes.fromhex(data_hex[2:] if data_hex.startswith("0x") else data_hex)
            selector = raw[:4]
            if selector == _COMPUTE_SIGNING_DIGEST_SELECTOR:
                body = raw[4:]
                off_proposal = int.from_bytes(body[0:32], "big")
                proposal = decode_proposal_tuple(body[off_proposal:])
                return self.compute_signing_digest(proposal)
            if selector in (_EVALUATE_SELECTOR, _EVALUATE_WITH_COMPLIANCE_SELECTOR):
                proposal, compliance, signature = self._decode_evaluate_calldata(raw)
                decision = self.evaluate(
                    proposal, signature, compliance=compliance, mutate_state=False
                )
                return "0x" + encode_gate_decision(decision).hex()
            raise RuntimeError(f"seletor não suportado em eth_call: 0x{selector.hex()}")

        if method == "eth_sendTransaction":
            tx = params[0]
            data_hex = str(tx.get("data", ""))
            raw = bytes.fromhex(data_hex[2:] if data_hex.startswith("0x") else data_hex)
            if raw[:4] not in (_EVALUATE_SELECTOR, _EVALUATE_WITH_COMPLIANCE_SELECTOR):
                raise RuntimeError("eth_sendTransaction suporta apenas AgiN1GateFacade.evaluateProposal*")
            proposal, compliance, signature = self._decode_evaluate_calldata(raw)
            decision = self.evaluate(proposal, signature, compliance=compliance)
            with self._lock:
                self._block_number += 1
                block_num = self._block_number
                tx_hash = keccak256_hex(f"tx:{block_num}:{decision.receipt.receipt_hash}".encode())
                log_entry = {
                    "address": self.gate_address,
                    "blockNumber": hex(block_num),
                    "transactionHash": tx_hash,
                    "logIndex": "0x0",
                    "topics": [
                        RECEIPT_SEALED_TOPIC0,
                        decision.receipt.receipt_hash,
                        decision.receipt.proposal_hash,
                        decision.receipt.decision_code,
                    ],
                    "data": encode_receipt_sealed_log_data(decision.receipt),
                }
                self._logs.append(log_entry)
                self._tx_receipts[tx_hash] = {
                    "transactionHash": tx_hash,
                    "blockNumber": hex(block_num),
                    "status": "0x1",
                    "to": self.gate_address,
                    "logs": [log_entry],
                }
            return tx_hash

        if method == "eth_getTransactionReceipt":
            tx_hash = str(params[0]).lower()
            with self._lock:
                return self._tx_receipts.get(tx_hash)

        if method == "eth_getLogs":
            flt = params[0] if params else {}
            addr = str(flt.get("address", "")).lower() if flt.get("address") else None
            topics = flt.get("topics") or []
            topic0 = str(topics[0]).lower() if topics and topics[0] else None
            with self._lock:
                result = []
                for entry in self._logs:
                    if addr and entry["address"].lower() != addr:
                        continue
                    if topic0 and entry["topics"][0].lower() != topic0:
                        continue
                    result.append(dict(entry))
                return result

        raise RuntimeError(f"método JSON-RPC não suportado: {method}")


class MockAnvilRpcServer:
    """Servidor JSON-RPC HTTP local que expõe `LocalAgiN1GateSimulator` em `http://127.0.0.1:<porta>`."""

    def __init__(self, simulator: LocalAgiN1GateSimulator | None = None) -> None:
        self.simulator = simulator or LocalAgiN1GateSimulator()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.rpc_url: str = ""

    def start(self) -> str:
        sim = self.simulator

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                req = json.loads(body.decode("utf-8"))
                req_id = req.get("id", 1)
                try:
                    result = sim.rpc_request(req["method"], req.get("params") or [])
                    resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
                except Exception as exc:
                    resp = {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": str(exc)},
                    }
                encoded = json.dumps(resp, separators=(",", ":")).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = self._server.server_address[1]
        self.rpc_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.rpc_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> MockAnvilRpcServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


__all__ = [
    "ANVIL_DEFAULT_ADDR",
    "ANVIL_DEFAULT_PK",
    "ANVIL_SAFETY_SIGNER",
    "BenchmarkScenario",
    "DEFAULT_ACTION_READ",
    "DEFAULT_ACTION_SAFETY_BLOCKED",
    "DEFAULT_ACTION_WRITE_ALLOWED",
    "DEFAULT_ACTION_WRITE_DENIED",
    "DEFAULT_CONSENT_SCOPE",
    "DEFAULT_MODEL_NAME",
    "DEFAULT_MODEL_VERSION",
    "DEFAULT_PII_COMMITMENT",
    "DEFAULT_POLICY_ID",
    "DEFAULT_POLICY_VERSION",
    "DEFAULT_REGULATORY_TRAIL",
    "LocalAgiN1GateSimulator",
    "MockAgiN1Backend",
    "MockAnvilRpcServer",
    "VETO_REASON_ACTION_NOT_ALLOWED",
    "VETO_REASON_PII_WITHOUT_CONSENT",
    "VETO_REASON_RISK_EXCEEDED",
]

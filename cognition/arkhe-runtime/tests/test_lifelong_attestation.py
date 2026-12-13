"""Testes da ponte de atestação Ed25519 entre LifelongProjector e ModelRegistry on-chain."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from arkhe_runtime.attestation_bridge import (
    ATTESTATION_DOMAIN_TAG,
    GateTransitionAttestation,
    SidecarEd25519Attester,
    compute_attestation_digest,
    keccak256,
    verify_attestation_signature,
)
from arkhe_runtime.gate import compute_weights_hash
from arkhe_runtime.lifelong import LifelongProjector
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@dataclass(frozen=True)
class _StubDecision:
    approved: bool
    status: str
    proof_hash: str
    model_hash_after: str | None


class _ControllableGate:
    """Stub determinístico de MetacognitiveGate para isolar o contrato de aprovação/rejeição."""

    def __init__(self, *, approve: bool, status: str | None = None):
        self.approve = approve
        self.status = status or (
            "AUTHORIZED_FOR_INTEGRATION" if approve else "REJECTED_DELTA_NORM_VIOLATION"
        )
        self.calls: list[Any] = []

    def evaluate_proposal(self, proposal: Any) -> _StubDecision:
        self.calls.append(proposal)
        model_hash_after = compute_weights_hash(proposal.weights_after) if self.approve else None
        proof_hash = keccak256(f"proof:{proposal.proposal_id}:{self.status}".encode()).hex()
        return _StubDecision(
            approved=self.approve,
            status=self.status,
            proof_hash=proof_hash,
            model_hash_after=model_hash_after,
        )


class _RecordingRegistryClient:
    """Registra submissões on-chain recebidas pelo adaptador de ModelRegistry."""

    def __init__(self) -> None:
        self.submitted: list[GateTransitionAttestation] = []

    def submit_transition(self, attestation: GateTransitionAttestation) -> dict[str, Any]:
        self.submitted.append(attestation)
        return {
            "submitted": True,
            "tx_hash": "0x" + keccak256(bytes.fromhex(attestation.signature_hex)).hex(),
            "model_id": attestation.model_hash_after,
        }


def test_keccak256_matches_ethereum_standard_vectors() -> None:
    """Garante paridade exata do Keccak-256 em Python puro com o padrão Ethereum/Solidity."""
    assert (
        keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        keccak256(b"APPROVED").hex()
        == "e321069d1ac41cdfb1421ffa231cd2dc5e3a334703a998a5f84566b6fbf3f7bd"
    )
    assert (
        keccak256(ATTESTATION_DOMAIN_TAG).hex()
        == keccak256(b"ARKHE:METACOGNITIVE_GATE:ATTESTATION:v1\x00").hex()
    )


def test_lifelong_projector_attests_and_submits_when_decision_approved() -> None:
    """Quando decision.approved é True, solicita atestação Ed25519 e submete ao ModelRegistry."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x42] * 32))
    attester = SidecarEd25519Attester(
        chain_id=421614,
        adapter_address="0x1111111111111111111111111111111111111111",
        registry_address="0x2222222222222222222222222222222222222222",
        private_key=sidecar_sk,
    )
    registry_client = _RecordingRegistryClient()
    gate = _ControllableGate(approve=True)
    model_addr = "0x3333333333333333333333333333333333333333"

    projector = LifelongProjector(
        seed=7,
        gate=gate,
        attestation_client=attester,
        registry_client=registry_client,
        model_address=model_addr,
    )
    expected_before = compute_weights_hash(projector._encoder_weights())

    result = projector.propose_and_apply(
        np.array([0.3, 0.4, 0.2, 0.5], dtype=float),
        proposal_id="ewc-approved-001",
        reward=0.75,
    )

    assert result["applied"] is True
    assert result["status"] == "AUTHORIZED_FOR_INTEGRATION"
    att = result["attestation"]
    assert isinstance(att, GateTransitionAttestation)
    assert att.proposal_id == "ewc-approved-001"
    assert att.model_hash_before == expected_before
    assert att.model_hash_after == result["model_hash_after"]
    assert att.model_address == model_addr
    assert att.proof_hash == result["proof_hash"]
    assert len(bytes.fromhex(att.signature_hex)) == 64
    assert verify_attestation_signature(att, expected_pubkey_hex=attester.pubkey_hex)

    # Verifica que o digest é determinístico e reproduzível.
    recomputed = compute_attestation_digest(
        chain_id=421614,
        adapter_address="0x1111111111111111111111111111111111111111",
        registry_address="0x2222222222222222222222222222222222222222",
        proposal_id="ewc-approved-001",
        model_hash_before=expected_before,
        model_hash_after=result["model_hash_after"],
        model_address=model_addr,
        proof_hash=result["proof_hash"],
    )
    assert att.attestation_digest_hex == "0x" + recomputed.hex()

    # Submissão on-chain registrada exatamente uma vez.
    assert len(registry_client.submitted) == 1
    assert registry_client.submitted[0] == att
    assert result["onchain_submission"]["submitted"] is True
    assert result["onchain_submission"]["model_id"] == result["model_hash_after"]


def test_lifelong_projector_never_attests_or_submits_when_decision_rejected() -> None:
    """Quando decision.approved é False, NÃO solicita atestação nem submete on-chain."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x24] * 32))
    attester = SidecarEd25519Attester(private_key=sidecar_sk)
    registry_client = _RecordingRegistryClient()
    gate = _ControllableGate(approve=False, status="REJECTED_CATASTROPHIC_FORGETTING_RISK")

    projector = LifelongProjector(
        seed=7,
        gate=gate,
        attestation_client=attester,
        registry_client=registry_client,
    )

    result = projector.propose_and_apply(
        np.array([0.8, 0.2, 0.1, 0.9], dtype=float),
        proposal_id="ewc-rejected-001",
        reward=0.25,
    )

    assert result["applied"] is False
    assert result["status"] == "REJECTED_CATASTROPHIC_FORGETTING_RISK"
    assert result["attestation"] is None
    assert result["onchain_submission"] is None
    assert len(registry_client.submitted) == 0


def test_lifelong_projector_skips_attestation_when_gate_disabled_or_head_only() -> None:
    """Sem decisão aprovada do MetacognitiveGate (gate desabilitado ou HEAD_ONLY), não submete."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x11] * 32))
    attester = SidecarEd25519Attester(private_key=sidecar_sk)
    registry_client = _RecordingRegistryClient()

    projector_disabled = LifelongProjector(
        seed=9,
        gate=_ControllableGate(approve=True),
        enforce_gate=False,
        attestation_client=attester,
        registry_client=registry_client,
    )
    res_disabled = projector_disabled.propose_and_apply(
        np.array([0.1, 0.2, 0.3, 0.4], dtype=float),
        proposal_id="disabled-001",
        reward=0.5,
    )
    assert res_disabled["applied"] is True
    assert res_disabled["attestation"] is None
    assert res_disabled["onchain_submission"] is None
    assert len(registry_client.submitted) == 0

    projector_head_only = LifelongProjector(
        seed=9,
        gate=_ControllableGate(approve=True),
        attestation_client=attester,
        registry_client=registry_client,
    )
    res_head = projector_head_only.propose_and_apply(
        np.array([0.1, 0.2, 0.3, 0.4], dtype=float),
        proposal_id="head-only-001",
        reward=0.5,
        update_encoder=False,
    )
    assert res_head["applied"] is False
    assert res_head["status"] == "HEAD_ONLY"
    assert res_head["attestation"] is None
    assert res_head["onchain_submission"] is None
    assert len(registry_client.submitted) == 0

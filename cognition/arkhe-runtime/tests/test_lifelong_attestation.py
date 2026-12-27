"""Testes da ponte de assinatura Ed25519 entre LifelongProjector e MetacognitiveGate.sol."""

from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
from dataclasses import dataclass
from typing import Any

import numpy as np
import pytest
from arkhe_runtime.attestation_bridge import (
    METACOGNITIVE_GATE_DOMAIN_TAG,
    GateTransitionAttestation,
    SidecarEd25519Attester,
    compute_proposal_digest,
    keccak256,
    verify_attestation_signature,
)
from arkhe_runtime.gate import compute_weights_hash
from arkhe_runtime.lifelong import (
    LifelongProjector,
    MetacognitiveGateSubmissionAdapter,
    quantize_fixed_point,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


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
    """Registra submissões on-chain recebidas para `MetacognitiveGate.evaluateAndRegister`."""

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
        keccak256(METACOGNITIVE_GATE_DOMAIN_TAG).hex()
        == keccak256(b"ARKHE_METACOGNITIVE_GATE_V1").hex()
    )


def test_lifelong_projector_attests_and_submits_canonical_metacognitive_proposal() -> None:
    """Quando decision.approved é True, assina `MetacognitiveGate.Proposal` canônico e submete."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x42] * 32))
    gate_addr = "0x1111111111111111111111111111111111111111"
    model_addr = "0x3333333333333333333333333333333333333333"

    attester = SidecarEd25519Attester(
        chain_id=421614,
        gate_address=gate_addr,
        private_key=sidecar_sk,
    )
    registry_client = _RecordingRegistryClient()
    gate = _ControllableGate(approve=True)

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
    assert att.delta_norm == quantize_fixed_point(result["delta_norm"])
    assert att.budget_ratio == quantize_fixed_point(result["budget_ratio"])
    assert att.forgetting_estimate == quantize_fixed_point(result["forgetting_estimate"])
    assert len(bytes.fromhex(att.signature_hex)) == 64
    assert verify_attestation_signature(att, expected_pubkey_hex=attester.pubkey_hex)

    # Verifica paridade exata de digest e calldata com MetacognitiveGateSubmissionAdapter.
    direct_adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=gate_addr,
        chain_id=421614,
        ed25519_private_key=sidecar_sk,
        transport=lambda _target, _calldata: {"status": "0x1"},
    )
    direct_proposal = direct_adapter.build_proposal(
        proposal_id="ewc-approved-001",
        new_model_id=result["model_hash_after"],
        new_model_address=model_addr,
        model_hash_before=expected_before,
        model_hash_after=result["model_hash_after"],
        delta_norm=result["delta_norm"],
        budget_ratio=result["budget_ratio"],
        forgetting_estimate=result["forgetting_estimate"],
        target_scope="lifelong_projector.encoder",
    )
    direct_signed = direct_adapter.sign_proposal(direct_proposal)

    recomputed = compute_proposal_digest(
        chain_id=421614,
        gate_address=gate_addr,
        proposal_id="ewc-approved-001",
        new_model_id=result["model_hash_after"],
        new_model_address=model_addr,
        model_hash_before=expected_before,
        model_hash_after=result["model_hash_after"],
        delta_norm=att.delta_norm,
        recomputed_delta_norm=att.recomputed_delta_norm,
        budget_ratio=att.budget_ratio,
        forgetting_estimate=att.forgetting_estimate,
        target_scope="lifelong_projector.encoder",
    )
    assert att.proposal_digest_hex == "0x" + recomputed.hex()
    assert att.proposal_digest_hex == "0x" + direct_signed.digest.hex()
    assert att.signature_hex == direct_signed.signature.hex()
    assert att.calldata_hex == "0x" + direct_signed.calldata.hex()

    # Submissão on-chain registrada exatamente uma vez.
    assert len(registry_client.submitted) == 1
    assert registry_client.submitted[0] == att
    assert result["onchain_submission"]["submitted"] is True
    assert result["onchain_submission"]["model_id"] == result["model_hash_after"]


def test_ipc_sidecar_attester_unifies_with_metacognitive_gate_submission_adapter() -> None:
    """Sidecar IPC assina o digest canônico de `MetacognitiveGate.Proposal` via SubmissionAdapter."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x55] * 32))
    sidecar_pk_hex = sidecar_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    gate_addr = "0x5FC8d32690cc91D4c39d9d3abcBD16989F875707"
    model_addr = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"
    received_frames: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        sock_path = os.path.join(tmpdir, "sidecar.sock")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(sock_path)
        server.listen(1)

        def _serve_once() -> None:
            conn, _ = server.accept()
            with conn:
                data = conn.recv(65536).decode("utf-8").strip()
                req = json.loads(data)
                received_frames.append(req)
                digest = bytes.fromhex(req["proposal_digest_hex"])
                sig_hex = sidecar_sk.sign(digest).hex()
                resp = (
                    json.dumps(
                        {
                            "status": "signed",
                            "signature_hex": sig_hex,
                            "signer_pubkey_hex": sidecar_pk_hex,
                        }
                    ).encode("utf-8")
                    + b"\n"
                )
                conn.sendall(resp)
            server.close()

        thread = threading.Thread(target=_serve_once, daemon=True)
        thread.start()

        # Modo IPC sem chave pública pinada (TOFU) deve falhar fechado na inicialização.
        with pytest.raises(ValueError, match="expected_pubkey_hex"):
            SidecarEd25519Attester(
                chain_id=421614,
                gate_address=gate_addr,
                socket_path=sock_path,
            )

        with pytest.raises(ValueError, match="expected_pubkey_hex"):
            SidecarEd25519Attester(
                chain_id=421614,
                gate_address=gate_addr,
                socket_path=sock_path,
                expected_pubkey_hex="not-hex",
            )

        # Adapter também rejeita signer sem chave pública pinada na inicialização.
        class _UnpinnedSigner:
            pubkey_hex: str | None = None

            def sign_proposal_digest(
                self, digest: bytes, *, proposal_payload: dict[str, Any]
            ) -> tuple[bytes, bytes]:
                return sidecar_sk.sign(digest), bytes.fromhex(sidecar_pk_hex)

        with pytest.raises(ValueError, match="pubkey_hex"):
            MetacognitiveGateSubmissionAdapter(
                gate_address=gate_addr,
                chain_id=421614,
                signer=_UnpinnedSigner(),  # type: ignore[arg-type]
            )

        # Adapter rejeita signer que retorna chave pública divergente da pinada.
        other_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x66] * 32))
        other_pk = other_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

        class _DivergentPubkeySigner:
            pubkey_hex: str = sidecar_pk_hex

            def sign_proposal_digest(
                self, digest: bytes, *, proposal_payload: dict[str, Any]
            ) -> tuple[bytes, bytes]:
                return other_sk.sign(digest), other_pk

        divergent_adapter = MetacognitiveGateSubmissionAdapter(
            gate_address=gate_addr,
            chain_id=421614,
            signer=_DivergentPubkeySigner(),  # type: ignore[arg-type]
        )
        divergent_proposal = divergent_adapter.build_proposal(
            proposal_id="divergent-pk-001",
            new_model_id="chatevm-stage2-ipc-v1",
            new_model_address=model_addr,
            model_hash_before="0x" + "11" * 32,
            model_hash_after="0x" + "22" * 32,
            delta_norm=0.05,
            budget_ratio=0.1,
            forgetting_estimate=0.01,
        )
        with pytest.raises(ValueError, match="diverge"):
            divergent_adapter.sign_proposal(divergent_proposal)

        ipc_signer = SidecarEd25519Attester(
            chain_id=421614,
            gate_address=gate_addr,
            socket_path=sock_path,
            expected_pubkey_hex=sidecar_pk_hex,
        )
        assert ipc_signer.pubkey_hex == sidecar_pk_hex
        submitted_calls: list[tuple[str, bytes]] = []
        adapter = MetacognitiveGateSubmissionAdapter(
            gate_address=gate_addr,
            chain_id=421614,
            signer=ipc_signer,
            transport=lambda target, calldata: (
                submitted_calls.append((target, calldata)) or {"ok": True}
            ),
        )
        assert adapter.pubkey.hex() == sidecar_pk_hex
        projector = LifelongProjector(
            seed=42,
            ewc_lambda=12.0,
            enforce_gate=False,
            onchain_adapter=adapter,
        )

        res = projector.propose_apply_and_submit(
            np.array([0.2, 0.4, 0.6, 0.8]),
            "ipc-step-0",
            new_model_id="chatevm-stage2-ipc-v1",
            new_model_address=model_addr,
            reward=0.5,
        )
        thread.join(timeout=5.0)

    assert len(received_frames) == 1
    assert received_frames[0]["type"] == "sign_metacognitive_proposal"
    assert res["onchain"] is not None
    submission = res["onchain"]["submission"]
    assert MetacognitiveGateSubmissionAdapter.verify_submission_signature(submission) is True
    assert submission.pubkey.hex() == sidecar_pk_hex
    assert len(submitted_calls) == 1
    assert submitted_calls[0][0] == gate_addr


def _run_ipc_sidecar_raw_response(
    raw_response: bytes,
    *,
    expected_pubkey_hex: str,
    digest: bytes | None = None,
) -> tuple[bytes, bytes]:
    gate_addr = "0x5FC8d32690cc91D4c39d9d3abcBD16989F875707"
    target_digest = digest if digest is not None else keccak256(b"ipc-hardening-test-digest")
    with tempfile.TemporaryDirectory() as tmpdir:
        sock_path = os.path.join(tmpdir, "sidecar.sock")
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(sock_path)
        server.listen(1)

        def _serve_once() -> None:
            conn, _ = server.accept()
            with conn:
                conn.recv(65536)
                try:
                    conn.sendall(raw_response)
                except BrokenPipeError:
                    pass
            server.close()

        thread = threading.Thread(target=_serve_once, daemon=True)
        thread.start()
        try:
            attester = SidecarEd25519Attester(
                chain_id=421614,
                gate_address=gate_addr,
                socket_path=sock_path,
                expected_pubkey_hex=expected_pubkey_hex,
            )
            return attester.sign_proposal_digest(
                target_digest,
                proposal_payload={"proposal_id": "0x" + "11" * 32},
            )
        finally:
            thread.join(timeout=5.0)


def test_ipc_sidecar_attester_fail_closed_on_divergent_pubkey_bad_sig_and_f01_violations() -> None:
    """Rejeita fail-closed pubkey divergente, assinatura inválida, resposta excedente e JSON não-F0.1."""
    from arkhe_runtime.attestation_bridge import MAX_IPC_RESPONSE_BYTES

    pinned_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x55] * 32))
    pinned_pk_hex = pinned_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    rogue_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x77] * 32))
    rogue_pk_hex = rogue_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    digest = keccak256(b"ipc-hardening-test-digest")

    # 1. Sidecar retorna chave pública divergente (mesmo com assinatura válida da chave atacante).
    rogue_sig_hex = rogue_sk.sign(digest).hex()
    rogue_resp = (
        json.dumps(
            {
                "status": "signed",
                "signature_hex": rogue_sig_hex,
                "signer_pubkey_hex": rogue_pk_hex,
            }
        ).encode("utf-8")
        + b"\n"
    )
    with pytest.raises(ValueError, match="diverge"):
        _run_ipc_sidecar_raw_response(rogue_resp, expected_pubkey_hex=pinned_pk_hex, digest=digest)

    # 2. Sidecar retorna chave pinada correta mas assinatura Ed25519 forjada/corrompida.
    valid_sig = bytearray(pinned_sk.sign(digest))
    valid_sig[0] ^= 0xFF
    bad_sig_resp = (
        json.dumps(
            {
                "status": "signed",
                "signature_hex": bytes(valid_sig).hex(),
                "signer_pubkey_hex": pinned_pk_hex,
            }
        ).encode("utf-8")
        + b"\n"
    )
    with pytest.raises(RuntimeError, match="falhou na verificação criptográfica"):
        _run_ipc_sidecar_raw_response(
            bad_sig_resp, expected_pubkey_hex=pinned_pk_hex, digest=digest
        )

    # 3. F0.1: chaves JSON duplicadas (key smuggling).
    valid_sig_hex = pinned_sk.sign(digest).hex()
    dup_key_resp = (
        f'{{"status":"signed","status":"signed","signature_hex":"{valid_sig_hex}","signer_pubkey_hex":"{pinned_pk_hex}"}}\n'
    ).encode()
    with pytest.raises(RuntimeError, match="duplicada"):
        _run_ipc_sidecar_raw_response(
            dup_key_resp, expected_pubkey_hex=pinned_pk_hex, digest=digest
        )

    # 4. F0.1: constante numérica não finita (NaN/Infinity).
    nan_resp = (
        f'{{"status":"signed","signature_hex":"{valid_sig_hex}","signer_pubkey_hex":"{pinned_pk_hex}","score":NaN}}\n'
    ).encode()
    with pytest.raises(RuntimeError, match="não finita"):
        _run_ipc_sidecar_raw_response(nan_resp, expected_pubkey_hex=pinned_pk_hex, digest=digest)

    # 5. F0.1: payload JSON não-objeto e campos não-string.
    with pytest.raises(RuntimeError, match="objeto JSON"):
        _run_ipc_sidecar_raw_response(
            b'["signed"]\n', expected_pubkey_hex=pinned_pk_hex, digest=digest
        )

    non_str_resp = (
        json.dumps(
            {
                "status": "signed",
                "signature_hex": 12345,
                "signer_pubkey_hex": pinned_pk_hex,
            }
        ).encode("utf-8")
        + b"\n"
    )
    with pytest.raises(RuntimeError, match="como strings"):
        _run_ipc_sidecar_raw_response(
            non_str_resp, expected_pubkey_hex=pinned_pk_hex, digest=digest
        )

    # 6. Resposta sem terminador de linha / vazia.
    unterminated_resp = json.dumps(
        {
            "status": "signed",
            "signature_hex": valid_sig_hex,
            "signer_pubkey_hex": pinned_pk_hex,
        }
    ).encode("utf-8")
    with pytest.raises(RuntimeError, match="sem terminador de linha"):
        _run_ipc_sidecar_raw_response(
            unterminated_resp, expected_pubkey_hex=pinned_pk_hex, digest=digest
        )

    # 7. Resposta acima do limite máximo de bytes (proteção contra DoS/OOM).
    oversized_resp = (
        b'{"status":"signed","pad":"' + (b"a" * (MAX_IPC_RESPONSE_BYTES + 64)) + b'"}\n'
    )
    with pytest.raises(RuntimeError, match="excedeu o limite máximo"):
        _run_ipc_sidecar_raw_response(
            oversized_resp, expected_pubkey_hex=pinned_pk_hex, digest=digest
        )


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


def _serve_single_ipc_frame(response_builder):
    """Executa um servidor Unix temporário que processa uma requisição IPC via `response_builder`."""
    from contextlib import contextmanager

    @contextmanager
    def _ctx():
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = os.path.join(tmpdir, "sidecar.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(sock_path)
            server.listen(1)

            def _serve() -> None:
                try:
                    conn, _ = server.accept()
                    with conn:
                        data = conn.recv(65536).decode("utf-8").strip()
                        req = json.loads(data)
                        raw_resp = response_builder(req)
                        try:
                            conn.sendall(raw_resp)
                        except OSError:
                            pass
                finally:
                    server.close()

            thread = threading.Thread(target=_serve, daemon=True)
            thread.start()
            try:
                yield sock_path
            finally:
                thread.join(timeout=5.0)

    return _ctx()


def _make_ipc_projector(
    sock_path: str,
    *,
    expected_pubkey_hex: str | None = None,
    max_response_bytes: int | None = None,
):
    gate_addr = "0x5FC8d32690cc91D4c39d9d3abcBD16989F875707"
    kwargs: dict[str, Any] = {
        "chain_id": 421614,
        "gate_address": gate_addr,
        "socket_path": sock_path,
        "expected_pubkey_hex": expected_pubkey_hex,
    }
    if max_response_bytes is not None:
        kwargs["max_response_bytes"] = max_response_bytes
    ipc_signer = SidecarEd25519Attester(**kwargs)
    submitted_calls: list[tuple[str, bytes]] = []
    adapter = MetacognitiveGateSubmissionAdapter(
        gate_address=gate_addr,
        chain_id=421614,
        signer=ipc_signer,
        transport=lambda target, calldata: (
            submitted_calls.append((target, calldata)) or {"ok": True}
        ),
    )
    projector = LifelongProjector(
        seed=42,
        ewc_lambda=12.0,
        enforce_gate=False,
        onchain_adapter=adapter,
    )
    return projector, submitted_calls


def test_lifelong_ipc_sidecar_rejects_forged_ed25519_signature() -> None:
    """Consumidor falha fechado se o sidecar devolver assinatura Ed25519 forjada."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x71] * 32))
    sidecar_pk_hex = sidecar_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    model_addr = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"

    def _forged_resp(req: dict[str, Any]) -> bytes:
        digest = bytes.fromhex(req["proposal_digest_hex"])
        sig = sidecar_sk.sign(digest)
        bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        return (
            json.dumps(
                {
                    "status": "signed",
                    "signature_hex": bad_sig.hex(),
                    "signer_pubkey_hex": sidecar_pk_hex,
                }
            ).encode("utf-8")
            + b"\n"
        )

    with _serve_single_ipc_frame(_forged_resp) as sock_path:
        projector, submitted_calls = _make_ipc_projector(
            sock_path, expected_pubkey_hex=sidecar_pk_hex
        )
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            projector.propose_apply_and_submit(
                np.array([0.2, 0.4, 0.6, 0.8]),
                "ipc-forged-0",
                new_model_id="chatevm-stage2-ipc-forged",
                new_model_address=model_addr,
                reward=0.5,
            )
    assert len(submitted_calls) == 0


def test_lifelong_ipc_sidecar_rejects_divergent_expected_pubkey() -> None:
    """Consumidor falha fechado se a chave pública do sidecar divergir da chave pinada."""
    pinned_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x72] * 32))
    rogue_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x73] * 32))
    pinned_pk_hex = pinned_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    rogue_pk_hex = rogue_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    model_addr = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"

    def _rogue_resp(req: dict[str, Any]) -> bytes:
        digest = bytes.fromhex(req["proposal_digest_hex"])
        return (
            json.dumps(
                {
                    "status": "signed",
                    "signature_hex": rogue_sk.sign(digest).hex(),
                    "signer_pubkey_hex": rogue_pk_hex,
                }
            ).encode("utf-8")
            + b"\n"
        )

    with _serve_single_ipc_frame(_rogue_resp) as sock_path:
        projector, submitted_calls = _make_ipc_projector(
            sock_path, expected_pubkey_hex=pinned_pk_hex
        )
        with pytest.raises(ValueError, match="FAIL_CLOSED"):
            projector.propose_apply_and_submit(
                np.array([0.2, 0.4, 0.6, 0.8]),
                "ipc-rogue-pk-0",
                new_model_id="chatevm-stage2-ipc-rogue",
                new_model_address=model_addr,
                reward=0.5,
            )
    assert len(submitted_calls) == 0


def test_lifelong_ipc_sidecar_rejects_duplicate_json_key_and_nan() -> None:
    """Consumidor rejeita chave duplicada (`rejected -> signed`) e `NaN` na resposta IPC."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x74] * 32))
    sidecar_pk_hex = sidecar_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    model_addr = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"

    def _dup_resp(req: dict[str, Any]) -> bytes:
        digest = bytes.fromhex(req["proposal_digest_hex"])
        sig_hex = sidecar_sk.sign(digest).hex()
        return (
            f'{{"status":"rejected","status":"signed","signature_hex":"{sig_hex}",'
            f'"signer_pubkey_hex":"{sidecar_pk_hex}"}}\n'
        ).encode()

    with _serve_single_ipc_frame(_dup_resp) as sock_path:
        projector, submitted_calls = _make_ipc_projector(
            sock_path, expected_pubkey_hex=sidecar_pk_hex
        )
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            projector.propose_apply_and_submit(
                np.array([0.2, 0.4, 0.6, 0.8]),
                "ipc-dup-0",
                new_model_id="chatevm-stage2-ipc-dup",
                new_model_address=model_addr,
                reward=0.5,
            )
    assert len(submitted_calls) == 0

    def _nan_resp(req: dict[str, Any]) -> bytes:
        digest = bytes.fromhex(req["proposal_digest_hex"])
        sig_hex = sidecar_sk.sign(digest).hex()
        return (
            f'{{"status":"signed","signature_hex":"{sig_hex}",'
            f'"signer_pubkey_hex":"{sidecar_pk_hex}","drift":NaN}}\n'
        ).encode()

    with _serve_single_ipc_frame(_nan_resp) as sock_path:
        projector, submitted_calls = _make_ipc_projector(
            sock_path, expected_pubkey_hex=sidecar_pk_hex
        )
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            projector.propose_apply_and_submit(
                np.array([0.2, 0.4, 0.6, 0.8]),
                "ipc-nan-0",
                new_model_id="chatevm-stage2-ipc-nan",
                new_model_address=model_addr,
                reward=0.5,
            )
    assert len(submitted_calls) == 0


def test_lifelong_ipc_sidecar_rejects_oversized_response() -> None:
    """Consumidor encerra imediatamente se resposta IPC exceder `max_response_bytes` sem `\\n`."""
    sidecar_sk = Ed25519PrivateKey.from_private_bytes(bytes([0x75] * 32))
    sidecar_pk_hex = sidecar_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    model_addr = "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9"

    def _oversized_resp(_req: dict[str, Any]) -> bytes:
        return b"X" * 512

    with _serve_single_ipc_frame(_oversized_resp) as sock_path:
        projector, submitted_calls = _make_ipc_projector(
            sock_path,
            expected_pubkey_hex=sidecar_pk_hex,
            max_response_bytes=128,
        )
        with pytest.raises(
            RuntimeError, match="FAIL_CLOSED: resposta IPC do sidecar excedeu o limite máximo"
        ):
            projector.propose_apply_and_submit(
                np.array([0.2, 0.4, 0.6, 0.8]),
                "ipc-oversized-0",
                new_model_id="chatevm-stage2-ipc-oversized",
                new_model_address=model_addr,
                reward=0.5,
            )
    assert len(submitted_calls) == 0

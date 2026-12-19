"""Testes consumer-failing do portão de ablação ACAL pré-registrado em `stylus_gate.py`."""

from __future__ import annotations

import struct
from dataclasses import replace

import numpy as np
import pytest
from arkhe_runtime.agievm_ablation_contract import (
    ABLATION_MMR_LEAF_DOMAIN,
    MIN_PAIRED_SEEDS,
    AblationContract,
    AblationGateRejectedError,
    AblationVerdict,
    SignedAblationVerdict,
    WormGraphCheckpointPayload,
)
from arkhe_runtime.episodic_memory import keccak256
from arkhe_runtime.stylus_gate import (
    ANCHOR_CHECKPOINT_SELECTOR,
    ANCHOR_CHECKPOINT_SIGNATURE,
    PreregisteredAblationGate,
    SelfModelAblationTarget,
    build_signed_stylus_transition,
    compute_ablation_profile_digest,
    compute_welch_t_test,
    compute_wormgraph_mmr_root,
    encode_anchor_checkpoint_calldata,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class _RecordingSigningKey:
    """Wrapper sobre `Ed25519PrivateKey` que contabiliza chamadas a `sign()`."""

    def __init__(self, seed_byte: int = 0x33) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(bytes([seed_byte] * 32))
        self.sign_calls: int = 0

    def public_key(self):
        return self._key.public_key()

    def sign(self, data: bytes) -> bytes:
        self.sign_calls += 1
        return self._key.sign(data)


class _NoopLesionTarget:
    """Controle negativo: `lesion()` não altera o comportamento nem o score do alvo."""

    def __init__(self, *, report_applied: bool) -> None:
        self._report_applied = report_applied

    def lesion(self) -> bool:
        return self._report_applied

    def run_trial(self, seed: int) -> tuple[float, bytes]:
        rng = np.random.default_rng(seed)
        score = float(rng.normal(loc=5000.0, scale=120.0))
        receipt = keccak256(ABLATION_MMR_LEAF_DOMAIN + struct.pack(">Qd", seed, score))
        return score, receipt


class _InMemoryWormGraphAnchorer:
    """Registrador de checkpoints enviados para `WormGraphReceiptAnchor.anchorCheckpoint`."""

    def __init__(self) -> None:
        self.checkpoints: list[WormGraphCheckpointPayload] = []
        self.calldatas: list[bytes] = []

    def anchor_checkpoint(self, checkpoint: WormGraphCheckpointPayload) -> str | None:
        self.checkpoints.append(checkpoint)
        calldata = encode_anchor_checkpoint_calldata(checkpoint)
        self.calldatas.append(calldata)
        return "0x" + keccak256(calldata).hex()


def test_ablation_gate_blocks_ed25519_proposal_signing_on_noop_lesion() -> None:
    """Controle negativo obrigatório: lesão no-op bloqueia assinatura Ed25519 em `stylus_gate.py`."""
    verdict_key = Ed25519PrivateKey.from_private_bytes(bytes([0x11] * 32))

    # Caso 1: gancho `lesion()` retorna explicitamente False (no-op honesto).
    # Caso 2: gancho `lesion()` mente retornando True, mas produz scores e MMR idênticos.
    for report_applied in (False, True):
        proposal_key = _RecordingSigningKey(seed_byte=0x22)
        anchorer = _InMemoryWormGraphAnchorer()
        gate = PreregisteredAblationGate(
            lambda applied=report_applied: _NoopLesionTarget(report_applied=applied),
            lesion_target="lesion_metacognition",
        )
        assert isinstance(gate, AblationContract)

        verdict = gate.evaluate_paired_ablation()
        assert verdict.seed_count >= MIN_PAIRED_SEEDS
        assert verdict.passed is False
        assert verdict.welch_p_value >= 0.05
        assert verdict.coupled_mmr_root == verdict.lesioned_mmr_root

        signed_verdict = gate.sign_verdict(verdict, verdict_key)
        with pytest.raises(AblationGateRejectedError):
            build_signed_stylus_transition(
                proposal_id="noop-lesion-proposal",
                model_id_after="model-v2-blocked",
                target_model_address="0x2222222222222222222222222222222222222222",
                target_scope="lifelong_projector.encoder",
                weights_before=[0.1, 0.2, 0.3, 0.4],
                weights_after=[0.11, 0.21, 0.31, 0.41],
                budget_ratio=0.1,
                forgetting_estimate=0.01,
                nonce=1,
                signing_key=proposal_key,  # type: ignore[arg-type]
                ablation_verdict=signed_verdict,
                wormgraph_anchorer=anchorer,
            )

        # Nenhuma assinatura Ed25519 nem ancoragem pode ocorrer após rejeição fail-closed.
        assert proposal_key.sign_calls == 0
        assert len(anchorer.checkpoints) == 0


def test_ablation_gate_rejects_insufficient_seeds_forged_signature_and_hypothesis_tau() -> None:
    """Rejeita fail-closed quando `n < 20`, assinatura do veredito é adulterada ou `τ == HIPÓTESE`."""
    verdict_key = Ed25519PrivateKey.from_private_bytes(bytes([0x41] * 32))
    proposal_key = Ed25519PrivateKey.from_private_bytes(bytes([0x42] * 32))

    # 1. Menos de 20 seeds pareadas -> rejeição fail-closed.
    short_gate = PreregisteredAblationGate(SelfModelAblationTarget)
    short_verdict = short_gate.evaluate_paired_ablation(seeds=range(1, 12))
    assert short_verdict.seed_count == 11
    assert short_verdict.passed is False
    short_signed = short_gate.sign_verdict(short_verdict, verdict_key)
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="short-seeds-proposal",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=1,
            signing_key=proposal_key,
            ablation_verdict=short_signed,
        )

    # 2. Status epistêmico `HIPÓTESE` não autoriza assinatura de promoção.
    hypothesis_gate = PreregisteredAblationGate(SelfModelAblationTarget, tau_status="HIPÓTESE")
    hypothesis_verdict = hypothesis_gate.evaluate_paired_ablation()
    assert hypothesis_verdict.passed is False
    assert hypothesis_verdict.tau_status == "HIPÓTESE"
    hypothesis_signed = hypothesis_gate.sign_verdict(hypothesis_verdict, verdict_key)
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="hypothesis-proposal",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=2,
            signing_key=proposal_key,
            ablation_verdict=hypothesis_signed,
        )

    # 3. Veredito válido com assinatura adulterada ou chave não autorizada -> bloqueado.
    valid_gate = PreregisteredAblationGate(SelfModelAblationTarget)
    valid_verdict = valid_gate.evaluate_paired_ablation()
    assert valid_verdict.passed is True
    valid_signed = valid_gate.sign_verdict(valid_verdict, verdict_key)
    tampered_sig = SignedAblationVerdict(
        verdict=valid_verdict,
        signer_pubkey=valid_signed.signer_pubkey,
        signature=bytes([valid_signed.signature[0] ^ 0xFF]) + valid_signed.signature[1:],
    )
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="tampered-sig-proposal",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=3,
            signing_key=proposal_key,
            ablation_verdict=tampered_sig,
        )

    other_pub = (
        Ed25519PrivateKey.from_private_bytes(bytes([0x99] * 32))
        .public_key()
        .public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="unauthorized-verdict-signer",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=4,
            signing_key=proposal_key,
            ablation_verdict=valid_signed,
            authorized_ablation_pubkeys=(other_pub,),
        )

    # 4. Adulteração de `profile_digest` sem recomputação -> bloqueado mesmo se re-assinado.
    spoofed_verdict = replace(valid_verdict, profile_digest=bytes([0xAB] * 32))
    spoofed_signed = valid_gate.sign_verdict(spoofed_verdict, verdict_key)
    with pytest.raises(AblationGateRejectedError):
        build_signed_stylus_transition(
            proposal_id="spoofed-profile-digest",
            model_id_after="model-v2",
            target_model_address="0x2222222222222222222222222222222222222222",
            target_scope="lifelong_projector.encoder",
            weights_before=[0.1, 0.2],
            weights_after=[0.11, 0.21],
            budget_ratio=0.1,
            forgetting_estimate=0.01,
            nonce=5,
            signing_key=proposal_key,
            ablation_verdict=spoofed_signed,
        )


def test_ablation_gate_approves_real_lesion_and_anchors_wormgraph_profile_digest() -> None:
    """Aprova lesão real (`n >= 20`, Welch `p < 0.05`, `τ=DERIVADO`) e ancora `profileDigest`."""
    verdict_key = Ed25519PrivateKey.from_private_bytes(bytes([0x51] * 32))
    verdict_pub = verdict_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    proposal_key = Ed25519PrivateKey.from_private_bytes(bytes([0x52] * 32))
    anchorer = _InMemoryWormGraphAnchorer()

    gate = PreregisteredAblationGate(SelfModelAblationTarget, min_seeds=20)
    verdict: AblationVerdict = gate.evaluate_paired_ablation()

    assert verdict.passed is True
    assert verdict.seed_count == 20
    assert verdict.welch_p_value < 0.05
    assert verdict.tau_status == "DERIVADO"
    assert verdict.coupled_mmr_root != verdict.lesioned_mmr_root
    expected_digest = compute_ablation_profile_digest(
        protocol_id=verdict.protocol_id,
        lesion_target=verdict.lesion_target,
        seed_count=verdict.seed_count,
        welch_p_value=verdict.welch_p_value,
        coupled_mmr_root=verdict.coupled_mmr_root,
        lesioned_mmr_root=verdict.lesioned_mmr_root,
        tau_status=verdict.tau_status,
    )
    assert verdict.profile_digest == expected_digest

    signed_verdict = gate.sign_verdict(verdict, verdict_key)
    payload = build_signed_stylus_transition(
        proposal_id="acal-approved-proposal",
        model_id_after="model-v3",
        target_model_address="0x2222222222222222222222222222222222222222",
        target_scope="lifelong_projector.encoder",
        weights_before=[0.1, 0.2, 0.3, 0.4],
        weights_after=[0.12, 0.22, 0.32, 0.42],
        budget_ratio=0.1,
        forgetting_estimate=0.01,
        nonce=7,
        signing_key=proposal_key,
        ablation_verdict=signed_verdict,
        authorized_ablation_pubkeys=(verdict_pub,),
        wormgraph_anchorer=anchorer,
    )

    assert len(payload.signature) == 64
    assert payload.ablation_profile_digest == verdict.profile_digest
    assert len(anchorer.checkpoints) == 1

    cp = anchorer.checkpoints[0]
    assert cp.leaf_count == 20
    assert cp.mmr_size == 38
    assert cp.checkpoint_mmr_root == verdict.coupled_mmr_root
    assert cp.profile_digest == verdict.profile_digest
    assert cp.covered_up_to == verdict.lesioned_mmr_root
    assert cp.action_gate_receipt_hash == payload.proposal_id

    calldata = anchorer.calldatas[0]
    assert calldata[:4] == ANCHOR_CHECKPOINT_SELECTOR
    assert calldata[:4] == keccak256(ANCHOR_CHECKPOINT_SIGNATURE.encode("utf-8"))[:4]
    # 4 bytes selector + 8 palavras ABI estáticas (256 bytes) = 260 bytes.
    assert len(calldata) == 260


def test_wormgraph_mmr_root_and_welch_t_test_parity() -> None:
    """Confirma paridade exata de MMR com `WormGraphReceiptAnchor._appendMmrLeaf` e Welch t-test."""
    leaf1 = keccak256(b"leaf-1")
    leaf2 = keccak256(b"leaf-2")
    leaf3 = keccak256(b"leaf-3")

    root1, size1 = compute_wormgraph_mmr_root([leaf1])
    assert root1 == leaf1
    assert size1 == 1

    root2, size2 = compute_wormgraph_mmr_root([leaf1, leaf2])
    expected_root2 = keccak256(leaf1 + leaf2)
    assert root2 == expected_root2
    assert size2 == 3

    root3, size3 = compute_wormgraph_mmr_root([leaf1, leaf2, leaf3])
    expected_root3 = keccak256(expected_root2 + leaf3)
    assert root3 == expected_root3
    assert size3 == 4

    # Welch t-test: amostras idênticas -> p = 1.0; amostras separadas -> p < 0.001.
    _, _, p_same = compute_welch_t_test([1.0, 2.0, 3.0, 4.0], [1.0, 2.0, 3.0, 4.0])
    assert p_same == pytest.approx(1.0, abs=1e-9)

    t_sep, df_sep, p_sep = compute_welch_t_test(
        [10.0 + (i % 3) * 0.1 for i in range(20)],
        [1.0 + (i % 3) * 0.1 for i in range(20)],
    )
    assert t_sep > 10.0
    assert df_sep > 10.0
    assert p_sep < 1e-6

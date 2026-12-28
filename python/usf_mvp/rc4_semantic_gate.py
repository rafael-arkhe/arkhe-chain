"""Contrato do verificador semântico, criptográfico e de fronteira de autoridade USF-CANON-1 RC4.

Importa exclusivamente de `usf_mvp.rc4_wire_codec` (zero ciclos e zero nós `ast.Assert`).
"""

from __future__ import annotations

from typing import Any

from .rc4_wire_codec import (
    Rc4NormativeProfile,
    StrictProtoWireCodec,
    UsfCanon1Rc4Projector,
)


class UsfRc4SemanticGateVerifier:
    """Validador semântico fail-closed para envelopes, quórum, CRL e predicado global `ALLOW`."""

    profile: Rc4NormativeProfile
    allow_provisional_enums: bool
    codec: StrictProtoWireCodec
    projector: UsfCanon1Rc4Projector

    def __init__(
        self, profile: Rc4NormativeProfile, *, allow_provisional_enums: bool = True
    ) -> None:
        raise NotImplementedError("implementação movida no Commit 2")

    def validate_message(
        self,
        message_name: str,
        data: dict[str, Any],
        *,
        quorum_k: int = 1,
        path: str = "$",
    ) -> None:
        raise NotImplementedError("implementação movida no Commit 2")

    def verify_execution_manifest_and_observation_binding(
        self, manifest: dict[str, Any], observation: dict[str, Any]
    ) -> None:
        raise NotImplementedError("implementação movida no Commit 2")

    def verify_checkpoint_freshness_binding(
        self, checkpoint: dict[str, Any], receipt: dict[str, Any]
    ) -> None:
        raise NotImplementedError("implementação movida no Commit 2")

    def verify_envelope_signatures(
        self,
        message_name: str,
        data: dict[str, Any],
        trust_store: dict[str, Any],
        *,
        required_role: str,
        trusted_time_ms: int,
        quorum_k: int = 1,
        allow_test_corpus_keys: bool = False,
        signature_field: str = "signatures",
    ) -> list[str]:
        raise NotImplementedError("implementação movida no Commit 2")

    def evaluate_authoritative_gate(
        self,
        gate_input: dict[str, Any],
        policy_decision: dict[str, Any],
        verified_subcontrols: list[dict[str, Any]],
        *,
        trust_valid: bool,
        evidence_valid: bool,
        trusted_time_ms: int,
    ) -> dict[str, str | bool]:
        raise NotImplementedError("implementação movida no Commit 2")

    def verify_graph_dag_acyclicity(
        self,
        proof: dict[str, Any],
        *,
        acyclic_relations: set[str] | None = None,
    ) -> list[str]:
        raise NotImplementedError("implementação movida no Commit 2")

    def evaluate_luks_attestation(
        self,
        attestation: dict[str, Any],
        *,
        required_subcontrols: set[str],
        verified_evidence_ids: set[str],
        authorized_alternative_unlock_paths: set[str] | None = None,
    ) -> str:
        raise NotImplementedError("implementação movida no Commit 2")


__all__ = ["UsfRc4SemanticGateVerifier"]

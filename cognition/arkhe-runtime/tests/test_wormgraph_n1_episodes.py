"""Testes unitários do cliente WormGraph N1 para episódios `HumanDecision` e conformidade M6."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_WORMGRAPH_CLIENT_PATH = (
    Path(__file__).resolve().parents[1] / "arkhe_runtime" / "wormgraph_client.py"
)
_SPEC = importlib.util.spec_from_file_location("wormgraph_client_n1", _WORMGRAPH_CLIENT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_MODULE = importlib.util.module_from_spec(_SPEC)
sys.modules["wormgraph_client_n1"] = _MODULE
_SPEC.loader.exec_module(_MODULE)
AnchoredEpisode = _MODULE.AnchoredEpisode
InMemoryWormGraphClient = _MODULE.InMemoryWormGraphClient


def _valid_human_decision(
    *,
    record_hash: str = "0x" + "11" * 32,
    consent_scope: str | None = "consent-lgpd-atendimento-v1",
    pinned_model_version: str | None = "1.1.0",
    finalized_onchain: bool = True,
    attendant_id: str | None = "attendant-001",
) -> AnchoredEpisode:
    return AnchoredEpisode(
        record_hash=record_hash,
        kind="HumanDecision",
        goal="atendimento-suporte",
        anchor_state="APPROVED",
        action="DRAFT_ASSIST",
        outcome="APPROVED_BY_HUMAN",
        causal_parents=("0x" + "aa" * 32,),
        mmr_leaf_count=2,
        mmr_root="0x" + "22" * 32,
        action_gate_receipt_hash="0x" + "33" * 32,
        evm_tx_hash="0x" + "44" * 32,
        evm_block_number=1024,
        finalized_onchain=finalized_onchain,
        consent_scope=consent_scope,
        pinned_model_version=pinned_model_version,
        pii_commitment="0x" + "55" * 32,
        regulatory_trail_hash="0x" + "66" * 32,
        human_decision_kind="APPROVED_BY_HUMAN",
        attendant_id=attendant_id,
        handle_time_ms=48_000,
    )


def test_query_human_decisions_returns_only_valid_finalized_n1_episodes() -> None:
    valid = _valid_human_decision()
    missing_consent = _valid_human_decision(
        record_hash="0x" + "12" * 32,
        consent_scope=None,
    )
    missing_pin = _valid_human_decision(
        record_hash="0x" + "13" * 32,
        pinned_model_version=None,
    )
    not_finalized = _valid_human_decision(
        record_hash="0x" + "14" * 32,
        finalized_onchain=False,
    )
    generic_receipt = AnchoredEpisode(
        record_hash="0x" + "15" * 32,
        kind="ActionGateReceipt",
        mmr_root="0x" + "22" * 32,
        evm_tx_hash="0x" + "44" * 32,
        finalized_onchain=True,
    )

    client = InMemoryWormGraphClient(
        [valid, missing_consent, missing_pin, not_finalized, generic_receipt]
    )

    decisions = client.query_human_decisions(
        consent_scope="consent-lgpd-atendimento-v1",
        pinned_model_version="1.1.0",
    )

    assert len(decisions) == 1
    assert decisions[0].record_hash == valid.record_hash
    assert decisions[0].is_valid_n1_human_decision is True
    assert decisions[0].handle_time_ms == 48_000


def test_anchored_episode_from_dict_preserves_n1_compliance_fields() -> None:
    payload = {
        "record_hash": "0x" + "77" * 32,
        "kind": "HumanDecision",
        "mmr_root": "0x" + "88" * 32,
        "action_gate_receipt_hash": "0x" + "99" * 32,
        "evm_tx_hash": "0x" + "aa" * 32,
        "evm_block_number": 42,
        "finalized_onchain": True,
        "consent_scope": "consent-lgpd-v2",
        "pinned_model_version": "1.2.0",
        "pii_commitment": "0x" + "bb" * 32,
        "regulatory_trail_hash": "0x" + "cc" * 32,
        "human_decision_kind": "EDITED_BY_HUMAN",
        "attendant_id": "attendant-senior-02",
        "handle_time_ms": 51_200,
    }
    ep = AnchoredEpisode.from_dict(payload)
    assert ep.is_valid_n1_human_decision is True
    assert ep.consent_scope == "consent-lgpd-v2"
    assert ep.pinned_model_version == "1.2.0"
    assert ep.human_decision_kind == "EDITED_BY_HUMAN"
    assert ep.attendant_id == "attendant-senior-02"
    assert ep.handle_time_ms == 51_200


@pytest.mark.parametrize(
    "missing_field",
    ["consent_scope", "pinned_model_version", "attendant_id"],
)
def test_human_decision_fail_closed_when_required_n1_field_missing(missing_field: str) -> None:
    kwargs = {missing_field: None}
    ep = _valid_human_decision(**kwargs)
    assert ep.is_valid_n1_human_decision is False


@pytest.mark.parametrize(
    "bad_hex64",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0x" + "aa" + (" " * 60) + "bb",
    ],
)
def test_wormgraph_normalize_bytes32_rejects_internal_whitespace(bad_hex64: str) -> None:
    """_normalize_bytes32 não deve aceitar hex com whitespace interno como bytes32 bruto."""
    from arkhe_runtime.episodic_memory import keccak256_hex
    from arkhe_runtime.f01_jcs_core import is_strict_hex
    from arkhe_runtime.wormgraph_client import _normalize_bytes32

    normalized = _normalize_bytes32(bad_hex64)
    assert normalized == keccak256_hex(bad_hex64.encode("utf-8"))
    assert is_strict_hex(normalized, expected_len=64, allow_0x_prefix=True)


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "aa\t" + ("0" * 60) + "bb",
        "0x" + "aa" + (" " * 60) + "bb",
        "0x" + "aa\t" + ("0" * 60) + "bb",
    ],
)
def test_wormgraph_normalize_bytes32_does_not_fast_path_whitespace_hex(bad_hex: str) -> None:
    """Fail-closed: _normalize_bytes32 só aceita fast-path '0x' + raw quando raw é hex estrito."""
    from arkhe_runtime.episodic_memory import keccak256_hex
    from arkhe_runtime.f01_jcs_core import is_strict_hex
    from arkhe_runtime.wormgraph_client import _normalize_bytes32

    assert _normalize_bytes32("a" * 64) == "0x" + ("a" * 64)
    assert _normalize_bytes32("0x" + ("b" * 64)) == "0x" + ("b" * 64)

    normalized = _normalize_bytes32(bad_hex)
    assert normalized == keccak256_hex(bad_hex.encode("utf-8"))
    assert is_strict_hex(normalized, expected_len=64, allow_0x_prefix=True)


@pytest.mark.parametrize(
    "bad_float",
    [float("nan"), float("inf"), float("-inf")],
)
def test_local_action_gate_rejects_non_finite_floats_before_hashing_f01(
    bad_float: float,
) -> None:
    """Regressão F0.1 / V-01/V-06: payload pré-hashing deve rejeitar NaN/Infinity fail-closed."""
    from arkhe_runtime.wormgraph_client import LocalActionGateClient

    client = LocalActionGateClient(seam_s7_enabled=True)
    with pytest.raises(ValueError, match="Out of range float values|JSON"):
        client.execute_action(
            goal="audit-f01",
            anchor_state="READY",
            action="EMIT_RECEIPT",
            telemetry={},
            step_index=bad_float,  # type: ignore[arg-type]
            causal_parents=(),
        )

    assert client.history == []

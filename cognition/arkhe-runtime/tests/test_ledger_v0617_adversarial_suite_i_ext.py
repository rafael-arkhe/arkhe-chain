#!/usr/bin/env python3
"""Suíte adversarial experimental real do Checklist I — Lote 2 (`T-061..T-115` complementares).

Implementa em disco real e sem `unittest.mock` os **46 cenários restantes** dos domínios:
  - `ANCHOR_ANTI_ROLLBACK_WITNESS` (+11 → 15/15)
  - `QUARANTINE_RECOVERY_JOURNALS` (+17 → 20/20)
  - `NCA001_ATTESTATION_MANIFEST_GATES` (+18 → 20/20)

Combinados aos 69 cenários de `test_ledger_v0617_adversarial_suite_i.py`, elevam a
cobertura real do Checklist `I` para **115/115 (`100,0%`)** com despacho `O(1)` por
`test_id` (`dict[str, Callable]`) e agregação `O(N)` em `evaluate_adversarial_coverage()`.
"""

from __future__ import annotations

import ast
import copy
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.ledger_v0616.adversarial_catalog import (
    ADVERSARIAL_CATALOG,
    ADVERSARIAL_CATALOG_IDS,
    ADVERSARIAL_CATALOG_TOTAL_CASES,
    PRIORITY_SUITE_I_IDS,
    SUITE_I_CORE_BATCH_IDS,
    SUITE_I_EXT_BATCH_IDS,
    SUITE_I_IMPLEMENTED_IDS,
    AdversarialExecutionResult,
    AdversarialTestState,
    evaluate_adversarial_coverage,
    get_adversarial_test_case,
    validate_scenario_dispatch_table,
)
from arkhe_runtime.ledger_v0616.contracts import (
    APPROVAL_OP_SCHEMA,
    H173_H184_CHECK_IDS,
    MANIFEST_SCHEMA,
    NCA001_GATE_IDS,
    NCA_001_CONTROLLED_PROFILE,
    POLICY_VERSION,
    RECOVERY_OP_SCHEMA,
    TX_INTENT_SCHEMA,
    AdjudicationError,
    EpistemicPromotionStatus,
    FaultInjectedError,
    FaultRecoveryStatus,
    IntegrityError,
    NCA001GateStatus,
    NCA001SignedGateReport,
    SignedPlatformAttestation,
    V0617ManifestFailureReason,
    classify_quarantined_superseded_variant_v0617,
    validate_approval_op_v0617,
    validate_recovery_op_v0617,
    validate_tx_intent_v0617,
)
from arkhe_runtime.ledger_v0616.crypto_and_locks_v0616 import (
    canonical_bytes,
    sha256_file,
    strict_json_loads,
    write_append_fsync,
    write_atomic_replace,
)
from arkhe_runtime.ledger_v0616.homologation import (
    ALL_GATE_IDS,
    ChecklistItemState,
    EvidenceRecord,
    G12ApprovalRecord,
    GateId,
    GateVerdict,
    HomologationMatrixReport,
    PlatformDurabilityEvidence,
    ReleaseReadinessStatus,
    evaluate_homologation_matrix,
)
from arkhe_runtime.ledger_v0616.ledger_v0616 import (
    V0617_SEGMENT_CHAIN_MISMATCH,
    V0617_SEGMENT_ROLLBACK,
    AnchorAuthorityService,
    LedgerV0616,
    activate_reserved_ledger,
    archived_segment_path,
    quarantine_and_recover_segment,
    register_new_ledger,
    reserve_new_ledger,
    validate_anchor_entry_v0616,
    validate_manifest_v0616,
)
from arkhe_runtime.ledger_v0616.nca001_adapter import (
    NCA001LedgerAdapter,
    evaluate_platform_lock_matrix,
    sign_platform_attestation,
    verify_platform_attestation,
    verify_signed_nca001_report,
    verify_v0617_sha256_manifest,
    write_v0617_sha256_manifest,
)

from tests.test_ledger_v0617_adversarial_suite_i import (
    _SCENARIO_RUNNERS,
    _DiskMonotonicWitness,
    _make_anchor,
    _make_real_pki,
    _pass_result,
)

# ---------------------------------------------------------------------------
# Domínio 5 — ANCHOR_ANTI_ROLLBACK_WITNESS (+11 cenários)
# ---------------------------------------------------------------------------


def _run_t061(work: Path) -> AdversarialExecutionResult:
    """T-061: Reserva e ativação fail-closed de ledger (RESERVED -> REGISTERED_CLEAN)."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t061.json")
    led_path = str(work / "ledger_t061.jsonl")
    reserve_new_ledger(led_path, anc, ledger_id="led-t061")
    entry_res = anc.get_entry(led_path)
    assert entry_res is not None and entry_res["status"] == "RESERVED"

    with pytest.raises(IntegrityError):
        reserve_new_ledger(led_path, anc, ledger_id="led-t061-dup")

    activate_reserved_ledger(led_path, anc)
    entry_act = anc.get_entry(led_path)
    assert entry_act is not None and entry_act["status"] == "REGISTERED_CLEAN"

    with pytest.raises(IntegrityError):
        activate_reserved_ledger(led_path, anc)
    return _pass_result(
        "T-061",
        {"reserved_ok": True, "dup_reserve_blocked": True, "double_activate_blocked": True},
        "Ciclo RESERVED->REGISTERED_CLEAN e bloqueios de duplicação verificados.",
    )


def _run_t062(work: Path) -> AdversarialExecutionResult:
    """T-062: Schema, policy_version ou chaves inválidas em anchor_registry.json falham fechado."""
    signers, ts = _make_real_pki()
    anc_path, anc = _make_anchor(work, signers, ts, filename="anchor_t062.json")
    orig_doc = strict_json_loads(Path(anc_path).read_text(encoding="utf-8"))

    bad_schema = copy.deepcopy(orig_doc)
    bad_schema["schema"] = "forged-anchor-schema"
    write_atomic_replace(anc_path, canonical_bytes(bad_schema))
    with pytest.raises(IntegrityError):
        anc.load_verified_unlocked()

    extra_key = copy.deepcopy(orig_doc)
    extra_key["rogue_key"] = True
    write_atomic_replace(anc_path, canonical_bytes(extra_key))
    with pytest.raises(IntegrityError):
        anc.load_verified_unlocked()
    return _pass_result(
        "T-062",
        {"bad_schema_rejected": True, "extra_root_key_rejected": True},
        "Schema fechado ANCHOR_ROOT_KEYS enforçado em load_verified_unlocked.",
    )


def _run_t064(work: Path) -> AdversarialExecutionResult:
    """T-064: Divergência de trust_store_digest na âncora falha fechado."""
    signers, ts = _make_real_pki()
    anc_path, anc = _make_anchor(work, signers, ts, filename="anchor_t064.json")
    raw_doc = strict_json_loads(Path(anc_path).read_text(encoding="utf-8"))
    raw_doc["trust_store_digest"] = "0" * 64
    write_atomic_replace(anc_path, canonical_bytes(raw_doc))
    with pytest.raises(IntegrityError):
        anc.load_verified_unlocked()
    return _pass_result(
        "T-064",
        {"trust_store_digest_mismatch_rejected": True},
        "Divergência de trust_store_digest bloqueada na verificação da âncora.",
    )


def _run_t065(work: Path) -> AdversarialExecutionResult:
    """T-065: Schema fechado de entrada de âncora RESERVED e REGISTERED_CLEAN."""
    base_reserved: dict[str, Any] = {
        "ledger_id": "led-t065",
        "status": "RESERVED",
        "entry_epoch": 1,
        "current_head_digest": "GENESIS",
        "current_event_count": 0,
        "current_file_sha256": None,
        "recovery_op_id": None,
        "manifest_sha256": None,
        "snapshot_recovered_sha256": None,
        "snapshot_head_digest": None,
        "snapshot_event_count": None,
        "expected_original_path": None,
        "expected_quarantine_path": None,
        "approval_digest": None,
    }
    validate_anchor_entry_v0616(base_reserved, "led-t065")

    bad_res = copy.deepcopy(base_reserved)
    bad_res["current_file_sha256"] = "a" * 64
    with pytest.raises(IntegrityError, match="RESERVED_MUST_HAVE_ZERO_COUNT_AND_NULL_FILE_SHA"):
        validate_anchor_entry_v0616(bad_res, "led-t065")

    bad_clean = copy.deepcopy(base_reserved)
    bad_clean["status"] = "REGISTERED_CLEAN"
    bad_clean["current_file_sha256"] = "a" * 64
    bad_clean["approval_digest"] = "b" * 64
    with pytest.raises(IntegrityError, match="FORBIDDEN_FIELD_ON_REGISTERED_CLEAN"):
        validate_anchor_entry_v0616(bad_clean, "led-t065")
    return _pass_result(
        "T-065",
        {"reserved_validated": True, "forbidden_clean_field_rejected": True},
        "Validações de schema fechado para RESERVED e REGISTERED_CLEAN confirmadas.",
    )


def _run_t066(work: Path) -> AdversarialExecutionResult:
    """T-066: Schema fechado de entrada de âncora PENDING, CLEAN_VERIFIED e APPROVED."""
    rec_entry: dict[str, Any] = {
        "ledger_id": "led-t066",
        "status": "APPROVED",
        "entry_epoch": 2,
        "current_head_digest": "a" * 64,
        "current_event_count": 1,
        "current_file_sha256": "b" * 64,
        "recovery_op_id": "rec-t066",
        "manifest_sha256": "c" * 64,
        "snapshot_recovered_sha256": "b" * 64,
        "snapshot_head_digest": "a" * 64,
        "snapshot_event_count": 1,
        "expected_original_path": str(work / "orig.jsonl"),
        "expected_quarantine_path": str(work / "quar.jsonl"),
        "approval_digest": None,
    }
    with pytest.raises(IntegrityError, match="APPROVED_ANCHOR_MISSING_OR_INVALID_APPROVAL_DIGEST"):
        validate_anchor_entry_v0616(rec_entry, "led-t066")

    pending_bad = copy.deepcopy(rec_entry)
    pending_bad["status"] = "PENDING"
    pending_bad["approval_digest"] = "d" * 64
    with pytest.raises(IntegrityError, match="FORBIDDEN_APPROVAL_DIGEST_ON_PENDING"):
        validate_anchor_entry_v0616(pending_bad, "led-t066")

    clean_ver_bad = copy.deepcopy(rec_entry)
    clean_ver_bad["status"] = "CLEAN_VERIFIED"
    clean_ver_bad["approval_digest"] = "d" * 64
    with pytest.raises(IntegrityError, match="FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_VERIFIED"):
        validate_anchor_entry_v0616(clean_ver_bad, "led-t066")
    return _pass_result(
        "T-066",
        {"approved_missing_digest_rejected": True, "pending_and_clean_approval_rejected": True},
        "Regras H-165 para approval_digest em APPROVED/PENDING/CLEAN_VERIFIED validadas.",
    )


def _run_t067(work: Path) -> AdversarialExecutionResult:
    """T-067: Testemunha monotônica em disco rejeita retrocesso de época."""
    witness = _DiskMonotonicWitness(str(work / "witness_t067.json"))
    witness.advance_epoch(5, "a" * 64)
    assert witness.read_min_epoch() == 5
    with pytest.raises(IntegrityError, match="WITNESS_NON_MONOTONIC"):
        witness.advance_epoch(4, "b" * 64)
    assert witness.read_min_epoch() == 5
    return _pass_result(
        "T-067",
        {"monotonic_epoch_preserved": 5, "regression_rejected": True},
        "Testemunha monotônica rejeitou retrocesso de época fail-closed.",
    )


def _run_t069(work: Path) -> AdversarialExecutionResult:
    """T-069: AnchorAuthorityService em NCA_001_CONTROLLED rejeita testemunha inválida."""
    signers, ts = _make_real_pki()
    with pytest.raises(IntegrityError):
        AnchorAuthorityService(
            str(work / "anchor_t069.json"),
            ts,
            authority_signer=signers["anchor"],
            allowed_root=str(work),
            monotonic_witness="objeto-invalido",  # type: ignore[arg-type]
            deployment_profile=NCA_001_CONTROLLED_PROFILE,
        )
    return _pass_result(
        "T-069",
        {"invalid_witness_rejected": True},
        "AnchorAuthorityService rejeitou testemunha fora de MonotonicEpochWitnessProtocol.",
    )


def _run_t070(work: Path) -> AdversarialExecutionResult:
    """T-070: Rotação real de segmento via rotate_segment() com SegmentCheckpoint assinado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t070.json")
    led_path = str(work / "ledger_t070.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t070")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t070-1", "H-T070", "CREATE", "INIT", signer=signers["orchestrator"])

    cp = led.rotate_segment()
    assert cp.segment_id == 1
    assert cp.base_sequence == 1
    assert os.path.isfile(archived_segment_path(led_path, 0))

    # Novo evento no segmento rotacionado mantém continuidade causal e passa verify_chain()
    led.transition("ev-t070-2", "H-T070", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
    chain_info = led.verify_chain()
    assert chain_info["total_event_count"] == 2
    return _pass_result(
        "T-070",
        {"segment_id": cp.segment_id, "total_event_count": chain_info["total_event_count"]},
        "Rotação de segmento com SegmentCheckpoint assinado e verify_chain verificados.",
    )


def _run_t071(work: Path) -> AdversarialExecutionResult:
    """T-071: Adulteração de state_digest ou assinatura em SegmentCheckpoint falha fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t071.json")
    led_path = str(work / "ledger_t071.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t071")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t071-1", "H-T071", "CREATE", "INIT", signer=signers["orchestrator"])
    led.rotate_segment()

    lines = Path(led_path).read_text(encoding="utf-8").splitlines()
    cp_doc = strict_json_loads(lines[0])
    cp_doc["state_digest"] = "0" * 64
    write_atomic_replace(led_path, canonical_bytes(cp_doc) + b"\n")
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        led.verify_chain()
    return _pass_result(
        "T-071",
        {"tampered_checkpoint_rejected": True},
        "Adulteração de state_digest no SegmentCheckpoint falhou fechado.",
    )


def _run_t074(work: Path) -> AdversarialExecutionResult:
    """T-074: Lacuna (gap) na sequência de segmentos arquivados falha fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t074.json")
    led_path = str(work / "ledger_t074.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t074")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t074-1", "H-T074", "CREATE", "INIT", signer=signers["orchestrator"])
    led.rotate_segment()
    led.transition("ev-t074-2", "H-T074", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
    led.rotate_segment()

    # Remove segmento 0 deixando segmento 1 órfão (gap)
    os.unlink(archived_segment_path(led_path, 0))
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        led.verify_chain()
    return _pass_result(
        "T-074",
        {"archived_segment_gap_rejected": True},
        "Lacuna na sequência de segmentos arquivados detectada fail-closed.",
    )


def _run_t075(work: Path) -> AdversarialExecutionResult:
    """T-075: Rollback em segment_id/base_sequence/anchor_epoch de checkpoint falha fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t075.json")
    led_path = str(work / "ledger_t075.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t075")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t075-1", "H-T075", "CREATE", "INIT", signer=signers["orchestrator"])
    led.rotate_segment()

    lines = Path(led_path).read_text(encoding="utf-8").splitlines()
    cp_doc = strict_json_loads(lines[0])
    cp_doc["segment_id"] = 0
    write_atomic_replace(led_path, canonical_bytes(cp_doc) + b"\n")
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_ROLLBACK):
        led.verify_chain()
    return _pass_result(
        "T-075",
        {"segment_rollback_detected": True},
        "Rollback de segment_id em SegmentCheckpoint rejeitado com V0617_SEGMENT_ROLLBACK.",
    )


# ---------------------------------------------------------------------------
# Domínio 6 — QUARANTINE_RECOVERY_JOURNALS (+17 cenários)
# ---------------------------------------------------------------------------


def _run_t076(work: Path) -> AdversarialExecutionResult:
    """T-076: Validação fail-closed de tx_intent para contagem, digest e evento divergentes."""
    valid_tx = {
        "schema": TX_INTENT_SCHEMA,
        "prev_head_digest": "GENESIS",
        "prev_event_count": 0,
        "prev_file_sha256": "a" * 64,
        "new_head_digest": "b" * 64,
        "new_event_count": 1,
        "new_file_sha256": "c" * 64,
        "signed_event": {"previous_event_digest": "GENESIS", "event_digest": "b" * 64},
    }
    validate_tx_intent_v0617(valid_tx)

    bad_count = copy.deepcopy(valid_tx)
    bad_count["new_event_count"] = 2
    with pytest.raises(IntegrityError, match="INVALID_EVENT_COUNT_TRANSITION"):
        validate_tx_intent_v0617(bad_count)

    bad_ev = copy.deepcopy(valid_tx)
    bad_ev["signed_event"] = {"previous_event_digest": "GENESIS", "event_digest": "f" * 64}
    with pytest.raises(IntegrityError, match="SIGNED_EVENT_DIGEST_MISMATCH"):
        validate_tx_intent_v0617(bad_ev)
    return _pass_result(
        "T-076",
        {"valid_tx_ok": True, "bad_count_rejected": True, "bad_ev_digest_rejected": True},
        "Validador P1-02 de tx_intent verificou transição de contagem e digests.",
    )


def _run_t077(work: Path) -> AdversarialExecutionResult:
    """T-077: Validação fail-closed de recovery_op (IDs, caminhos relativos, retenção e fase)."""
    valid_rec = {
        "schema": RECOVERY_OP_SCHEMA,
        "recovery_op_id": "rec-t077",
        "source_ledger_id": "led-src",
        "recovered_ledger_id": "led-rec",
        "original_path": str(work / "orig.jsonl"),
        "original_sha256": "a" * 64,
        "quarantine_path": str(work / "quar.jsonl"),
        "recovered_path": str(work / "rec.jsonl"),
        "original_retention_policy": "REQUIRED",
        "phase": "STARTED",
    }
    validate_recovery_op_v0617(valid_rec)

    bad_path = copy.deepcopy(valid_rec)
    bad_path["original_path"] = "relative/orig.jsonl"
    with pytest.raises(IntegrityError, match="INVALID_ORIGINAL_PATH"):
        validate_recovery_op_v0617(bad_path)

    bad_phase = copy.deepcopy(valid_rec)
    bad_phase["phase"] = "UNKNOWN_PHASE"
    with pytest.raises(IntegrityError, match="INVALID_PHASE"):
        validate_recovery_op_v0617(bad_phase)
    return _pass_result(
        "T-077",
        {"valid_recovery_op_ok": True, "rel_path_rejected": True, "bad_phase_rejected": True},
        "Validador P1-03 de recovery_op validou caminhos absolutos e fases.",
    )


def _run_t078(work: Path) -> AdversarialExecutionResult:
    """T-078: Validação fail-closed de approval_op (digests hex64 e fase)."""
    valid_ap = {
        "schema": APPROVAL_OP_SCHEMA,
        "manifest_sha256": "a" * 64,
        "approval_digest": "b" * 64,
        "phase": "JOURNAL_RECORDED",
    }
    validate_approval_op_v0617(valid_ap)

    bad_hex = copy.deepcopy(valid_ap)
    bad_hex["approval_digest"] = "not-hex"
    with pytest.raises(IntegrityError, match="INVALID_HEX64_DIGEST"):
        validate_approval_op_v0617(bad_hex)

    bad_phase = copy.deepcopy(valid_ap)
    bad_phase["phase"] = "FAKE_PHASE"
    with pytest.raises(IntegrityError, match="INVALID_PHASE"):
        validate_approval_op_v0617(bad_phase)
    return _pass_result(
        "T-078",
        {"valid_approval_op_ok": True, "bad_hex_rejected": True, "bad_phase_rejected": True},
        "Validador P1-07 de approval_op rejeitou digest e fase inválidos.",
    )


def _run_t079(work: Path) -> AdversarialExecutionResult:
    """T-079: Variantes válidas de QUARANTINED_SUPERSEDED e rejeição de violações."""
    clean_origin: dict[str, Any] = {
        "recovery_op_id": None,
        "manifest_sha256": None,
        "snapshot_recovered_sha256": None,
        "snapshot_head_digest": None,
        "snapshot_event_count": None,
        "expected_original_path": None,
        "expected_quarantine_path": None,
        "approval_digest": None,
        "current_event_count": 1,
    }
    assert (
        classify_quarantined_superseded_variant_v0617(clean_origin, "led-c")
        == "REGISTERED_CLEAN_ORIGIN"
    )

    clean_bad_ap = copy.deepcopy(clean_origin)
    clean_bad_ap["approval_digest"] = "a" * 64
    with pytest.raises(IntegrityError, match="FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_ORIGIN"):
        classify_quarantined_superseded_variant_v0617(clean_bad_ap, "led-c")

    rec_origin: dict[str, Any] = {
        "recovery_op_id": "rec-1",
        "manifest_sha256": "a" * 64,
        "snapshot_recovered_sha256": "b" * 64,
        "snapshot_head_digest": "c" * 64,
        "snapshot_event_count": 2,
        "expected_original_path": str(work / "o.jsonl"),
        "expected_quarantine_path": str(work / "q.jsonl"),
        "approval_digest": "d" * 64,
        "current_event_count": 3,
    }
    assert classify_quarantined_superseded_variant_v0617(rec_origin, "led-r") == "RECOVERED_ORIGIN"

    rec_below = copy.deepcopy(rec_origin)
    rec_below["current_event_count"] = 1
    with pytest.raises(IntegrityError, match="CURRENT_COUNT_BELOW_SNAPSHOT_ON_QUARANTINED"):
        classify_quarantined_superseded_variant_v0617(rec_below, "led-r")
    return _pass_result(
        "T-079",
        {"both_variants_classified": True, "violations_rejected": True},
        "Classificação fechada P1-05 de QUARANTINED_SUPERSEDED validada.",
    )


def _make_valid_manifest(work: Path) -> dict[str, Any]:
    return {
        "schema": MANIFEST_SCHEMA,
        "policy_version": POLICY_VERSION,
        "recovery_op_id": "rec-mf-1",
        "source_ledger_id": "led-src",
        "recovered_ledger_id": "led-rec",
        "original_path": str(work / "orig.jsonl"),
        "original_sha256": "a" * 64,
        "original_retention_policy": "REQUIRED",
        "retention_waiver_reason": None,
        "original_unchanged_during_recovery_verified": True,
        "quarantine_path": str(work / "quar.jsonl"),
        "quarantine_sha256": "a" * 64,
        "recovered_path": str(work / "rec.jsonl"),
        "recovered_sha256": "b" * 64,
        "last_valid_event_digest": "c" * 64,
        "valid_events_recovered": 1,
        "corrupt_tail_bytes_len": 12,
        "verified_by_recovery_procedure": True,
        "tail_integrity_failed": True,
        "recovery_status": "RECOVERY_PENDING_ADJUDICATION",
        "stop_reason": "TAIL_CORRUPT",
    }


def _run_t081(work: Path) -> AdversarialExecutionResult:
    """T-081: Validação fail-closed de manifesto (chaves, schema, divergência original/quarentena)."""
    mf = _make_valid_manifest(work)
    validate_manifest_v0616(mf, mf["recovered_path"], allowed_root=str(work))

    bad_sha = copy.deepcopy(mf)
    bad_sha["quarantine_sha256"] = "f" * 64
    with pytest.raises(IntegrityError, match="ORIGINAL_QUARANTINE_SHA_MISMATCH"):
        validate_manifest_v0616(bad_sha, mf["recovered_path"], allowed_root=str(work))

    bad_schema = copy.deepcopy(mf)
    bad_schema["schema"] = "bad-schema"
    with pytest.raises(IntegrityError, match="INVALID_MANIFEST_SCHEMA_OR_POLICY"):
        validate_manifest_v0616(bad_schema, mf["recovered_path"], allowed_root=str(work))
    return _pass_result(
        "T-081",
        {"valid_manifest_ok": True, "sha_mismatch_rejected": True, "bad_schema_rejected": True},
        "Validador H-169 de manifesto rejeitou divergência de SHA e schema inválido.",
    )


def _run_t082(work: Path) -> AdversarialExecutionResult:
    """T-082: Política de retenção e waiver no manifesto de recuperação."""
    mf = _make_valid_manifest(work)
    bad_waiver = copy.deepcopy(mf)
    bad_waiver["retention_waiver_reason"] = "waiver-indevido"
    with pytest.raises(IntegrityError, match="WAIVER_FORBIDDEN_WHEN_RETENTION_REQUIRED"):
        validate_manifest_v0616(bad_waiver, mf["recovered_path"], allowed_root=str(work))

    missing_waiver = copy.deepcopy(mf)
    missing_waiver["original_retention_policy"] = "NOT_RETAINED"
    missing_waiver["retention_waiver_reason"] = ""
    with pytest.raises(IntegrityError, match="WAIVER_REQUIRED_WHEN_NOT_RETAINED"):
        validate_manifest_v0616(missing_waiver, mf["recovered_path"], allowed_root=str(work))
    return _pass_result(
        "T-082",
        {"waiver_forbidden_enforced": True, "waiver_required_enforced": True},
        "Política de retenção e justificativa de waiver validadas fail-closed.",
    )


def _run_t083(work: Path) -> AdversarialExecutionResult:
    """T-083: Flags de cauda corrompida, stop_reason e colisão de caminhos no manifesto."""
    mf = _make_valid_manifest(work)
    bad_tail = copy.deepcopy(mf)
    bad_tail["corrupt_tail_bytes_len"] = 0
    with pytest.raises(IntegrityError, match="TAIL_FAILURE_MUST_HAVE_POSITIVE_TAIL_BYTES"):
        validate_manifest_v0616(bad_tail, mf["recovered_path"], allowed_root=str(work))

    collision = copy.deepcopy(mf)
    collision["quarantine_path"] = collision["original_path"]
    with pytest.raises(IntegrityError, match="PATH_COLLISION_DETECTED"):
        validate_manifest_v0616(collision, mf["recovered_path"], allowed_root=str(work))
    return _pass_result(
        "T-083",
        {"zero_tail_rejected": True, "path_collision_rejected": True},
        "Coerência de tail_integrity_failed e unicidade de caminhos validadas.",
    )


def _run_t084(work: Path) -> AdversarialExecutionResult:
    """T-084: Quarentena bloqueada para ledgers em RESERVED, PENDING e QUARANTINED_SUPERSEDED."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t084.json")

    # 1. RESERVED bloqueado
    res_path = str(work / "reserved_t084.jsonl")
    reserve_new_ledger(res_path, anc, ledger_id="led-t084-res")
    with pytest.raises(IntegrityError):
        quarantine_and_recover_segment(
            res_path,
            str(work / "reserved_t084.quar.jsonl"),
            str(work / "reserved_t084.rec.jsonl"),
            anc,
            recovered_ledger_id="led-t084-res-rec",
        )

    # 2. QUARANTINED_SUPERSEDED e PENDING bloqueados após primeira quarentena
    src_path = str(work / "src_t084.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-t084-src")
    LedgerV0616(src_path, anc).transition(
        "ev-t084-1", "H-T084", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"corrupt_tail')
    rec_path = str(work / "src_t084.rec.jsonl")
    quarantine_and_recover_segment(
        src_path,
        str(work / "src_t084.quar.jsonl"),
        rec_path,
        anc,
        recovered_ledger_id="led-t084-rec",
    )
    with pytest.raises(IntegrityError):
        quarantine_and_recover_segment(
            src_path,
            str(work / "src_t084.quar2.jsonl"),
            str(work / "src_t084.rec2.jsonl"),
            anc,
            recovered_ledger_id="led-t084-rec2",
        )
    with pytest.raises(IntegrityError):
        quarantine_and_recover_segment(
            rec_path,
            str(work / "rec_t084.quar.jsonl"),
            str(work / "rec_t084.rec.jsonl"),
            anc,
            recovered_ledger_id="led-t084-rec3",
        )
    return _pass_result(
        "T-084",
        {"reserved_blocked": True, "superseded_blocked": True, "pending_blocked": True},
        "QUARANTINE_BLOCKED_SOURCE_STATUSES enforçado para RESERVED/SUPERSEDED/PENDING.",
    )


def _run_t085(work: Path) -> AdversarialExecutionResult:
    """T-085: Recuperação limpa CLEAN_VERIFIED sem cauda corrompida preserva escrita contínua."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t085.json")
    src_path = str(work / "src_t085.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-t085-src")
    LedgerV0616(src_path, anc).transition(
        "ev-t085-1", "H-T085", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    rec_path = str(work / "src_t085.rec.jsonl")
    res = quarantine_and_recover_segment(
        src_path,
        str(work / "src_t085.quar.jsonl"),
        rec_path,
        anc,
        recovered_ledger_id="led-t085-rec",
    )
    assert res["recovery_status"] == "RECOVERY_VERIFIED"
    rec_led = LedgerV0616(rec_path, anc)
    rec_led.transition(
        "ev-t085-2", "H-T085", "UPDATE_EVIDENCE", "POST_RECOVERY", signer=signers["orchestrator"]
    )
    audit = rec_led.verify_writable_state()
    assert audit["event_count"] == 2
    return _pass_result(
        "T-085",
        {
            "recovery_status": res["recovery_status"],
            "post_recovery_event_count": audit["event_count"],
        },
        "Recuperação limpa CLEAN_VERIFIED preservou continuidade causal gravável.",
    )


def _run_quarantine_fault_resume(
    work: Path, test_id: str, fault_point: str
) -> AdversarialExecutionResult:
    """Helper real (sem mock) para testar injeção de falha e retomada idempotente de quarentena."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename=f"anchor_{test_id.lower()}.json")
    src_path = str(work / f"src_{test_id.lower()}.jsonl")
    register_new_ledger(src_path, anc, ledger_id=f"led-{test_id.lower()}-src")
    LedgerV0616(src_path, anc).transition(
        f"ev-{test_id.lower()}-1", f"H-{test_id}", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"corrupt_tail_fault')
    quar_path = str(work / f"src_{test_id.lower()}.quar.jsonl")
    rec_path = str(work / f"src_{test_id.lower()}.rec.jsonl")

    with pytest.raises(FaultInjectedError, match=f"FAULT_INJECTED_AT:{fault_point}"):
        quarantine_and_recover_segment(
            src_path,
            quar_path,
            rec_path,
            anc,
            recovered_ledger_id=f"led-{test_id.lower()}-rec",
            fault_at=fault_point,
        )
    resumed = quarantine_and_recover_segment(
        src_path,
        quar_path,
        rec_path,
        anc,
        recovered_ledger_id=f"led-{test_id.lower()}-rec",
    )
    assert resumed["recovery_status"] == "RECOVERY_PENDING_ADJUDICATION"
    assert resumed["valid_events_recovered"] == 1
    return _pass_result(
        test_id,
        {"fault_point": fault_point, "resumed_status": resumed["recovery_status"]},
        f"Retomada idempotente após falha determinística em {fault_point} verificada.",
    )


def _run_t086(work: Path) -> AdversarialExecutionResult:
    """T-086: Retomada idempotente após falha injetada em AFTER_QUARANTINE_PUBLISHED."""
    return _run_quarantine_fault_resume(work, "T-086", "AFTER_QUARANTINE_PUBLISHED")


def _run_t087(work: Path) -> AdversarialExecutionResult:
    """T-087: Retomada idempotente após falha injetada em AFTER_RECOVERED_PUBLISHED."""
    return _run_quarantine_fault_resume(work, "T-087", "AFTER_RECOVERED_PUBLISHED")


def _run_t088(work: Path) -> AdversarialExecutionResult:
    """T-088: Retomada idempotente após falha injetada em AFTER_MANIFEST_PUBLISHED."""
    return _run_quarantine_fault_resume(work, "T-088", "AFTER_MANIFEST_PUBLISHED")


def _run_t089(work: Path) -> AdversarialExecutionResult:
    """T-089: Retomada idempotente após falha injetada em AFTER_PENDING_PUBLISHED."""
    return _run_quarantine_fault_resume(work, "T-089", "AFTER_PENDING_PUBLISHED")


def _run_t090(work: Path) -> AdversarialExecutionResult:
    """T-090: Retomada idempotente após falha injetada em AFTER_ANCHOR_COMMITTED."""
    return _run_quarantine_fault_resume(work, "T-090", "AFTER_ANCHOR_COMMITTED")


def _run_t091(work: Path) -> AdversarialExecutionResult:
    """T-091: Reprovação explícita (approved=False) mantém segmento bloqueado para escrita."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t091.json")
    src_path = str(work / "src_t091.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-t091-src")
    LedgerV0616(src_path, anc).transition(
        "ev-t091-1", "H-T091", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"corrupt_t091')
    rec_path = str(work / "src_t091.rec.jsonl")
    quarantine_and_recover_segment(
        src_path,
        str(work / "src_t091.quar.jsonl"),
        rec_path,
        anc,
        recovered_ledger_id="led-t091-rec",
    )
    rec_led = LedgerV0616(rec_path, anc)
    with pytest.raises(IntegrityError, match="RECOVERY_NOT_APPROVED"):
        rec_led.resume_from_recovery(signers["approver"], False)
    with pytest.raises(IntegrityError):
        rec_led.transition(
            "ev-t091-blocked", "H-T091", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"]
        )
    return _pass_result(
        "T-091",
        {"rejection_kept_pending_locked": True},
        "Reprovação explícita manteve o portão de escrita fechado.",
    )


def _run_t093(work: Path) -> AdversarialExecutionResult:
    """T-093: Retomada idempotente de resume_from_recovery após AFTER_APPROVAL_JOURNAL e AFTER_APPROVAL_PUBLISHED."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t093.json")
    src_path = str(work / "src_t093.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-t093-src")
    LedgerV0616(src_path, anc).transition(
        "ev-t093-1", "H-T093", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"corrupt_t093')
    rec_path = str(work / "src_t093.rec.jsonl")
    quarantine_and_recover_segment(
        src_path,
        str(work / "src_t093.quar.jsonl"),
        rec_path,
        anc,
        recovered_ledger_id="led-t093-rec",
    )
    rec_led = LedgerV0616(rec_path, anc)
    with pytest.raises(FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_APPROVAL_JOURNAL"):
        rec_led.resume_from_recovery(signers["approver"], True, fault_at="AFTER_APPROVAL_JOURNAL")
    with pytest.raises(FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_APPROVAL_PUBLISHED"):
        rec_led.resume_from_recovery(signers["approver"], True, fault_at="AFTER_APPROVAL_PUBLISHED")
    res = rec_led.resume_from_recovery(signers["approver"], True)
    assert res.get("approved") is True and bool(res.get("approval_digest"))
    rec_led.transition(
        "ev-t093-post", "H-T093", "UPDATE_EVIDENCE", "POST_RECOVERY", signer=signers["orchestrator"]
    )
    return _pass_result(
        "T-093",
        {"approval_digest": res["approval_digest"], "post_approval_write_ok": True},
        "Retomada idempotente nas fases de aprovação até APPROVED verificada.",
    )


def _run_t094(work: Path) -> AdversarialExecutionResult:
    """T-094: Reconciliação fail-closed de transação em voo em AFTER_TX_INTENT, AFTER_EVENT_APPENDED e AFTER_ANCHOR_HEAD_UPDATED."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t094.json")
    led_path = str(work / "ledger_t094.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t094")
    led = LedgerV0616(led_path, anc)

    # 1. AFTER_TX_INTENT -> revertido sem gravar evento
    with pytest.raises(FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_TX_INTENT"):
        led.transition(
            "ev-t094-1",
            "H-T094",
            "CREATE",
            "INIT",
            signer=signers["orchestrator"],
            fault_at="AFTER_TX_INTENT",
        )
    led.reconcile_in_flight_tx()
    assert led.verify_writable_state()["event_count"] == 0

    # 2. AFTER_EVENT_APPENDED -> reconciliado e ancorado
    with pytest.raises(FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_EVENT_APPENDED"):
        led.transition(
            "ev-t094-2",
            "H-T094",
            "CREATE",
            "INIT",
            signer=signers["orchestrator"],
            fault_at="AFTER_EVENT_APPENDED",
        )
    led.reconcile_in_flight_tx()
    assert led.verify_writable_state()["event_count"] == 1

    # 3. AFTER_ANCHOR_HEAD_UPDATED -> limpa journal e preserva evento 2
    with pytest.raises(FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_ANCHOR_HEAD_UPDATED"):
        led.transition(
            "ev-t094-3",
            "H-T094",
            "UPDATE_EVIDENCE",
            "SNAP",
            signer=signers["orchestrator"],
            fault_at="AFTER_ANCHOR_HEAD_UPDATED",
        )
    led.reconcile_in_flight_tx()
    assert led.verify_writable_state()["event_count"] == 2
    return _pass_result(
        "T-094",
        {
            "after_tx_intent_reconciled": True,
            "after_append_reconciled": True,
            "after_anchor_reconciled": True,
        },
        "Reconciliação de transações em voo verificada nas 3 fronteiras de crash.",
    )


# ---------------------------------------------------------------------------
# Domínio 7 — NCA001_ATTESTATION_MANIFEST_GATES (+18 cenários)
# ---------------------------------------------------------------------------


def _run_t096(work: Path) -> AdversarialExecutionResult:
    """T-096: Perfil de implantação inválido e testemunha inválida em NCA001LedgerAdapter."""
    signers, ts = _make_real_pki()
    with pytest.raises(IntegrityError, match="INVALID_NCA001_DEPLOYMENT_PROFILE"):
        NCA001LedgerAdapter(
            str(work / "bad_profile"),
            signers,
            ts,
            monotonic_witness=None,
            deployment_profile="UNVERIFIED_PROD",
        )
    with pytest.raises(IntegrityError, match="INVALID_MONOTONIC_WITNESS"):
        NCA001LedgerAdapter(
            str(work / "bad_witness"),
            signers,
            ts,
            monotonic_witness=object(),  # type: ignore[arg-type]
            deployment_profile=NCA_001_CONTROLLED_PROFILE,
        )
    return _pass_result(
        "T-096",
        {"invalid_profile_rejected": True, "invalid_witness_rejected": True},
        "NCA001LedgerAdapter rejeitou perfil e testemunha fora de contrato.",
    )


def _run_t097(work: Path) -> AdversarialExecutionResult:
    """T-097: Execução real ponta a ponta de NCA001LedgerAdapter.run_controlled_cycle sem mocks."""
    signers, ts = _make_real_pki()
    witness = _DiskMonotonicWitness(str(work / "witness_t097" / "witness.json"))
    adapter = NCA001LedgerAdapter(
        str(work / "nca_t097"),
        signers,
        ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    cycle = adapter.run_controlled_cycle("cycle-t097")
    assert cycle["no_mocks_verified"] is True
    assert cycle["receipt_arm_c"]["all_pass"] is True
    assert cycle["receipt_primary"]["all_pass"] is True
    assert cycle["event_count"] >= 10
    assert cycle["anti_rollback_gate_verdict"]["approved"] is True
    return _pass_result(
        "T-097",
        {"event_count": cycle["event_count"], "cycle_id": cycle["cycle_id"]},
        "Ciclo controlado NCA-001 executado ponta a ponta em disco real sem mocks.",
    )


def _run_t098(work: Path) -> AdversarialExecutionResult:
    """T-098: Veredito anti-rollback G2=PASS e G10=APPROVED no modo controlado."""
    signers, ts = _make_real_pki()
    witness = _DiskMonotonicWitness(str(work / "witness_t098" / "witness.json"))
    adapter = NCA001LedgerAdapter(
        str(work / "nca_t098"),
        signers,
        ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    verdict = adapter.evaluate_anti_rollback_gate_verdict()
    assert verdict.g2_status == "PASS"
    assert verdict.g10_status == "APPROVED"
    assert verdict.approved is True
    return _pass_result(
        "T-098",
        verdict.to_dict(),
        "Modo controlado com testemunha ativa emitiu G2=PASS e G10=APPROVED.",
    )


def _run_t099(work: Path) -> AdversarialExecutionResult:
    """T-099: Invariantes estruturais fail-closed de SignedPlatformAttestation."""
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_PASSED_WITHOUT_EXECUTION"):
        SignedPlatformAttestation(
            os_name="nt",
            platform_info="Windows-11",
            commit_sha="abcdef1234",
            executed=False,
            passed=True,
            lock_probe_sha256="a" * 64,
            signer_principal_id="gate-m4",
            signer_role="m4_gate",
            signature_ed25519="b" * 128,
        )
    with pytest.raises(IntegrityError, match="INVALID_PLATFORM_ATTESTATION_COMMIT_SHA"):
        SignedPlatformAttestation(
            os_name="nt",
            platform_info="Windows-11",
            commit_sha="not-a-sha!",
            executed=True,
            passed=True,
            lock_probe_sha256="a" * 64,
            signer_principal_id="gate-m4",
            signer_role="m4_gate",
            signature_ed25519="b" * 128,
        )
    with pytest.raises(IntegrityError, match="INVALID_PLATFORM_ATTESTATION_KEYS"):
        SignedPlatformAttestation.from_dict({"os_name": "nt"})
    return _pass_result(
        "T-099",
        {
            "passed_without_exec_rejected": True,
            "bad_commit_rejected": True,
            "bad_keys_rejected": True,
        },
        "Contrato imutável SignedPlatformAttestation validado fail-closed.",
    )


def _run_t100(work: Path) -> AdversarialExecutionResult:
    """T-100: verify_platform_attestation rejeita trust_store ausente, OS divergente e assinatura forjada."""
    signers, ts = _make_real_pki()
    att = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11",
        commit_sha="1234567890ab",
        executed=True,
        passed=True,
        lock_probe_sha256="a" * 64,
        signer=signers["m4_gate"],
    )
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_REQUIRES_TRUST_STORE"):
        verify_platform_attestation(att, None, expected_os_name="nt")  # type: ignore[arg-type]
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_OS_MISMATCH"):
        verify_platform_attestation(att, ts, expected_os_name="posix")
    forged = copy.deepcopy(att.to_dict())
    forged["signature_ed25519"] = "0" * 128
    with pytest.raises(AdjudicationError, match="ED25519_SIGNATURE_INVALID"):
        verify_platform_attestation(canonical_bytes(forged), ts, expected_os_name="nt")
    return _pass_result(
        "T-100",
        {"no_ts_rejected": True, "os_mismatch_rejected": True, "forged_sig_rejected": True},
        "verify_platform_attestation enforçou trust_store, OS e Ed25519.",
    )


def _run_t101(work: Path) -> AdversarialExecutionResult:
    """T-101: evaluate_platform_lock_matrix promove G3=PASS com Windows assinado e G3=FAIL se reprovado."""
    signers, ts = _make_real_pki()
    win_pass = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-CI",
        commit_sha="deadbeef1234",
        executed=True,
        passed=True,
        lock_probe_sha256="a" * 64,
        signer=signers["m4_gate"],
    )
    st_pass, mat_pass, _ = evaluate_platform_lock_matrix(
        str(work / "mat_pass"),
        windows_attestation=win_pass,
        trust_store=ts,
        expected_commit_sha="deadbeef1234",
    )
    assert st_pass is NCA001GateStatus.PASS
    assert mat_pass["windows"] == "EXECUTED_PASS"

    win_fail = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-CI",
        commit_sha="deadbeef1234",
        executed=True,
        passed=False,
        lock_probe_sha256="b" * 64,
        signer=signers["m4_gate"],
    )
    st_fail, mat_fail, _ = evaluate_platform_lock_matrix(
        str(work / "mat_fail"),
        windows_attestation=win_fail,
        trust_store=ts,
        expected_commit_sha="deadbeef1234",
    )
    assert st_fail is NCA001GateStatus.FAIL
    assert mat_fail["windows"] == "EXECUTED_FAIL"
    return _pass_result(
        "T-101",
        {"g3_pass_promoted": True, "g3_fail_enforced": True},
        "Matriz G3 promoveu PASS com atestação válida e FAIL quando reprovada.",
    )


def _run_t102(work: Path) -> AdversarialExecutionResult:
    """T-102: Papel não autorizado na assinatura de SignedPlatformAttestation falha fechado."""
    signers, ts = _make_real_pki()
    bad_att = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11",
        commit_sha="abcdef1234",
        executed=True,
        passed=True,
        lock_probe_sha256="a" * 64,
        signer=signers["observer"],
    )
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_ROLE"):
        verify_platform_attestation(bad_att, ts, expected_os_name="nt")
    return _pass_result(
        "T-102",
        {"unauthorized_attestation_signer_rejected": True},
        "Assinatura de atestação de plataforma por observer rejeitada fail-closed.",
    )


def _run_t103(work: Path) -> AdversarialExecutionResult:
    """T-103: Bloqueio de G3=PASS em NCA001SignedGateReport sem matriz POSIX+Windows+NFS completa."""
    all_pass_gates = {g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS}
    all_h = {c: True for c in H173_H184_CHECK_IDS}
    with pytest.raises(
        IntegrityError, match="G3_CANNOT_PASS_WITHOUT_BOTH_PLATFORMS_AND_NFS_NEGATIVE"
    ):
        NCA001SignedGateReport(
            gates=all_pass_gates,
            h173_h184_results=all_h,
            fault_injection_outcomes={"tx.AFTER_TX_INTENT": FaultRecoveryStatus.CONSISTENT},
            promotion_status=EpistemicPromotionStatus.VERIFIED_IN_SCOPE_ONLY,
            platform_matrix={
                "posix": "EXECUTED_PASS",
                "windows": "NOT_EXECUTED",
                "nfs_negative": "PASS",
            },
        )
    return _pass_result(
        "T-103",
        {"g3_pass_without_windows_blocked": True},
        "NCA001SignedGateReport bloqueou G3=PASS sem execução Windows comprovada.",
    )


def _run_t104(work: Path) -> AdversarialExecutionResult:
    """T-104: Bloqueio de promoção ALL_P0_RESOLVED/FROZEN quando qualquer check H-173..H-184 falha."""
    all_pass_gates = {g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS}
    h_missing = {c: True for c in H173_H184_CHECK_IDS}
    h_missing["H-184"] = False
    for promo in (EpistemicPromotionStatus.ALL_P0_RESOLVED, EpistemicPromotionStatus.FROZEN):
        with pytest.raises(IntegrityError, match="EPISTEMIC_PROMOTION_BLOCKED"):
            NCA001SignedGateReport(
                gates=all_pass_gates,
                h173_h184_results=h_missing,
                fault_injection_outcomes={"tx.AFTER_TX_INTENT": FaultRecoveryStatus.CONSISTENT},
                promotion_status=promo,
            )
    return _pass_result(
        "T-104",
        {"all_p0_blocked": True, "frozen_blocked": True},
        "Promoção bloqueada quando H-173..H-184 contém falha.",
    )


def _run_t106(work: Path) -> AdversarialExecutionResult:
    """T-106: Emissão e verificação criptográfica de NCA001SignedGateReport e MANIFEST.sha256."""
    signers, ts = _make_real_pki()
    witness = _DiskMonotonicWitness(str(work / "witness_t106" / "witness.json"))
    adapter = NCA001LedgerAdapter(
        str(work / "nca_t106"),
        signers,
        ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    adapter.run_controlled_cycle("c106")
    gates = {g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS}
    gates["G3"] = NCA001GateStatus.PARTIAL
    out_dir = str(work / "bundle_t106")
    report, report_path, _mf_path = adapter.emit_signed_gate_report(
        gates=gates,
        h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
        fault_injection_outcomes={"tx.AFTER_TX_INTENT": FaultRecoveryStatus.CONSISTENT},
        platform_matrix={
            "posix": "EXECUTED_PASS",
            "windows": "NOT_EXECUTED",
            "nfs_negative": "PASS",
        },
        gate_details={"G3": "PARTIAL sem Windows"},
        signer=signers["m4_gate"],
        output_dir=out_dir,
    )
    loaded = strict_json_loads(Path(report_path).read_text(encoding="utf-8"))
    verified_sha = verify_signed_nca001_report(loaded, ts)
    assert verified_sha == report.report_sha256
    mf_res = verify_v0617_sha256_manifest(out_dir)
    assert Path(report_path).name in mf_res.verified_files
    return _pass_result(
        "T-106",
        {"verified_report_sha256": verified_sha, "promotion_status": report.promotion_status.value},
        "Emissão, assinatura Ed25519 e verificação de relatório e MANIFEST confirmadas.",
    )


def _run_t107(work: Path) -> AdversarialExecutionResult:
    """T-107: Adulteração de report_sha256, payload ou assinatura em verify_signed_nca001_report."""
    signers, ts = _make_real_pki()
    witness = _DiskMonotonicWitness(str(work / "witness_t107" / "witness.json"))
    adapter = NCA001LedgerAdapter(
        str(work / "nca_t107"),
        signers,
        ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    gates = {g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS}
    gates["G3"] = NCA001GateStatus.PARTIAL
    _, report_path, _ = adapter.emit_signed_gate_report(
        gates=gates,
        h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
        fault_injection_outcomes={"tx.AFTER_TX_INTENT": FaultRecoveryStatus.CONSISTENT},
        platform_matrix={
            "posix": "EXECUTED_PASS",
            "windows": "NOT_EXECUTED",
            "nfs_negative": "PASS",
        },
        gate_details={"G3": "PARTIAL"},
        signer=signers["m4_gate"],
        output_dir=str(work / "bundle_t107"),
    )
    doc = strict_json_loads(Path(report_path).read_text(encoding="utf-8"))

    bad_sha = copy.deepcopy(doc)
    bad_sha["report_sha256"] = "0" * 64
    with pytest.raises(IntegrityError, match="NCA001_REPORT_SHA256_MISMATCH"):
        verify_signed_nca001_report(bad_sha, ts)

    bad_sig = copy.deepcopy(doc)
    bad_sig["signature_ed25519"] = "a" * 128
    with pytest.raises(AdjudicationError, match="ED25519_SIGNATURE_INVALID"):
        verify_signed_nca001_report(bad_sig, ts)
    return _pass_result(
        "T-107",
        {"sha_tamper_rejected": True, "sig_tamper_rejected": True},
        "Adulteração de SHA-256 e assinatura do relatório NCA-001 rejeitada.",
    )


def _run_t108(work: Path) -> AdversarialExecutionResult:
    """T-108: MANIFEST.sha256 ausente, vazio ou com linha malformada falha fechado."""
    empty_dir = work / "mf_missing_t108"
    empty_dir.mkdir(parents=True, exist_ok=True)
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.MISSING_FILE.value):
        verify_v0617_sha256_manifest(str(empty_dir))

    (empty_dir / "MANIFEST.sha256").write_text("\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match="V0617_MANIFEST_EMPTY"):
        verify_v0617_sha256_manifest(str(empty_dir))

    (empty_dir / "MANIFEST.sha256").write_text("linha-sem-separador\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match="V0617_MANIFEST_MALFORMED_LINE"):
        verify_v0617_sha256_manifest(str(empty_dir))
    return _pass_result(
        "T-108",
        {"missing_rejected": True, "empty_rejected": True, "malformed_rejected": True},
        "Validações de presença, conteúdo e formato de MANIFEST.sha256 confirmadas.",
    )


def _run_t109(work: Path) -> AdversarialExecutionResult:
    """T-109: MANIFEST.sha256 com hex inválido, caminho absoluto, duplicata ou arquivo ausente."""
    d = work / "mf_t109"
    d.mkdir(parents=True, exist_ok=True)
    f1 = d / "a.txt"
    f1.write_text("ok\n", encoding="utf-8")
    h1 = sha256_file(str(f1))
    mf = d / "MANIFEST.sha256"

    mf.write_text("xyz  a.txt\n", encoding="utf-8")
    with pytest.raises(
        IntegrityError, match=V0617ManifestFailureReason.INVALID_SHA256_FORMAT.value
    ):
        verify_v0617_sha256_manifest(str(d))

    mf.write_text(f"{h1}  /etc/passwd\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.PATH_TRAVERSAL.value):
        verify_v0617_sha256_manifest(str(d))

    mf.write_text(f"{h1}  a.txt\n{h1}  a.txt\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.DUPLICATE_ENTRY.value):
        verify_v0617_sha256_manifest(str(d))

    mf.write_text(f"{h1}  inexistente.txt\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.MISSING_FILE.value):
        verify_v0617_sha256_manifest(str(d))
    return _pass_result(
        "T-109",
        {"bad_hex": True, "abs_path": True, "duplicate": True, "missing_file": True},
        "Rejeições fail-closed de entradas inválidas em MANIFEST.sha256 confirmadas.",
    )


def _run_t110(work: Path) -> AdversarialExecutionResult:
    """T-110: Arquivo extra não manifestado e symlink em MANIFEST.sha256 falham fechado."""
    d = work / "mf_t110"
    d.mkdir(parents=True, exist_ok=True)
    (d / "ok.json").write_text("{}\n", encoding="utf-8")
    write_v0617_sha256_manifest(str(d))
    (d / "extra_untracked.json").write_text('{"extra":1}\n', encoding="utf-8")
    with pytest.raises(
        IntegrityError, match=V0617ManifestFailureReason.UNMANIFESTED_EXTRA_FILE.value
    ):
        verify_v0617_sha256_manifest(str(d))

    sym = d / "sym_entry.json"
    os.symlink(str(d / "ok.json"), str(sym))
    h = sha256_file(str(d / "ok.json"))
    (d / "MANIFEST.sha256").write_text(f"{h}  sym_entry.json\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.SYMLINK_REJECTED.value):
        verify_v0617_sha256_manifest(str(d))
    return _pass_result(
        "T-110",
        {"unmanifested_extra_rejected": True, "symlink_entry_rejected": True},
        "Rejeição fail-closed de arquivo extra não manifestado e de symlink em MANIFEST confirmadas.",
    )


def _run_t111(work: Path) -> AdversarialExecutionResult:
    """T-111: Bloqueio de auto-aprovação em G12 na matriz de homologação G0-G12."""
    self_approval = G12ApprovalRecord(
        author_id="alice",
        executor_id="bob",
        approver_id="alice",
        scope_statement="Escopo controlado",
        artifact_sha256="a" * 64,
        commit_sha="abcdef1234",
        approved_for_freeze=True,
    )
    report = evaluate_homologation_matrix([], g12_approval=self_approval)
    assert report.g12_homologated is False
    assert report.frozen_allowed is False
    assert any("SELF_APPROVAL" in r for r in report.gates[GateId.G12].blocking_reasons)
    return _pass_result(
        "T-111",
        {"g12_homologated": report.g12_homologated, "self_approval_blocked": True},
        "Auto-aprovação em G12 bloqueada na matriz de homologação.",
    )


def _run_t112(work: Path) -> AdversarialExecutionResult:
    """T-112: Bloqueio epistêmico de evidência declared_only e de status FROZEN sem pré-requisitos."""
    rec = EvidenceRecord(
        evidence_id="ev-t112-decl",
        gate_id=GateId.G0,
        claimed_state=ChecklistItemState.TESTED_PASS,
        artifact_sha256="a" * 64,
        artifact_path="contracts.py",
        commit_sha="abcdef1234",
        verifier_id="ci-v1",
        command="pytest",
        summary="declarado",
        declared_only=True,
    )
    report = evaluate_homologation_matrix([rec])
    assert report.gates[GateId.G0].state is not ChecklistItemState.TESTED_PASS
    assert any("DECLARED_ONLY" in r for r in report.gates[GateId.G0].blocking_reasons)

    # Forjar FROZEN sem g12_homologated falha fechado em HomologationMatrixReport
    verdicts = {
        gid: GateVerdict(
            gate_id=gid,
            checklist_id=report.gates[gid].checklist_id,
            state=ChecklistItemState.NOT_STARTED,
            evidence_ids=(),
            artifact_sha256s=(),
        )
        for gid in ALL_GATE_IDS
    }
    with pytest.raises(IntegrityError, match="FROZEN_STATUS_FORBIDDEN_WHEN_FROZEN_BLOCKED"):
        HomologationMatrixReport(
            gates=verdicts,
            readiness_status=ReleaseReadinessStatus.FROZEN,
            g12_homologated=False,
            frozen_allowed=False,
            g9_platform_matrix={},
            network_fs_status={},
        )
    return _pass_result(
        "T-112",
        {"declared_only_blocked": True, "forged_frozen_blocked": True},
        "Disciplina epistêmica bloqueou declared_only e FROZEN prematuro.",
    )


def _run_t113(work: Path) -> AdversarialExecutionResult:
    """T-113: Invariante epistêmico imutável AGI=NOT_DEMONSTRATED em HomologationMatrixReport."""
    base = evaluate_homologation_matrix([])
    assert base.agi_status == "NOT_DEMONSTRATED"
    with pytest.raises(IntegrityError, match="AGI_EPISTEMIC_BOUNDARY_VIOLATION"):
        HomologationMatrixReport(
            gates=base.gates,
            readiness_status=base.readiness_status,
            g12_homologated=False,
            frozen_allowed=False,
            g9_platform_matrix=base.g9_platform_matrix,
            network_fs_status=base.network_fs_status,
            agi_status="DEMONSTRATED",
        )
    return _pass_result(
        "T-113",
        {"agi_status_enforced": "NOT_DEMONSTRATED"},
        "Fronteira epistêmica AGI=NOT_DEMONSTRATED preservada fail-closed.",
    )


def _run_t115(work: Path) -> AdversarialExecutionResult:
    """T-115: Bloqueio de filesystem de rede (NFS/SMB/CIFS) na matriz G9 de homologação."""
    nfs_plat = PlatformDurabilityEvidence(
        platform_id="nfs4",
        state=ChecklistItemState.TESTED_PASS,
        artifact_sha256="a" * 64,
        commit_sha="abcdef1234",
        verifier_id="ci-v1",
    )
    report = evaluate_homologation_matrix([], g9_platforms=[nfs_plat])
    assert report.gates[GateId.G9].state is not ChecklistItemState.TESTED_PASS
    assert any("NETWORK_FILESYSTEM" in r or "NOT_ESTABLISHED" in r for r in report.blocking_reasons)
    return _pass_result(
        "T-115",
        {"g9_state": report.gates[GateId.G9].state.value, "nfs_promotion_blocked": True},
        "Promoção de NFS/SMB na matriz G9 bloqueada fail-closed.",
    )


_EXT_SCENARIO_RUNNERS: dict[str, Callable[[Path], AdversarialExecutionResult]] = {
    "T-061": _run_t061,
    "T-062": _run_t062,
    "T-064": _run_t064,
    "T-065": _run_t065,
    "T-066": _run_t066,
    "T-067": _run_t067,
    "T-069": _run_t069,
    "T-070": _run_t070,
    "T-071": _run_t071,
    "T-074": _run_t074,
    "T-075": _run_t075,
    "T-076": _run_t076,
    "T-077": _run_t077,
    "T-078": _run_t078,
    "T-079": _run_t079,
    "T-081": _run_t081,
    "T-082": _run_t082,
    "T-083": _run_t083,
    "T-084": _run_t084,
    "T-085": _run_t085,
    "T-086": _run_t086,
    "T-087": _run_t087,
    "T-088": _run_t088,
    "T-089": _run_t089,
    "T-090": _run_t090,
    "T-091": _run_t091,
    "T-093": _run_t093,
    "T-094": _run_t094,
    "T-096": _run_t096,
    "T-097": _run_t097,
    "T-098": _run_t098,
    "T-099": _run_t099,
    "T-100": _run_t100,
    "T-101": _run_t101,
    "T-102": _run_t102,
    "T-103": _run_t103,
    "T-104": _run_t104,
    "T-106": _run_t106,
    "T-107": _run_t107,
    "T-108": _run_t108,
    "T-109": _run_t109,
    "T-110": _run_t110,
    "T-111": _run_t111,
    "T-112": _run_t112,
    "T-113": _run_t113,
    "T-115": _run_t115,
}


# ---------------------------------------------------------------------------
# Guardrail #1: Execução isolada (46 cenários) e cobertura integral 115/115 (100%)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("test_id", SUITE_I_EXT_BATCH_IDS)
def test_suite_i_ext_individual_real_scenario(test_id: str, tmp_path: Path) -> None:
    """Executa isoladamente cada um dos 46 cenários reais do Lote 2 (Âncora, Recuperação & NCA-001)."""
    case = get_adversarial_test_case(test_id, catalog=ADVERSARIAL_CATALOG)
    assert case.initial_state is AdversarialTestState.NOT_STARTED
    work = tmp_path / test_id.lower()
    work.mkdir(parents=True, exist_ok=True)
    result = _EXT_SCENARIO_RUNNERS[test_id](work)
    assert result.test_id == test_id
    assert result.state is AdversarialTestState.TESTED_PASS
    assert result.executed_real is True
    assert result.used_mocks is False
    assert result.evidence_sha256 is not None and len(result.evidence_sha256) == 64


def test_full_adversarial_suite_i_115_of_115_fail_closed(tmp_path: Path) -> None:
    """Guardrail #1: executa todos os 115 cenários reais (69 + 46) e comprova 115/115 (100,0%)."""
    assert SUITE_I_IMPLEMENTED_IDS == ADVERSARIAL_CATALOG_IDS
    assert (
        validate_scenario_dispatch_table(_SCENARIO_RUNNERS, expected_ids=SUITE_I_CORE_BATCH_IDS)
        == SUITE_I_CORE_BATCH_IDS
    )
    assert (
        validate_scenario_dispatch_table(_EXT_SCENARIO_RUNNERS, expected_ids=SUITE_I_EXT_BATCH_IDS)
        == SUITE_I_EXT_BATCH_IDS
    )

    combined_runners: dict[str, Callable[[Path], AdversarialExecutionResult]] = {
        **_SCENARIO_RUNNERS,
        **_EXT_SCENARIO_RUNNERS,
    }
    assert (
        validate_scenario_dispatch_table(combined_runners, expected_ids=ADVERSARIAL_CATALOG_IDS)
        == ADVERSARIAL_CATALOG_IDS
    )

    results: list[AdversarialExecutionResult] = []
    for test_id in ADVERSARIAL_CATALOG_IDS:
        work = tmp_path / f"full_{test_id.lower()}"
        work.mkdir(parents=True, exist_ok=True)
        results.append(combined_runners[test_id](work))

    report = evaluate_adversarial_coverage(results)
    report_repeat = evaluate_adversarial_coverage(results)

    assert report.total_catalog_cases == ADVERSARIAL_CATALOG_TOTAL_CASES == 115
    assert report.executed_real_count == 115
    assert report.tested_pass_count == 115
    assert report.tested_fail_count == 0
    assert report.blocked_count == 0
    assert report.not_started_count == 0
    assert report.priority_total_count == 12
    assert report.priority_pass_count == 12
    assert report.coverage_ratio == 1.0
    assert report.passed_ids == ADVERSARIAL_CATALOG_IDS
    assert set(PRIORITY_SUITE_I_IDS).issubset(set(report.passed_ids))
    assert report.not_started_ids == ()
    assert report.report_sha256 == report_repeat.report_sha256
    assert "AGI_NOT_DEMONSTRATED" in report.epistemic_boundary

    # Guardrail #2: zero `ast.Assert` em todo `ledger_v0616/*.py`
    pkg_dir = Path(__file__).resolve().parents[1] / "arkhe_runtime" / "ledger_v0616"
    for py_file in sorted(pkg_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        assert_nodes = [n for n in ast.walk(tree) if isinstance(n, ast.Assert)]
        assert assert_nodes == [], f"ast.Assert proibido em {py_file.name}: {len(assert_nodes)}"

    # Zero `unittest.mock` nesta suíte experimental real
    ext_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    for node in ast.walk(ext_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "unittest.mock" not in alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert "unittest.mock" not in node.module
            assert not (node.module == "unittest" and any(a.name == "mock" for a in node.names))

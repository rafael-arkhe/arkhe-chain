"""Suíte consumidora fail-closed dos contratos e motor DB-ASI (`DB-ASI-I01..I15`).

Cobre obrigatoriamente:
- Validação G4 de todos os JSON Schemas Draft 2020-12 (`additionalProperties: false`
  recursivo + vetores positivos/negativos);
- Lei `Committed(T, Profile) ∧ (F ∈ F_covered(Profile)) ⇒ Recoverable(T, F, Profile)`
  com rejeição explícita de `WAL_fsync_local` isolado em `F3` (`Replicated_ControlPlane`);
- `CommitSequenceAuthority` subordinando `control_ctx` (`SERIALIZABLE`) a
  `commit_seq ≡ LP_commit_seq`, abortando com `ERR_STALE_COMMIT_SEQ` em regressão,
  divergência de LP ou `fencing_token` obsoleto, e `ERR_WRONG_PARTITION` em partição errada;
- Marca d'água lógica monotônica `safe_reclaim_seq` em `(protocol_epoch, commit_seq)`
  imune a `TM-DB-19` sob desvio arbitrário de `wall-clock`;
- Reconciliação `O0 × DB-ASI` (incluindo `O0-I15` via `compute_idempotency_fingerprint`);
- Todos os 15 invariantes `DB-ASI-I01..I15` e acoplamento fail-closed no consumidor
  `independent_assurance.AGIValidationGate`.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

import pytest
from arkhe_runtime.aaca_db_arch_contracts import (
    AACA_DB_ARCH_SCHEMA_FILENAMES,
    AACA_DB_ARCH_SCHEMAS,
    DB_ASI_INVARIANT_REASON_CODES,
    DB_ASI_INVARIANT_TITLES,
    JSON_SCHEMA_DRAFT_2020_12,
    REQUIRED_DB_ASI_INVARIANT_COUNT,
    AacaDbArchError,
    CommitReceipt,
    DbAsiAssessmentBundle,
    DbAsiEngineProtocol,
    DbAsiInvariantId,
    DbAsiMaturityVector,
    DbAsiVerdictStatus,
    DurabilityMechanism,
    DurabilityProfile,
    ErrProhibitedLocalFsyncInF3,
    ErrStaleCommitSeq,
    ErrWallClockComparisonProhibited,
    ErrWrongPartition,
    FailureClass,
    IsolationLevel,
    MonotonicSeq,
    O0ReconciliationClass,
    O0ReconciliationRecord,
    SafeReclaimWatermark,
    SnapshotWatermarkEntry,
    get_db_arch_schema,
    list_db_arch_schema_names,
)
from arkhe_runtime.aaca_db_arch_engine import (
    AacaDbArchEngine,
    CommitSequenceAuthority,
    can_reclaim_seq,
    compute_db_arch_jcs_digest,
    compute_safe_reclaim_watermark,
    evaluate_db_asi_architecture,
    parse_db_arch_strict_json,
    reconcile_o0_with_db_asi,
    validate_db_arch_schema,
    validate_durability_recoverability,
)
from arkhe_runtime.aaca_db_recovery_contracts import (
    CrashState,
    RecoveryDeterminismReport,
    RecoveryVerdict,
    WalEntry,
    WalRecordOp,
)
from arkhe_runtime.aaca_db_recovery_verifier import (
    DeterministicWalRecoveryEngine,
    verify_recovery_determinism,
    verify_recovery_determinism_db_t30,
)
from arkhe_runtime.aema_p30_primitives import (
    build_idempotency_payload_pr,
    compute_idempotency_fingerprint,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.independent_assurance import (
    REASON_MISSING_DB_T30_RECOVERY_REPORT,
    REASON_V6_RECOVERY_VERIFICATION_FAILED,
    AGIValidationGate,
    AssuranceGateStatus,
)
from jsonschema import Draft202012Validator, ValidationError


def _build_valid_o0_i15_payload_pr(tx_suffix: str = "tx-001") -> dict[str, Any]:
    return build_idempotency_payload_pr(
        authenticated_tenant_id="tenant-arkhe-control",
        subject_id="control-plane-sequencer",
        action_type="DB_CONTROL_COMMIT",
        target_ref=f"partition/p0/{tx_suffix}",
        authorized_arguments={"isolation": "SERIALIZABLE", "profile": "Replicated_ControlPlane"},
        execution_arguments={"isolation": "SERIALIZABLE", "profile": "Replicated_ControlPlane"},
        transformation_ref="transform:canonical-db-commit-v1",
        adapter_id="arkhe-db-control-adapter",
        adapter_version="1.0.0",
    )


def _build_passing_db_t30_v6_report() -> RecoveryDeterminismReport:
    sha_a = "a" * 64
    sha_b = "b" * 64
    sha_c = "c" * 64
    sha_d = "d" * 64
    sha_e = "e" * 64
    sha_f = "f" * 64
    crash_state = CrashState(
        crash_id="crash-db-asi-consumer-001",
        checkpoint_seq=10,
        checkpoint_kv=(
            ("account:alpha", 100),
            ("temp:ephemeral", "to-be-deleted"),
        ),
        wal_entries=(
            WalEntry(seq=11, tx_id="tx-01", op=WalRecordOp.PUT, key="account:alpha", value=150),
            WalEntry(seq=12, tx_id="tx-01", op=WalRecordOp.COMMIT, commit_seq=12),
            WalEntry(seq=13, tx_id="tx-02", op=WalRecordOp.PUT, key="account:alpha", value=9999),
            WalEntry(seq=14, tx_id="tx-02", op=WalRecordOp.ABORT),
            WalEntry(seq=15, tx_id="tx-03", op=WalRecordOp.DELETE, key="temp:ephemeral"),
            WalEntry(seq=16, tx_id="tx-03", op=WalRecordOp.COMMIT, commit_seq=16),
        ),
        o0_i19_envelopes=(
            {
                "envelope_type": "O0-I19",
                "envelope_id": "o0-i19-consumer-001",
                "tx_id": "tx-01",
                "commit_seq": 12,
                "policy_decision_digest": sha_a,
                "signer_key_id": "key-control-01",
                "signature_hex": sha_b,
                "issued_at_utc": "2026-12-25T10:00:00Z",
            },
        ),
        o0_i20_envelopes=(
            {
                "envelope_type": "O0-I20",
                "chain_id": "chain-consumer-001",
                "tx_id": "tx-03",
                "commit_seq": 16,
                "transform_digest_sha256": sha_c,
                "delivery_digest_sha256": sha_d,
                "provider_receipt_digest_sha256": sha_e,
                "verification_status": "VERIFIED",
                "signature_hex": sha_f,
                "verified_at_utc": "2026-12-25T10:01:00Z",
            },
        ),
        commit_receipts=(
            {
                "receipt_id": "rcpt-012",
                "tx_id": "tx-01",
                "commit_seq": 12,
                "state_root_sha256": sha_a,
                "issued_at_utc": "2026-12-25T10:00:01Z",
            },
        ),
        effect_ledger_records=(
            {
                "effect_id": "eff-001",
                "tx_id": "tx-03",
                "commit_seq": 16,
                "state": "COMMIT",
                "idempotency_fingerprint_sha256": sha_d,
                "recorded_at_utc": "2026-12-25T10:01:02Z",
            },
        ),
        captured_at_utc="2026-12-25T10:05:00Z",
    )
    return verify_recovery_determinism_db_t30(
        crash_state,
        verified_at_utc="2026-12-25T12:00:00Z",
    )


def _build_complete_bundle(
    *,
    profile: DurabilityProfile = DurabilityProfile.REPLICATED_CONTROL_PLANE,
    partition_id: str = "control-p0",
) -> DbAsiAssessmentBundle:
    mechanisms = (
        (DurabilityMechanism.QUORUM_REPLICATED_WAL, DurabilityMechanism.WAL_FSYNC_LOCAL)
        if profile == DurabilityProfile.REPLICATED_CONTROL_PLANE
        else (DurabilityMechanism.WAL_FSYNC_LOCAL,)
    )
    recoverable = (
        (FailureClass.F1, FailureClass.F2, FailureClass.F3)
        if profile == DurabilityProfile.REPLICATED_CONTROL_PLANE
        else (FailureClass.F1, FailureClass.F2)
    )

    authority = CommitSequenceAuthority(
        partition_id=partition_id,
        durability_profile=profile,
        initial_fencing_token=1,
        initial_seq=MonotonicSeq(protocol_epoch=1, commit_seq=0),
    )
    payload_pr_1 = _build_valid_o0_i15_payload_pr("tx-001")
    payload_pr_2 = _build_valid_o0_i15_payload_pr("tx-002")

    r1 = authority.authorize_commit(
        tx_id="tx-001",
        partition_id=partition_id,
        isolation_level=IsolationLevel.SERIALIZABLE,
        commit_seq=MonotonicSeq(protocol_epoch=1, commit_seq=10),
        lp_commit_seq=MonotonicSeq(protocol_epoch=1, commit_seq=10),
        fencing_token=1,
        durability_mechanisms=mechanisms,
        recoverable_failures=recoverable,
        idempotency_payload_pr=payload_pr_1,
        acir_anchor_seq=MonotonicSeq(protocol_epoch=1, commit_seq=10),
        wall_clock_utc="2026-12-25T12:00:00Z",
    )
    r2 = authority.authorize_commit(
        tx_id="tx-002",
        partition_id=partition_id,
        isolation_level=IsolationLevel.SERIALIZABLE,
        commit_seq=MonotonicSeq(protocol_epoch=1, commit_seq=20),
        lp_commit_seq=MonotonicSeq(protocol_epoch=1, commit_seq=20),
        fencing_token=2,
        durability_mechanisms=mechanisms,
        recoverable_failures=recoverable,
        idempotency_payload_pr=payload_pr_2,
        acir_anchor_seq=MonotonicSeq(protocol_epoch=1, commit_seq=15),
        wall_clock_utc="2026-12-25T12:00:05Z",
    )

    watermark = compute_safe_reclaim_watermark(
        active_snapshots={
            "snap-reader-a": MonotonicSeq(protocol_epoch=1, commit_seq=18),
            "snap-reader-b": MonotonicSeq(protocol_epoch=1, commit_seq=14),
        },
        replication_ack_seq=MonotonicSeq(protocol_epoch=1, commit_seq=20),
        audit_retention_seq=MonotonicSeq(protocol_epoch=1, commit_seq=16),
        acir_anchor_seq=MonotonicSeq(protocol_epoch=1, commit_seq=15),
    )

    expected_fp = compute_idempotency_fingerprint(payload_pr_2)
    reconciliations = (
        O0ReconciliationRecord(
            o0_invariant_id="O0-I15",
            db_asi_invariant_id=DbAsiInvariantId.DB_ASI_I12,
            reconciliation_class=O0ReconciliationClass.ALIGNED,
            idempotency_fingerprint=expected_fp,
            verified=True,
            notes="Idempotência O0-I15 vinculada via compute_idempotency_fingerprint.",
        ),
        O0ReconciliationRecord(
            o0_invariant_id="O0-I17",
            db_asi_invariant_id=DbAsiInvariantId.DB_ASI_I10,
            reconciliation_class=O0ReconciliationClass.JOINT_GATE_REQUIRED,
            idempotency_fingerprint=None,
            verified=True,
            notes="Retenção ACIR reconciliada com estado de auditoria O0-I17.",
        ),
    )

    maturity = DbAsiMaturityVector(
        durability_recoverability=4,
        serializable_authority=4,
        monotonic_reclaim=4,
        partition_isolation=4,
        o0_reconciliation=4,
        acir_audit_anchoring=4,
        invariants_verified_count=REQUIRED_DB_ASI_INVARIANT_COUNT,
        overall_maturity=4,
    )

    bundle = DbAsiAssessmentBundle(
        bundle_id="db-asi-bundle-001",
        system_id="arkhe-control-plane-v1",
        partition_id=partition_id,
        durability_profile=profile,
        durability_mechanisms=mechanisms,
        claimed_recoverable_failures=recoverable,
        isolation_level=IsolationLevel.SERIALIZABLE,
        commit_receipts=(r1, r2),
        safe_reclaim_watermark=watermark,
        o0_reconciliations=reconciliations,
        o0_i15_payload_pr=payload_pr_2,
        maturity_vector=maturity,
        invariant_attestations={inv: True for inv in DbAsiInvariantId},
        wall_clock_comparison_attempted=False,
        consumer_gate_coupled=True,
        declared_digest=None,
    )
    digest = compute_db_arch_jcs_digest(bundle.to_canonical_payload())
    return replace(bundle, declared_digest=digest)


def _build_valid_db_t30_recovery_report() -> RecoveryDeterminismReport:
    """Gera relatório `DB-T30` + `V6` aprovado para acoplamento no `AGIValidationGate`."""
    sha_a = "a" * 64
    sha_b = "b" * 64
    sha_c = "c" * 64
    sha_d = "d" * 64
    sha_e = "e" * 64
    sha_f = "f" * 64
    crash_state = CrashState(
        crash_id="crash-db-asi-consumer-001",
        checkpoint_seq=10,
        checkpoint_kv=(("account:alpha", 100), ("temp:ephemeral", "cleanup")),
        wal_entries=(
            WalEntry(seq=11, tx_id="tx-01", op=WalRecordOp.PUT, key="account:alpha", value=150),
            WalEntry(seq=12, tx_id="tx-01", op=WalRecordOp.COMMIT, commit_seq=12),
            WalEntry(seq=13, tx_id="tx-02", op=WalRecordOp.DELETE, key="temp:ephemeral"),
            WalEntry(seq=14, tx_id="tx-02", op=WalRecordOp.COMMIT, commit_seq=14),
            WalEntry(
                seq=15, tx_id="tx-inflight", op=WalRecordOp.PUT, key="account:alpha", value=-1
            ),
        ),
        o0_i19_envelopes=(
            {
                "envelope_type": "O0-I19",
                "envelope_id": "o0-i19-consumer-001",
                "tx_id": "tx-01",
                "commit_seq": 12,
                "policy_decision_digest": sha_a,
                "signer_key_id": "key-control-01",
                "signature_hex": sha_b,
                "issued_at_utc": "2026-12-25T10:00:00Z",
            },
        ),
        o0_i20_envelopes=(
            {
                "envelope_type": "O0-I20",
                "chain_id": "chain-consumer-001",
                "tx_id": "tx-02",
                "commit_seq": 14,
                "transform_digest_sha256": sha_c,
                "delivery_digest_sha256": sha_d,
                "provider_receipt_digest_sha256": sha_e,
                "verification_status": "VERIFIED",
                "signature_hex": sha_f,
                "verified_at_utc": "2026-12-25T10:01:00Z",
            },
        ),
        commit_receipts=(
            {
                "receipt_id": "rcpt-012",
                "tx_id": "tx-01",
                "commit_seq": 12,
                "state_root_sha256": sha_a,
                "issued_at_utc": "2026-12-25T10:00:01Z",
            },
        ),
        effect_ledger_records=(
            {
                "effect_id": "eff-consumer-001",
                "tx_id": "tx-02",
                "commit_seq": 14,
                "state": "COMMIT",
                "idempotency_fingerprint_sha256": sha_d,
                "recorded_at_utc": "2026-12-25T10:01:02Z",
            },
        ),
        captured_at_utc="2026-12-25T10:05:00Z",
    )
    report = verify_recovery_determinism(
        crash_state,
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert report.verdict == RecoveryVerdict.PASS
    assert report.v6_verified is True
    return report


def _assert_recursive_additional_properties_false(
    schema: Mapping[str, Any], path: str = "$"
) -> None:
    if schema.get("type") == "object":
        assert schema.get("additionalProperties") is False, (
            f"Schema em {path} não impõe additionalProperties: false"
        )
        for prop_name, prop_schema in schema.get("properties", {}).items():
            if isinstance(prop_schema, Mapping):
                _assert_recursive_additional_properties_false(prop_schema, f"{path}.{prop_name}")
    if schema.get("type") == "array" and isinstance(schema.get("items"), Mapping):
        _assert_recursive_additional_properties_false(schema["items"], f"{path}[]")
    for branch_key in ("anyOf", "oneOf", "allOf"):
        for idx, branch in enumerate(schema.get(branch_key, [])):
            if isinstance(branch, Mapping):
                _assert_recursive_additional_properties_false(branch, f"{path}.{branch_key}[{idx}]")


# =============================================================================
# G4: Meta-validação Draft 2020-12 e `additionalProperties: false` recursivo
# =============================================================================


def test_db_asi_schemas_draft_2020_12_and_additional_properties_false() -> None:
    names = list_db_arch_schema_names()
    assert len(names) == 5
    assert set(names) == set(AACA_DB_ARCH_SCHEMA_FILENAMES.keys())
    for name in names:
        schema = get_db_arch_schema(name)
        assert schema["$schema"] == JSON_SCHEMA_DRAFT_2020_12
        Draft202012Validator.check_schema(schema)
        _assert_recursive_additional_properties_false(schema, name)

    with pytest.raises(AacaDbArchError) as exc_info:
        get_db_arch_schema("UnknownSchema")
    assert exc_info.value.reason_code == "UNKNOWN_DB_ASI_SCHEMA"

    # Rejeita campo extra (additionalProperties: false)
    invalid_seq = {"protocol_epoch": 1, "commit_seq": 2, "extra": "proibido"}
    with pytest.raises(ValidationError):
        validate_db_arch_schema("MonotonicSeq", invalid_seq)


# =============================================================================
# Testes Consumidores Obrigatórios (falham ao deletar os mecanismos)
# =============================================================================


def test_replicated_control_plane_forbids_isolated_local_wal_fsync_on_f3() -> None:
    """Deletar o bloqueio de WAL_fsync_local em F3 faz este teste falhar imediatamente."""
    with pytest.raises(ErrProhibitedLocalFsyncInF3) as exc_info:
        validate_durability_recoverability(
            DurabilityProfile.REPLICATED_CONTROL_PLANE,
            mechanisms=(DurabilityMechanism.WAL_FSYNC_LOCAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
        )
    assert exc_info.value.reason_code == "ERR_PROHIBITED_LOCAL_FSYNC_IN_F3"

    # Também bloqueia via CommitSequenceAuthority em Replicated_ControlPlane
    authority = CommitSequenceAuthority(
        partition_id="control-p0",
        durability_profile=DurabilityProfile.REPLICATED_CONTROL_PLANE,
    )
    with pytest.raises(ErrProhibitedLocalFsyncInF3):
        authority.authorize_commit(
            tx_id="tx-local-fsync-f3",
            partition_id="control-p0",
            isolation_level=IsolationLevel.SERIALIZABLE,
            commit_seq=MonotonicSeq(1, 1),
            lp_commit_seq=MonotonicSeq(1, 1),
            fencing_token=1,
            durability_mechanisms=(DurabilityMechanism.WAL_FSYNC_LOCAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
            idempotency_payload_pr=_build_valid_o0_i15_payload_pr("tx-local-fsync-f3"),
            acir_anchor_seq=MonotonicSeq(1, 1),
        )

    # Em contraste, SingleNode_Dev cobre apenas {F1, F2} e permite WAL_fsync_local
    covered = validate_durability_recoverability(
        DurabilityProfile.SINGLE_NODE_DEV,
        mechanisms=(DurabilityMechanism.WAL_FSYNC_LOCAL,),
        recoverable_failures=(FailureClass.F1, FailureClass.F2),
    )
    assert covered == frozenset({FailureClass.F1, FailureClass.F2})

    # No motor de bundle, WAL_fsync_local isolado em F3 viola especificamente DB-ASI-I03 (WAL Durability)
    f3_bundle = replace(
        _build_complete_bundle(),
        durability_mechanisms=(DurabilityMechanism.WAL_FSYNC_LOCAL,),
        declared_digest=None,
    )
    f3_verdict = evaluate_db_asi_architecture(f3_bundle)
    assert f3_verdict.verified is False
    assert f3_verdict.status == DbAsiVerdictStatus.REJECTED
    assert DbAsiInvariantId.DB_ASI_I03 in f3_verdict.invariants_violated
    assert "ERR_PROHIBITED_LOCAL_FSYNC_IN_F3" in f3_verdict.reason_codes
    assert DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I03] in f3_verdict.reason_codes


def test_control_ctx_aborts_with_err_stale_commit_seq_on_out_of_order_commit() -> None:
    """Deletar o check commit_seq <= last_applied_commit_seq faz este teste falhar."""
    authority = CommitSequenceAuthority(
        partition_id="control-p0",
        durability_profile=DurabilityProfile.REPLICATED_CONTROL_PLANE,
        initial_fencing_token=3,
        initial_seq=MonotonicSeq(protocol_epoch=2, commit_seq=10),
    )
    payload_pr = _build_valid_o0_i15_payload_pr("tx-order")

    receipt = authority.authorize_commit(
        tx_id="tx-ok-11",
        partition_id="control-p0",
        isolation_level=IsolationLevel.SERIALIZABLE,
        commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=11),
        lp_commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=11),
        fencing_token=3,
        durability_mechanisms=(DurabilityMechanism.QUORUM_REPLICATED_WAL,),
        recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
        idempotency_payload_pr=payload_pr,
        acir_anchor_seq=MonotonicSeq(protocol_epoch=2, commit_seq=11),
    )
    assert receipt.monotonic_seq == MonotonicSeq(2, 11)

    # Commit duplicado (== last_applied_commit_seq) aborta com ERR_STALE_COMMIT_SEQ
    with pytest.raises(ErrStaleCommitSeq) as dup_exc:
        authority.authorize_commit(
            tx_id="tx-dup-11",
            partition_id="control-p0",
            isolation_level=IsolationLevel.SERIALIZABLE,
            commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=11),
            lp_commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=11),
            fencing_token=3,
            durability_mechanisms=(DurabilityMechanism.QUORUM_REPLICATED_WAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
            idempotency_payload_pr=payload_pr,
            acir_anchor_seq=MonotonicSeq(protocol_epoch=2, commit_seq=11),
        )
    assert dup_exc.value.reason_code == "ERR_STALE_COMMIT_SEQ"

    # Commit fora de ordem (< last_applied_commit_seq) aborta com ERR_STALE_COMMIT_SEQ
    with pytest.raises(ErrStaleCommitSeq) as stale_exc:
        authority.authorize_commit(
            tx_id="tx-stale-9",
            partition_id="control-p0",
            isolation_level=IsolationLevel.SERIALIZABLE,
            commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=9),
            lp_commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=9),
            fencing_token=4,
            durability_mechanisms=(DurabilityMechanism.QUORUM_REPLICATED_WAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
            idempotency_payload_pr=payload_pr,
            acir_anchor_seq=MonotonicSeq(protocol_epoch=2, commit_seq=9),
        )
    assert stale_exc.value.reason_code == "ERR_STALE_COMMIT_SEQ"

    # fencing_token obsoleto também aborta com ERR_STALE_COMMIT_SEQ
    with pytest.raises(ErrStaleCommitSeq) as fencing_exc:
        authority.authorize_commit(
            tx_id="tx-stale-fence",
            partition_id="control-p0",
            isolation_level=IsolationLevel.SERIALIZABLE,
            commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=12),
            lp_commit_seq=MonotonicSeq(protocol_epoch=2, commit_seq=12),
            fencing_token=2,
            durability_mechanisms=(DurabilityMechanism.QUORUM_REPLICATED_WAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
            idempotency_payload_pr=payload_pr,
            acir_anchor_seq=MonotonicSeq(protocol_epoch=2, commit_seq=12),
        )
    assert fencing_exc.value.reason_code == "ERR_STALE_COMMIT_SEQ"


def test_safe_reclaim_seq_blocks_vacuum_above_acir_or_snapshot_watermark_under_clock_skew() -> None:
    """Deletar o cálculo monotônico de safe_reclaim_seq faz este teste falhar."""
    # Caso 1: snapshot ativo limita a reclamação
    wm_snapshot_bound = compute_safe_reclaim_watermark(
        active_snapshots={
            "snap-long-read": MonotonicSeq(protocol_epoch=3, commit_seq=40),
            "snap-recent": MonotonicSeq(protocol_epoch=3, commit_seq=95),
        },
        replication_ack_seq=MonotonicSeq(protocol_epoch=3, commit_seq=100),
        audit_retention_seq=MonotonicSeq(protocol_epoch=3, commit_seq=80),
        acir_anchor_seq=MonotonicSeq(protocol_epoch=3, commit_seq=60),
    )
    assert wm_snapshot_bound.safe_reclaim_seq == MonotonicSeq(3, 40)
    assert can_reclaim_seq(MonotonicSeq(3, 40), wm_snapshot_bound) is True
    assert can_reclaim_seq(MonotonicSeq(3, 41), wm_snapshot_bound) is False

    # Caso 2: ACIR anchor limita a reclamação mesmo com snapshots adiantados
    wm_acir_bound = compute_safe_reclaim_watermark(
        active_snapshots={
            "snap-fast": MonotonicSeq(protocol_epoch=3, commit_seq=95),
        },
        replication_ack_seq=MonotonicSeq(protocol_epoch=3, commit_seq=100),
        audit_retention_seq=MonotonicSeq(protocol_epoch=3, commit_seq=90),
        acir_anchor_seq=MonotonicSeq(protocol_epoch=3, commit_seq=25),
    )
    assert wm_acir_bound.safe_reclaim_seq == MonotonicSeq(3, 25)
    assert can_reclaim_seq(MonotonicSeq(3, 25), wm_acir_bound) is True
    assert can_reclaim_seq(MonotonicSeq(3, 26), wm_acir_bound) is False

    # TM-DB-19: qualquer tentativa de usar wall-clock (timestamp/datetime/flag) falha fechado
    future_wall_clock = datetime(2099, 1, 1, tzinfo=UTC).timestamp()
    with pytest.raises(ErrWallClockComparisonProhibited) as wc_exc:
        can_reclaim_seq(future_wall_clock, wm_acir_bound)
    assert wc_exc.value.reason_code == "ERR_TM_DB_19_WALL_CLOCK_PROHIBITED"

    with pytest.raises(ErrWallClockComparisonProhibited):
        compute_safe_reclaim_watermark(
            active_snapshots={"snap-bad": future_wall_clock},
            replication_ack_seq=MonotonicSeq(3, 100),
            audit_retention_seq=MonotonicSeq(3, 90),
            acir_anchor_seq=MonotonicSeq(3, 25),
        )

    with pytest.raises(ErrWallClockComparisonProhibited):
        compute_safe_reclaim_watermark(
            active_snapshots={},
            replication_ack_seq=MonotonicSeq(3, 100),
            audit_retention_seq=MonotonicSeq(3, 90),
            acir_anchor_seq=MonotonicSeq(3, 25),
            use_wall_clock=True,
        )

    # No motor de bundle, violação de TM-DB-19 ou de safe_reclaim_seq > acir_anchor_seq viola DB-ASI-I15 (Reclamation Safety)
    base_bundle = _build_complete_bundle()
    wall_clock_bundle = replace(
        base_bundle,
        wall_clock_comparison_attempted=True,
        declared_digest=None,
    )
    wc_verdict = evaluate_db_asi_architecture(wall_clock_bundle)
    assert wc_verdict.verified is False
    assert wc_verdict.status == DbAsiVerdictStatus.REJECTED
    assert DbAsiInvariantId.DB_ASI_I15 in wc_verdict.invariants_violated
    assert "ERR_TM_DB_19_WALL_CLOCK_PROHIBITED" in wc_verdict.reason_codes
    assert DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I15] in wc_verdict.reason_codes

    unsafe_reclaim_wm = replace(
        base_bundle.safe_reclaim_watermark,
        safe_reclaim_seq=MonotonicSeq(protocol_epoch=1, commit_seq=999),
    )
    unsafe_reclaim_bundle = replace(
        base_bundle,
        safe_reclaim_watermark=unsafe_reclaim_wm,
        declared_digest=None,
    )
    reclaim_verdict = evaluate_db_asi_architecture(unsafe_reclaim_bundle)
    assert reclaim_verdict.verified is False
    assert DbAsiInvariantId.DB_ASI_I15 in reclaim_verdict.invariants_violated
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I15] in reclaim_verdict.reason_codes
    )


def test_agi_validation_gate_rejects_unverified_db_asi_invariants() -> None:
    """Deletar o acoplamento em independent_assurance.py faz este teste falhar."""
    gate = AGIValidationGate(
        gate_id="arkhe-f6-db-asi-consumer-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )

    # 1. Ausência de pacote DB-ASI -> fail-closed NOT_DEMONSTRATED
    missing_decision = gate.evaluate_db_asi(None, now=1_700_000_000)
    assert missing_decision.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert missing_decision.protocol_assurance_passed is False
    assert missing_decision.global_agi_validated is False
    assert "missing_db_asi_assessment_bundle" in missing_decision.reasons

    # 2. Pacote com invariante DB-ASI não verificado -> rejeitado fail-closed com reason_code canônico v1.2
    valid_bundle = _build_complete_bundle()
    unverified_attestations = dict(valid_bundle.invariant_attestations)
    unverified_attestations[DbAsiInvariantId.DB_ASI_I09] = False
    unverified_bundle = replace(
        valid_bundle,
        invariant_attestations=unverified_attestations,
        declared_digest=None,
    )
    unverified_decision = gate.evaluate_db_asi(unverified_bundle, now=1_700_000_000)
    assert unverified_decision.protocol_assurance_passed is False
    assert unverified_decision.global_agi_validated is False
    assert (
        DbAsiInvariantId.DB_ASI_I09.value
        in unverified_decision.metadata["db_asi_invariants_violated"]
    )
    assert DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I09] in unverified_decision.reasons

    # 3. Pacote com violação F3 (WAL_fsync_local isolado) -> FAILED reportando DB-ASI-I03 (WAL Durability)
    f3_violating_bundle = replace(
        valid_bundle,
        durability_mechanisms=(DurabilityMechanism.WAL_FSYNC_LOCAL,),
        declared_digest=None,
    )
    f3_decision = gate.evaluate_db_asi_bundle(f3_violating_bundle, now=1_700_000_000)
    assert f3_decision.status == AssuranceGateStatus.FAILED
    assert f3_decision.protocol_assurance_passed is False
    assert f3_decision.global_agi_validated is False
    assert DbAsiInvariantId.DB_ASI_I03.value in f3_decision.metadata["db_asi_invariants_violated"]
    assert "ERR_PROHIBITED_LOCAL_FSYNC_IN_F3" in f3_decision.reasons
    assert DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I03] in f3_decision.reasons

    # 3b. Pacote com violação TM-DB-19 (wall-clock) -> FAILED reportando DB-ASI-I15 (Reclamation Safety)
    tm_db_19_bundle = replace(
        valid_bundle,
        wall_clock_comparison_attempted=True,
        declared_digest=None,
    )
    tm_db_19_decision = gate.evaluate_db_asi_bundle(tm_db_19_bundle, now=1_700_000_000)
    assert tm_db_19_decision.status == AssuranceGateStatus.FAILED
    assert tm_db_19_decision.protocol_assurance_passed is False
    assert tm_db_19_decision.global_agi_validated is False
    assert (
        DbAsiInvariantId.DB_ASI_I15.value
        in tm_db_19_decision.metadata["db_asi_invariants_violated"]
    )
    assert "ERR_TM_DB_19_WALL_CLOCK_PROHIBITED" in tm_db_19_decision.reasons
    assert DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I15] in tm_db_19_decision.reasons

    # 4. Pacote completo + relatório DB-T30/V6 com 3/3 níveis PASS -> VERIFIED_IN_PROTOCOL_SCOPE preservando global_agi_validated=False
    recovery_report = _build_passing_db_t30_v6_report()
    verified_decision = gate.evaluate_db_asi(
        valid_bundle,
        recovery_determinism_report=recovery_report,
        now=1_700_000_000,
    )
    assert verified_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert verified_decision.protocol_assurance_passed is True
    assert verified_decision.global_agi_validated is False
    assert verified_decision.metadata["db_asi_verified"] is True
    assert verified_decision.metadata["db_t30_v6_verified"] is True
    assert len(verified_decision.metadata["db_asi_invariants_satisfied"]) == 15


def test_agi_validation_gate_rejects_missing_or_failed_db_t30_v6_recovery_report() -> None:
    """Falha se `AGIValidationGate.evaluate_db_asi_bundle()` aprovar bundle sem relatório `DB-T30`/`V6` com 3/3 níveis `PASS`."""
    gate = AGIValidationGate(
        gate_id="arkhe-f6-db-asi-t30-v6-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )
    valid_bundle = _build_complete_bundle()
    valid_recovery_report = _build_passing_db_t30_v6_report()
    assert valid_recovery_report.verdict == RecoveryVerdict.PASS
    assert valid_recovery_report.v6_verified is True
    assert valid_recovery_report.canonical_digest_bundle is not None

    # 1. Ausência de relatório DB-T30/V6 (caminho permissivo removido) -> fail-closed NOT_DEMONSTRATED
    missing_report_decision = gate.evaluate_db_asi_bundle(
        valid_bundle,
        now=1_700_000_000,
    )
    assert missing_report_decision.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert missing_report_decision.protocol_assurance_passed is False
    assert missing_report_decision.global_agi_validated is False
    assert REASON_MISSING_DB_T30_RECOVERY_REPORT in missing_report_decision.reasons
    assert "missing_db_t30_v6_recovery_determinism_report" in missing_report_decision.reasons
    assert missing_report_decision.metadata["db_t30_v6_verified"] is False

    missing_via_primary = gate.evaluate_db_asi(valid_bundle, now=1_700_000_000)
    assert missing_via_primary.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert missing_via_primary.protocol_assurance_passed is False
    assert REASON_MISSING_DB_T30_RECOVERY_REPORT in missing_via_primary.reasons
    assert "missing_db_t30_v6_recovery_determinism_report" in missing_via_primary.reasons

    # 2. Relatório DB-T30 reprovado no Nível 3 (< 2 pontos de corte) -> fail-closed FAILED
    class _InsufficientCutPointsEngine(DeterministicWalRecoveryEngine):
        def list_mid_recovery_cut_points(
            self,
            crash_state: CrashState,
        ) -> tuple[tuple[int, str], ...]:
            return ((0, "single_cut_only"),)

    failed_report = verify_recovery_determinism(
        CrashState(
            crash_id="crash-db-asi-fail-001",
            checkpoint_seq=10,
            checkpoint_kv=(("account:alpha", 100),),
            wal_entries=(
                WalEntry(seq=11, tx_id="tx-01", op=WalRecordOp.PUT, key="account:alpha", value=150),
                WalEntry(seq=12, tx_id="tx-01", op=WalRecordOp.COMMIT, commit_seq=12),
            ),
            o0_i19_envelopes=(),
            o0_i20_envelopes=(),
            commit_receipts=(),
            effect_ledger_records=(),
            captured_at_utc="2026-12-25T10:05:00Z",
        ),
        engine=_InsufficientCutPointsEngine(),
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert failed_report.verdict == RecoveryVerdict.FAIL
    failed_decision = gate.evaluate_db_asi_bundle(
        valid_bundle,
        recovery_report=failed_report,
        now=1_700_000_000,
    )
    assert failed_decision.status == AssuranceGateStatus.FAILED
    assert failed_decision.protocol_assurance_passed is False
    assert failed_decision.global_agi_validated is False
    assert REASON_V6_RECOVERY_VERIFICATION_FAILED in failed_decision.reasons
    assert failed_decision.metadata["db_t30_v6_verified"] is False

    # 3. Relatório com qualquer um dos 3 níveis reprovado (L1, L2 ou L3) -> rejeitado fail-closed
    for field_name, expected_reason in (
        ("level1_mvcc_equivalent", "DB_T30_LEVEL1_MVCC_FAILED"),
        ("level2_jcs_bitwise_equal", "DB_T30_LEVEL2_JCS_FAILED"),
        ("level3_crash_mid_recovery_idempotent", "DB_T30_LEVEL3_CRASH_MID_RECOVERY_FAILED"),
    ):
        failed_level_report = replace(
            valid_recovery_report,
            **{field_name: False},
            verdict=RecoveryVerdict.FAIL,
        )
        decision = gate.evaluate_db_asi_bundle(
            valid_bundle,
            recovery_determinism_report=failed_level_report,
            now=1_700_000_000,
        )
        assert decision.status == AssuranceGateStatus.FAILED
        assert decision.protocol_assurance_passed is False
        assert decision.global_agi_validated is False
        assert REASON_V6_RECOVERY_VERIFICATION_FAILED in decision.reasons
        assert expected_reason in decision.reasons

    # 4. Relatório alegando PASS mas com V6 reprovado -> rejeitado fail-closed
    unverified_v6_report = replace(valid_recovery_report, v6_verified=False)
    v6_fail_decision = gate.evaluate_db_asi_bundle(
        valid_bundle,
        recovery_determinism_report=unverified_v6_report,
        now=1_700_000_000,
    )
    assert v6_fail_decision.status == AssuranceGateStatus.FAILED
    assert v6_fail_decision.protocol_assurance_passed is False
    assert v6_fail_decision.global_agi_validated is False
    assert "V6_VERIFICATION_NOT_PASSED" in v6_fail_decision.reasons

    # 5. Relatório com digest bundle adulterado -> rejeitado fail-closed por recálculo V6
    tampered_digest_bundle = replace(
        valid_recovery_report.canonical_digest_bundle,
        bundle_digest_sha256="0" * 64,
    )
    tampered_report = replace(
        valid_recovery_report,
        canonical_digest_bundle=tampered_digest_bundle,
    )
    tampered_decision = gate.evaluate_db_asi_bundle(
        valid_bundle,
        recovery_determinism_report=tampered_report,
        now=1_700_000_000,
    )
    assert tampered_decision.status == AssuranceGateStatus.FAILED
    assert tampered_decision.protocol_assurance_passed is False
    assert tampered_decision.global_agi_validated is False
    assert REASON_V6_RECOVERY_VERIFICATION_FAILED in tampered_decision.reasons
    assert "V6_CANONICAL_DIGEST_MISMATCH" in tampered_decision.reasons

    # 6. Relatório forjado alegando PASS com Nível 3 falho -> rejeitado por V6
    forged_report = replace(
        valid_recovery_report,
        level3_crash_mid_recovery_idempotent=False,
        verdict=RecoveryVerdict.PASS,
    )
    forged_decision = gate.evaluate_db_asi_bundle(
        valid_bundle,
        recovery_report=forged_report,
        now=1_700_000_000,
    )
    assert forged_decision.status == AssuranceGateStatus.FAILED
    assert forged_decision.protocol_assurance_passed is False
    assert forged_decision.global_agi_validated is False
    assert REASON_V6_RECOVERY_VERIFICATION_FAILED in forged_decision.reasons
    assert "V6_LEVEL3_CRASH_MID_RECOVERY_FAILED" in forged_decision.reasons

    # 7. Relatório DB-T30/V6 íntegro com 3/3 níveis PASS -> aprovado no escopo do protocolo
    ok_decision = gate.evaluate_db_asi_bundle(
        valid_bundle,
        recovery_determinism_report=valid_recovery_report,
        now=1_700_000_000,
    )
    assert ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert ok_decision.protocol_assurance_passed is True
    assert ok_decision.global_agi_validated is False
    assert ok_decision.metadata["db_t30_recovery_verified"] is True
    assert ok_decision.metadata["db_t30_v6_verified"] is True
    assert ok_decision.metadata["db_t30_level1_mvcc_equivalent"] is True
    assert ok_decision.metadata["db_t30_level2_jcs_bitwise_equal"] is True
    assert ok_decision.metadata["db_t30_level3_crash_mid_recovery_idempotent"] is True
    assert ok_decision.metadata["db_t30_crash_id"] == valid_recovery_report.crash_id
    assert ok_decision.metadata["db_t30_recovered_seq"] == valid_recovery_report.recovered_seq

    alias_ok_decision = gate.evaluate_db_asi_bundle(
        valid_bundle,
        recovery_report=_build_valid_db_t30_recovery_report(),
        now=1_700_000_000,
    )
    assert alias_ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert alias_ok_decision.protocol_assurance_passed is True
    assert alias_ok_decision.global_agi_validated is False


# =============================================================================
# Cobertura Completa dos 15 Invariantes `DB-ASI-I01..I15`
# =============================================================================


def test_complete_bundle_satisfies_all_15_db_asi_invariants() -> None:
    engine = AacaDbArchEngine()
    assert isinstance(engine, DbAsiEngineProtocol)

    bundle = _build_complete_bundle()
    verdict = evaluate_db_asi_architecture(bundle)

    assert verdict.verified is True
    assert verdict.status == DbAsiVerdictStatus.VERIFIED
    assert len(verdict.invariants_satisfied) == REQUIRED_DB_ASI_INVARIANT_COUNT
    assert verdict.invariants_violated == ()
    assert verdict.reason_codes == ()
    validate_db_arch_schema("DbAsiEnforcementVerdict", verdict.to_dict())


def test_db_asi_invariant_reason_codes_match_canonical_v12_titles() -> None:
    """Garante paridade 1:1 entre `DB_ASI_INVARIANT_REASON_CODES` e `DB_ASI_INVARIANT_TITLES` (v1.2)."""
    assert isinstance(DB_ASI_INVARIANT_REASON_CODES, MappingProxyType)
    assert set(DB_ASI_INVARIANT_REASON_CODES.keys()) == set(DbAsiInvariantId)
    assert len(DB_ASI_INVARIANT_REASON_CODES) == REQUIRED_DB_ASI_INVARIANT_COUNT
    assert len(set(DB_ASI_INVARIANT_REASON_CODES.values())) == REQUIRED_DB_ASI_INVARIANT_COUNT

    for inv_id in DbAsiInvariantId:
        title = DB_ASI_INVARIANT_TITLES[inv_id]
        normalized_title = re.sub(r"[^A-Za-z0-9]+", "_", title).strip("_").upper()
        expected_prefix = inv_id.value.replace("-", "_")
        expected_code = f"{expected_prefix}_{normalized_title}_FAILED"
        assert DB_ASI_INVARIANT_REASON_CODES[inv_id] == expected_code


@pytest.mark.parametrize("missing_invariant", list(DbAsiInvariantId))
def test_every_single_db_asi_invariant_is_enforced_fail_closed(
    missing_invariant: DbAsiInvariantId,
) -> None:
    bundle = _build_complete_bundle()
    attestations = dict(bundle.invariant_attestations)
    attestations[missing_invariant] = False
    degraded = replace(bundle, invariant_attestations=attestations, declared_digest=None)

    verdict = evaluate_db_asi_architecture(degraded)
    assert verdict.verified is False
    assert missing_invariant in verdict.invariants_violated
    assert missing_invariant not in verdict.invariants_satisfied
    assert DB_ASI_INVARIANT_REASON_CODES[missing_invariant] in verdict.reason_codes


def test_structural_violations_across_partition_isolation_lp_jcs_o0_and_maturity() -> None:
    bundle = _build_complete_bundle()

    # DB-ASI-I08 (Isolation Correctness): isolamento inferior a SERIALIZABLE em control_ctx
    authority = CommitSequenceAuthority(
        partition_id="control-p0",
        durability_profile=DurabilityProfile.REPLICATED_CONTROL_PLANE,
    )
    with pytest.raises(AacaDbArchError) as iso_exc:
        authority.authorize_commit(
            tx_id="tx-snap",
            partition_id="control-p0",
            isolation_level=IsolationLevel.SNAPSHOT,
            commit_seq=MonotonicSeq(1, 1),
            lp_commit_seq=MonotonicSeq(1, 1),
            fencing_token=1,
            durability_mechanisms=(DurabilityMechanism.QUORUM_REPLICATED_WAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
            idempotency_payload_pr=_build_valid_o0_i15_payload_pr("tx-snap"),
            acir_anchor_seq=MonotonicSeq(1, 1),
        )
    assert iso_exc.value.reason_code == "CONTROL_CTX_REQUIRES_SERIALIZABLE"

    non_serializable_bundle = replace(
        bundle,
        isolation_level=IsolationLevel.SNAPSHOT,
        declared_digest=None,
    )
    non_serializable_verdict = evaluate_db_asi_architecture(non_serializable_bundle)
    assert non_serializable_verdict.verified is False
    assert DbAsiInvariantId.DB_ASI_I08 in non_serializable_verdict.invariants_violated
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I08]
        in non_serializable_verdict.reason_codes
    )

    # DB-ASI-I04 (Snapshot Consistency): divergência commit_seq != lp_commit_seq e monotonicidade
    with pytest.raises(ErrStaleCommitSeq):
        authority.authorize_commit(
            tx_id="tx-lp-div",
            partition_id="control-p0",
            isolation_level=IsolationLevel.SERIALIZABLE,
            commit_seq=MonotonicSeq(1, 2),
            lp_commit_seq=MonotonicSeq(1, 3),
            fencing_token=1,
            durability_mechanisms=(DurabilityMechanism.QUORUM_REPLICATED_WAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
            idempotency_payload_pr=_build_valid_o0_i15_payload_pr("tx-lp-div"),
            acir_anchor_seq=MonotonicSeq(1, 2),
        )

    divergent_lp_receipt = replace(
        bundle.commit_receipts[1],
        lp_commit_seq=MonotonicSeq(protocol_epoch=1, commit_seq=99),
    )
    divergent_lp_bundle = replace(
        bundle,
        commit_receipts=(bundle.commit_receipts[0], divergent_lp_receipt),
        declared_digest=None,
    )
    divergent_lp_verdict = evaluate_db_asi_architecture(divergent_lp_bundle)
    assert divergent_lp_verdict.verified is False
    assert DbAsiInvariantId.DB_ASI_I04 in divergent_lp_verdict.invariants_violated
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I04]
        in divergent_lp_verdict.reason_codes
    )

    # DB-ASI-I11 (Replication Consistency): regressão de fencing_token bloqueada
    regressed_fencing_receipt = replace(
        bundle.commit_receipts[1],
        fencing_token=0,
    )
    regressed_fencing_bundle = replace(
        bundle,
        commit_receipts=(bundle.commit_receipts[0], regressed_fencing_receipt),
        declared_digest=None,
    )
    regressed_fencing_verdict = evaluate_db_asi_architecture(regressed_fencing_bundle)
    assert regressed_fencing_verdict.verified is False
    assert regressed_fencing_verdict.status == DbAsiVerdictStatus.REJECTED
    assert DbAsiInvariantId.DB_ASI_I11 in regressed_fencing_verdict.invariants_violated
    assert "ERR_STALE_COMMIT_SEQ" in regressed_fencing_verdict.reason_codes
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I11]
        in regressed_fencing_verdict.reason_codes
    )

    # DB-ASI-I12 (Partition Ownership): roteamento para partição incorreta -> ErrWrongPartition
    with pytest.raises(ErrWrongPartition) as part_exc:
        authority.authorize_commit(
            tx_id="tx-wrong-part",
            partition_id="control-p999",
            isolation_level=IsolationLevel.SERIALIZABLE,
            commit_seq=MonotonicSeq(1, 1),
            lp_commit_seq=MonotonicSeq(1, 1),
            fencing_token=1,
            durability_mechanisms=(DurabilityMechanism.QUORUM_REPLICATED_WAL,),
            recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
            idempotency_payload_pr=_build_valid_o0_i15_payload_pr("tx-wrong-part"),
            acir_anchor_seq=MonotonicSeq(1, 1),
        )
    assert part_exc.value.reason_code == "ERR_WRONG_PARTITION"

    wrong_partition_bundle = replace(
        bundle,
        partition_id="control-p999",
        declared_digest=None,
    )
    wrong_partition_verdict = evaluate_db_asi_architecture(wrong_partition_bundle)
    assert wrong_partition_verdict.verified is False
    assert wrong_partition_verdict.status == DbAsiVerdictStatus.REJECTED
    assert DbAsiInvariantId.DB_ASI_I12 in wrong_partition_verdict.invariants_violated
    assert "ERR_WRONG_PARTITION" in wrong_partition_verdict.reason_codes
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I12]
        in wrong_partition_verdict.reason_codes
    )

    # DB-ASI-I07 (ACID Contract): StrictJSON + JCS determinístico, O0 × DB-ASI e schema Draft 2020-12
    parsed = parse_db_arch_strict_json('{"b": 1, "a": 2}')
    assert compute_db_arch_jcs_digest(parsed) == compute_db_arch_jcs_digest({"a": 2, "b": 1})
    with pytest.raises(AacaDbArchError):
        parse_db_arch_strict_json('{"dup": 1, "dup": 2}')

    tampered_receipt = replace(bundle.commit_receipts[0], canonical_digest="f" * 64)
    tampered_bundle = replace(
        bundle,
        commit_receipts=(tampered_receipt, bundle.commit_receipts[1]),
        declared_digest=None,
    )
    tampered_verdict = evaluate_db_asi_architecture(tampered_bundle)
    assert tampered_verdict.verified is False
    assert tampered_verdict.status == DbAsiVerdictStatus.REJECTED
    assert DbAsiInvariantId.DB_ASI_I07 in tampered_verdict.invariants_violated
    assert "COMMIT_RECEIPT_DIGEST_MISMATCH" in tampered_verdict.reason_codes
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I07] in tampered_verdict.reason_codes
    )

    # Reconciliação O0 × DB-ASI falha quando fingerprint O0-I15 diverge ou há conflito -> viola DB-ASI-I07
    bad_rec = O0ReconciliationRecord(
        o0_invariant_id="O0-I15",
        db_asi_invariant_id=DbAsiInvariantId.DB_ASI_I12,
        reconciliation_class=O0ReconciliationClass.CONFLICT_FAIL_CLOSED,
        idempotency_fingerprint="0" * 64,
        verified=False,
    )
    ok_o0, _fp, reasons_o0 = reconcile_o0_with_db_asi((bad_rec,), bundle.o0_i15_payload_pr)
    assert ok_o0 is False
    assert any("o0_conflict_fail_closed" in r for r in reasons_o0)

    o0_fail_bundle = replace(bundle, o0_reconciliations=(bad_rec,), declared_digest=None)
    o0_fail_verdict = evaluate_db_asi_architecture(o0_fail_bundle)
    assert o0_fail_verdict.verified is False
    assert DbAsiInvariantId.DB_ASI_I07 in o0_fail_verdict.invariants_violated
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I07] in o0_fail_verdict.reason_codes
    )

    # DB-ASI-I13 (Recovery Correctness): inflação de overall_maturity e desacoplamento do consumidor
    inflated_mv = DbAsiMaturityVector(
        durability_recoverability=1,
        serializable_authority=4,
        monotonic_reclaim=4,
        partition_isolation=4,
        o0_reconciliation=4,
        acir_audit_anchoring=4,
        invariants_verified_count=15,
        overall_maturity=4,
    )
    inflated_bundle = replace(bundle, maturity_vector=inflated_mv, declared_digest=None)
    inflated_verdict = evaluate_db_asi_architecture(inflated_bundle)
    assert inflated_verdict.verified is False
    assert DbAsiInvariantId.DB_ASI_I13 in inflated_verdict.invariants_violated
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I13] in inflated_verdict.reason_codes
    )

    uncoupled_bundle = replace(bundle, consumer_gate_coupled=False, declared_digest=None)
    uncoupled_verdict = evaluate_db_asi_architecture(uncoupled_bundle)
    assert uncoupled_verdict.verified is False
    assert DbAsiInvariantId.DB_ASI_I13 in uncoupled_verdict.invariants_violated
    assert (
        DB_ASI_INVARIANT_REASON_CODES[DbAsiInvariantId.DB_ASI_I13] in uncoupled_verdict.reason_codes
    )


def test_monotonic_seq_and_snapshot_entry_reject_invalid_types() -> None:
    with pytest.raises(AacaDbArchError):
        MonotonicSeq(protocol_epoch=True, commit_seq=1)  # type: ignore[arg-type]
    with pytest.raises(AacaDbArchError):
        MonotonicSeq(protocol_epoch=0, commit_seq=-1)
    with pytest.raises(ErrWallClockComparisonProhibited):
        SnapshotWatermarkEntry(snapshot_id="s1", seq=12345)  # type: ignore[arg-type]

    # Confirma também preservação de schema do veredito e cópia defensiva
    assert len(AACA_DB_ARCH_SCHEMAS) == 5
    receipt = _build_complete_bundle().commit_receipts[0]
    assert isinstance(receipt, CommitReceipt)
    raw = copy.deepcopy(receipt.to_dict())
    validate_db_arch_schema("CommitReceipt", raw)
    wm = _build_complete_bundle().safe_reclaim_watermark
    assert isinstance(wm, SafeReclaimWatermark)
    validate_db_arch_schema("SafeReclaimWatermark", wm.to_dict())


def test_failover_f3_scales_linearly_on_large_log() -> None:
    """Comprova exatidão determinística de `lost_commits`/`rpo` e ausência de regressão quadrática em 5.000 registros."""
    from arkhe_runtime.aaca_db_arch_adversarial_runner import HermeticDbArchEngine

    class _CountingStr(str):
        comparisons: int = 0

        def __eq__(self, other: object) -> bool:
            type(self).comparisons += 1
            return super().__eq__(other)

        def __hash__(self) -> int:
            return super().__hash__()

    record_count = 5_000
    committed_records = tuple(_CountingStr(f"commit-rec-{idx:05d}") for idx in range(record_count))

    for engine in (AacaDbArchEngine(), HermeticDbArchEngine()):
        _CountingStr.comparisons = 0
        result_first = engine.execute_failover_f3(committed_records=committed_records, seed=101)
        comparisons = _CountingStr.comparisons
        result_second = engine.execute_failover_f3(committed_records=committed_records, seed=101)

        assert result_first == result_second
        assert result_first["committed_count"] == record_count
        assert result_first["recovered_count"] == record_count
        assert result_first["lost_commits"] == 0
        assert result_first["rpo"] == 0
        assert result_first["primary_crashed"] is True
        assert result_first["promoted_epoch"] == (101 % 97) + 2

        # Pré-indexação com set garante O(N + M) em vez de O(N * M) (~12,5M comparações)
        assert comparisons <= record_count * 4, (
            f"Regressão quadrática detectada em {type(engine).__name__}.execute_failover_f3(): "
            f"{comparisons} comparações para {record_count} registros"
        )

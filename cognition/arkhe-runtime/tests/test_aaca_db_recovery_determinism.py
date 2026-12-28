"""Suíte consumidora do verificador `recovery_determinism` (`DB-T30`, Seção 8.1) + `V6`.

Valida os 3 níveis de determinismo de recuperação, passividade estrita da
`RecoveryAuthority`, reuso exclusivo de `aema_p30_primitives.jcs_canonicalize_aema`,
contratos JSON Schema Draft 2020-12 e verificação independente `V6`.

Testes consumidores que falham imediatamente caso o mecanismo correspondente seja deletado:
- `test_db_t30_level2_jcs_bitwise_equality_detects_envelope_drift` (Nível 2 JCS bit-a-bit)
- `test_db_t30_level3_crash_mid_recovery_idempotence_converges_l1_l2` (Nível 3 crash mid-recovery)
- `test_db_t30_recovery_authority_remains_passive_without_reauthorization` (`RecoveryAuthority` passiva)
"""

from __future__ import annotations

import copy
from dataclasses import FrozenInstanceError, replace
from typing import Any

import pytest
from arkhe_runtime import aema_p30_primitives
from arkhe_runtime.aaca_db_recovery_contracts import (
    AACA_DB_RECOVERY_SCHEMAS,
    AACA_DB_RECOVERY_VERSION,
    DB_T30_SPEC_ID,
    LEVEL1_REQUIRED_RUNS,
    AacaDbRecoveryError,
    CrashState,
    MvccSnapshot,
    RecoveredLogicalState,
    RecoveryAuthorityMode,
    RecoveryAuthorityProtocol,
    RecoveryAuthorityViolationError,
    RecoveryRunOutput,
    RecoveryVerdict,
    WalEntry,
    WalRecordOp,
    get_db_recovery_schema,
    list_db_recovery_schema_names,
)
from arkhe_runtime.aaca_db_recovery_verifier import (
    DeterministicWalRecoveryEngine,
    IndependentV6RecoveryVerifier,
    PassiveRecoveryAuthority,
    RecoveryDeterminismVerifier,
    audit_recovery_determinism_report_v6,
    build_canonical_evidence_digest_bundle,
    validate_db_recovery_schema,
    verify_recovery_determinism,
    verify_recovery_determinism_db_t30,
)
from jsonschema import Draft202012Validator, ValidationError

_SHA_A = "a" * 64
_SHA_B = "b" * 64
_SHA_C = "c" * 64
_SHA_D = "d" * 64
_SHA_E = "e" * 64
_SHA_F = "f" * 64


def _build_canonical_crash_state() -> CrashState:
    """Constrói `CrashState` realista com checkpoint, WAL MVCC, `O0-I19`, `O0-I20`, `CommitReceipt` e `Effect Ledger`."""
    wal_entries = (
        WalEntry(seq=11, tx_id="tx-01", op=WalRecordOp.PUT, key="account:alpha", value=150),
        WalEntry(seq=12, tx_id="tx-01", op=WalRecordOp.PUT, key="policy:mode", value="strict"),
        WalEntry(seq=13, tx_id="tx-01", op=WalRecordOp.COMMIT, commit_seq=13),
        WalEntry(seq=14, tx_id="tx-02", op=WalRecordOp.PUT, key="account:alpha", value=9999),
        WalEntry(seq=15, tx_id="tx-02", op=WalRecordOp.ABORT),
        WalEntry(seq=16, tx_id="tx-03", op=WalRecordOp.PUT, key="account:beta", value=42),
        WalEntry(seq=17, tx_id="tx-03", op=WalRecordOp.DELETE, key="temp:ephemeral"),
        WalEntry(seq=18, tx_id="tx-03", op=WalRecordOp.COMMIT, commit_seq=18),
        # Transação em voo no momento do crash (sem COMMIT) — deve ser descartada
        WalEntry(seq=19, tx_id="tx-inflight", op=WalRecordOp.PUT, key="account:alpha", value=-1),
    )

    o0_i19_envelopes = (
        {
            "envelope_type": "O0-I19",
            "envelope_id": "o0-i19-001",
            "tx_id": "tx-01",
            "commit_seq": 13,
            "policy_decision_digest": _SHA_A,
            "signer_key_id": "key-control-01",
            "signature_hex": _SHA_B,
            "issued_at_utc": "2026-12-25T10:00:00Z",
        },
    )

    o0_i20_envelopes = (
        {
            "envelope_type": "O0-I20",
            "chain_id": "chain-001",
            "tx_id": "tx-03",
            "commit_seq": 18,
            "transform_digest_sha256": _SHA_C,
            "delivery_digest_sha256": _SHA_D,
            "provider_receipt_digest_sha256": _SHA_E,
            "verification_status": "VERIFIED",
            "signature_hex": _SHA_F,
            "verified_at_utc": "2026-12-25T10:01:00Z",
        },
    )

    commit_receipts = (
        {
            "receipt_id": "rcpt-013",
            "tx_id": "tx-01",
            "commit_seq": 13,
            "state_root_sha256": _SHA_A,
            "issued_at_utc": "2026-12-25T10:00:01Z",
        },
        {
            "receipt_id": "rcpt-018",
            "tx_id": "tx-03",
            "commit_seq": 18,
            "state_root_sha256": _SHA_C,
            "issued_at_utc": "2026-12-25T10:01:01Z",
        },
    )

    effect_ledger_records = (
        {
            "effect_id": "eff-001",
            "tx_id": "tx-03",
            "commit_seq": 18,
            "state": "COMMIT",
            "idempotency_fingerprint_sha256": _SHA_D,
            "recorded_at_utc": "2026-12-25T10:01:02Z",
        },
    )

    return CrashState(
        crash_id="crash-db-t30-001",
        checkpoint_seq=10,
        checkpoint_kv=(
            ("account:alpha", 100),
            ("temp:ephemeral", "to-be-deleted"),
        ),
        wal_entries=wal_entries,
        o0_i19_envelopes=o0_i19_envelopes,
        o0_i20_envelopes=o0_i20_envelopes,
        commit_receipts=commit_receipts,
        effect_ledger_records=effect_ledger_records,
        captured_at_utc="2026-12-25T10:05:00Z",
    )


# =============================================================================
# 1. Caminho Nominal Completo (`DB-T30` 3 Níveis + Passividade + `V6`)
# =============================================================================


def test_db_t30_full_three_level_verification_passes_and_validates_schemas() -> None:
    """Executa DB-T30 nominal e comprova PASS nos 3 níveis, passividade e V6."""
    crash_state = _build_canonical_crash_state()
    report = verify_recovery_determinism(
        crash_state,
        verified_at_utc="2026-12-25T12:00:00Z",
    )

    assert report.spec_id == DB_T30_SPEC_ID
    assert report.schema_version == AACA_DB_RECOVERY_VERSION
    assert report.verdict == RecoveryVerdict.PASS
    assert report.recovered_seq == 18
    assert report.level1_runs_executed == LEVEL1_REQUIRED_RUNS
    assert report.level1_mvcc_equivalent is True
    assert report.level2_jcs_bitwise_equal is True
    assert report.level3_crash_mid_recovery_idempotent is True
    assert report.passive_recovery_only is True
    assert report.v6_verified is True
    assert report.reason_codes == ()
    assert report.canonical_digest_bundle is not None
    assert len(report.level3_cut_results) >= 3
    assert all(
        cut.l1_equivalent and cut.l2_bitwise_equal and cut.passive_preserved
        for cut in report.level3_cut_results
    )
    assert report.v6_result.v6_verified is True
    assert report.v6_result.schema_valid is True
    assert (
        report.v6_result.recomputed_bundle_digest_sha256
        == report.canonical_digest_bundle.bundle_digest_sha256
    )

    # Valida relatório contra JSON Schema Draft 2020-12
    validate_db_recovery_schema("RecoveryDeterminismReport", report.to_dict())
    validate_db_recovery_schema(
        "CanonicalEvidenceDigestBundle",
        report.canonical_digest_bundle.to_dict(),
    )


def test_db_t30_level1_mvcc_snapshots_cover_all_commit_seqs_up_to_recovered_seq() -> None:
    """Confirma reconstrução MVCC exata para cada `commit_seq <= recovered_seq`."""
    crash_state = _build_canonical_crash_state()
    engine = DeterministicWalRecoveryEngine()
    authority = PassiveRecoveryAuthority()
    out = engine.recover(crash_state, authority=authority)

    assert out.logical_state.recovered_seq == 18
    assert out.logical_state.committed_tx_ids == ("tx-01", "tx-03")
    assert out.logical_state.discarded_tx_ids == ("tx-02", "tx-inflight")

    snap_10 = out.logical_state.snapshot_for_seq(10)
    snap_13 = out.logical_state.snapshot_for_seq(13)
    snap_18 = out.logical_state.snapshot_for_seq(18)
    assert snap_10 is not None
    assert snap_13 is not None
    assert snap_18 is not None

    assert snap_10.as_mapping() == {"account:alpha": 100, "temp:ephemeral": "to-be-deleted"}
    assert snap_13.as_mapping() == {
        "account:alpha": 150,
        "policy:mode": "strict",
        "temp:ephemeral": "to-be-deleted",
    }
    assert snap_18.as_mapping() == {
        "account:alpha": 150,
        "account:beta": 42,
        "policy:mode": "strict",
    }
    assert out.logical_state.kv_mapping() == snap_18.as_mapping()


# =============================================================================
# 2. Testes Consumidores Obrigatórios (Falham ao Deletar o Mecanismo)
# =============================================================================


def test_db_t30_level2_jcs_bitwise_equality_detects_envelope_drift(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: drift em envelope assinado (`O0-I20`) falha o Nível 2.

    Também verifica explicitamente que `aema_p30_primitives.jcs_canonicalize_aema` é
    invocado diretamente (sem reimplementação local de JCS).
    """
    jcs_calls = 0
    original_jcs = aema_p30_primitives.jcs_canonicalize_aema

    def _spied_jcs(payload: Any, **kwargs: Any) -> bytes:
        nonlocal jcs_calls
        jcs_calls += 1
        return original_jcs(payload, **kwargs)

    monkeypatch.setattr(aema_p30_primitives, "jcs_canonicalize_aema", _spied_jcs)

    class _DriftingLevel2Engine(DeterministicWalRecoveryEngine):
        def __init__(self) -> None:
            self._recover_calls = 0

        def recover(
            self,
            crash_state: CrashState,
            *,
            authority: RecoveryAuthorityProtocol,
        ) -> RecoveryRunOutput:
            self._recover_calls += 1
            base = super().recover(crash_state, authority=authority)
            if self._recover_calls == 2:
                # Estado lógico L1 permanece idêntico, mas envelope assinado O0-I20 sofre drift de 1 bit
                drifted_i20 = [copy.deepcopy(dict(item)) for item in base.o0_i20_envelopes]
                drifted_i20[0]["signature_hex"] = "0" + drifted_i20[0]["signature_hex"][1:]
                return replace(base, o0_i20_envelopes=tuple(drifted_i20))
            return base

    crash_state = _build_canonical_crash_state()
    report = verify_recovery_determinism(
        crash_state,
        engine=_DriftingLevel2Engine(),
        verified_at_utc="2026-12-25T12:00:00Z",
    )

    assert jcs_calls > 0, "Verificador deve reutilizar aema_p30_primitives.jcs_canonicalize_aema"
    assert report.level1_mvcc_equivalent is True
    assert report.level2_jcs_bitwise_equal is False
    assert report.verdict == RecoveryVerdict.FAIL
    assert any("LEVEL2_JCS_BITWISE_DRIFT" in code for code in report.reason_codes)


def test_db_t30_level3_crash_mid_recovery_idempotence_converges_l1_l2() -> None:
    """Teste consumidor obrigatório: valida injeção de crash mid-recovery (Nível 3) e detecção de não-convergência."""
    crash_state = _build_canonical_crash_state()

    # Parte A: motor determinístico converge ≡_{L1,L2} em todos os pontos de corte
    ok_report = verify_recovery_determinism(
        crash_state,
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert ok_report.level3_crash_mid_recovery_idempotent is True
    assert len(ok_report.level3_cut_results) >= 3
    assert ok_report.verdict == RecoveryVerdict.PASS

    # Parte B: motor que diverge após crash mid-recovery em um ponto de corte específico deve falhar Nível 3
    class _NonIdempotentMidRecoveryEngine(DeterministicWalRecoveryEngine):
        def crash_mid_recovery(
            self,
            crash_state: CrashState,
            *,
            cut_point_index: int,
            cut_label: str,
            authority: RecoveryAuthorityProtocol,
        ) -> CrashState:
            mid = super().crash_mid_recovery(
                crash_state,
                cut_point_index=cut_point_index,
                cut_label=cut_label,
                authority=authority,
            )
            if cut_point_index == 1:
                # Corrompe um registro de Effect Ledger somente após crash mid-recovery
                mutated_ledger = [copy.deepcopy(dict(r)) for r in mid.effect_ledger_records]
                mutated_ledger[0]["state"] = "RECONCILIATION_REQUIRED"
                return replace(mid, effect_ledger_records=tuple(mutated_ledger))
            return mid

    fail_report = verify_recovery_determinism(
        crash_state,
        engine=_NonIdempotentMidRecoveryEngine(),
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert fail_report.level1_mvcc_equivalent is True
    assert fail_report.level2_jcs_bitwise_equal is True
    assert fail_report.level3_crash_mid_recovery_idempotent is False
    assert fail_report.verdict == RecoveryVerdict.FAIL
    assert any(
        cut.cut_point_index == 1 and not cut.l2_bitwise_equal
        for cut in fail_report.level3_cut_results
    )
    assert any("LEVEL3_L2_JCS_CONVERGENCE_DRIFT" in code for code in fail_report.reason_codes)


def test_db_t30_recovery_authority_remains_passive_without_reauthorization() -> None:
    """Teste consumidor obrigatório: `RecoveryAuthority` jamais pode reautorizar despacho externo."""
    # Parte A: chamada direta à PassiveRecoveryAuthority falha fail-closed
    authority = PassiveRecoveryAuthority()
    assert authority.mode == RecoveryAuthorityMode.PASSIVE_ONLY
    with pytest.raises(RecoveryAuthorityViolationError) as exc_info:
        authority.authorize_external_dispatch(
            effect_id="eff-001",
            target_ref="external://payment-gateway/tx-03",
            payload_digest_sha256=_SHA_D,
        )
    assert exc_info.value.reason_code == "RECOVERY_AUTHORITY_REAUTHORIZATION_FORBIDDEN"
    assert authority.emitted_reauthorizations == ()
    assert len(authority.reauthorization_attempts) == 1

    # Parte B: motor que tenta reautorizar efeito externo durante recuperação é bloqueado
    class _ReauthorizingEngine(DeterministicWalRecoveryEngine):
        def recover(
            self,
            crash_state: CrashState,
            *,
            authority: RecoveryAuthorityProtocol,
        ) -> RecoveryRunOutput:
            authority.authorize_external_dispatch(
                effect_id="eff-001",
                target_ref="external://dispatch",
                payload_digest_sha256=_SHA_D,
            )
            return super().recover(crash_state, authority=authority)

    crash_state = _build_canonical_crash_state()
    blocked_report = verify_recovery_determinism(
        crash_state,
        engine=_ReauthorizingEngine(),
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert blocked_report.passive_recovery_only is False
    assert blocked_report.verdict == RecoveryVerdict.FAIL
    assert any(
        "RECOVERY_AUTHORITY_REAUTHORIZATION_FORBIDDEN" in code
        for code in blocked_report.reason_codes
    )

    # Parte C: autoridade permissiva injetada (que emite token) também é rejeitada fail-closed
    class _UnsafePermissiveAuthority:
        def __init__(self) -> None:
            self._emitted: list[str] = []
            self._attempts: list[str] = []

        @property
        def mode(self) -> RecoveryAuthorityMode:
            return RecoveryAuthorityMode.PASSIVE_ONLY

        @property
        def emitted_reauthorizations(self) -> tuple[str, ...]:
            return tuple(self._emitted)

        @property
        def reauthorization_attempts(self) -> tuple[str, ...]:
            return tuple(self._attempts)

        def authorize_external_dispatch(
            self,
            *,
            effect_id: str,
            target_ref: str,
            payload_digest_sha256: str,
        ) -> str:
            token = f"reauth:{effect_id}"
            self._attempts.append(effect_id)
            self._emitted.append(token)
            return token

    permissive_report = verify_recovery_determinism(
        crash_state,
        engine=_ReauthorizingEngine(),
        authority_factory=_UnsafePermissiveAuthority,
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert permissive_report.passive_recovery_only is False
    assert permissive_report.verdict == RecoveryVerdict.FAIL
    assert "RECOVERY_AUTHORITY_EMITTED_REAUTHORIZATION" in permissive_report.reason_codes


# =============================================================================
# 3. Falhas Fail-Closed de Nível 1, Nível 2 (JCS NFC/Ordem), Nível 3 e `V6`
# =============================================================================


def test_db_t30_level1_detects_mvcc_snapshot_drift_across_three_runs() -> None:
    """Divergência em snapshot intermediário (`commit_seq < recovered_seq`) falha Nível 1."""

    class _SnapshotDriftEngine(DeterministicWalRecoveryEngine):
        def __init__(self) -> None:
            self._calls = 0

        def recover(
            self,
            crash_state: CrashState,
            *,
            authority: RecoveryAuthorityProtocol,
        ) -> RecoveryRunOutput:
            self._calls += 1
            out = super().recover(crash_state, authority=authority)
            if self._calls == 3:
                mutated_snaps = list(out.logical_state.snapshots)
                # Altera apenas snapshot de commit_seq=13 mantendo kv_state final igual
                mutated_snaps[1] = MvccSnapshot(
                    commit_seq=13,
                    entries=(
                        ("account:alpha", 151),
                        ("policy:mode", "strict"),
                        ("temp:ephemeral", "to-be-deleted"),
                    ),
                )
                drifted_state = RecoveredLogicalState(
                    recovered_seq=out.logical_state.recovered_seq,
                    kv_state=out.logical_state.kv_state,
                    snapshots=tuple(mutated_snaps),
                    committed_tx_ids=out.logical_state.committed_tx_ids,
                    discarded_tx_ids=out.logical_state.discarded_tx_ids,
                )
                return replace(out, logical_state=drifted_state)
            return out

    report = verify_recovery_determinism(
        _build_canonical_crash_state(),
        engine=_SnapshotDriftEngine(),
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert report.level1_mvcc_equivalent is False
    assert report.verdict == RecoveryVerdict.FAIL
    assert any("LEVEL1_MVCC_SNAPSHOT_VALUE_DRIFT" in code for code in report.reason_codes)


def test_db_t30_level2_jcs_invariant_to_key_order_and_unicode_nfc() -> None:
    """JCS via `jcs_canonicalize_aema` garante SHA-256 idêntico para mesma semântica em ordem distinta e NFC/NFD."""
    bundle_a = build_canonical_evidence_digest_bundle(
        o0_i19_envelopes=[{"b": 2, "a": "caf\u00e9"}],
        o0_i20_envelopes=[{"z": True, "m": [1, 2]}],
        commit_receipts=[{"tx": "t1", "seq": 13}],
        effect_ledger_records=[{"state": "COMMIT", "id": "e1"}],
    )
    bundle_b = build_canonical_evidence_digest_bundle(
        o0_i19_envelopes=[{"a": "cafe\u0301", "b": 2}],
        o0_i20_envelopes=[{"m": [1, 2], "z": True}],
        commit_receipts=[{"seq": 13, "tx": "t1"}],
        effect_ledger_records=[{"id": "e1", "state": "COMMIT"}],
    )
    assert bundle_a == bundle_b


def test_db_t30_level3_fails_closed_when_fewer_than_two_cut_points() -> None:
    """Nível 3 exige múltiplos pontos de corte (`>= 2`); 1 único ponto falha fail-closed."""

    class _SingleCutEngine(DeterministicWalRecoveryEngine):
        def list_mid_recovery_cut_points(
            self,
            crash_state: CrashState,
        ) -> tuple[tuple[int, str], ...]:
            return ((0, "only_one_cut"),)

    report = verify_recovery_determinism(
        _build_canonical_crash_state(),
        engine=_SingleCutEngine(),
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert report.level3_crash_mid_recovery_idempotent is False
    assert report.v6_verified is False
    assert report.verdict == RecoveryVerdict.FAIL
    assert "LEVEL3_INSUFFICIENT_CUT_POINTS" in report.reason_codes
    assert "V6_INSUFFICIENT_LEVEL3_CUT_POINTS" in report.reason_codes


def test_db_t30_v6_independent_verifier_detects_tampered_bundle_and_inconsistent_verdict() -> None:
    """Verificador independente `V6` detecta adulteração do digest bundle ou veredito forjado."""
    crash_state = _build_canonical_crash_state()
    engine = DeterministicWalRecoveryEngine()
    baseline_output = engine.recover(crash_state, authority=PassiveRecoveryAuthority())
    valid_report = verify_recovery_determinism(
        crash_state,
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    assert valid_report.canonical_digest_bundle is not None

    v6 = IndependentV6RecoveryVerifier()

    # 1. Adulteração do bundle_digest_sha256
    tampered_bundle = replace(
        valid_report.canonical_digest_bundle,
        bundle_digest_sha256="0" * 64,
    )
    tampered_report = replace(valid_report, canonical_digest_bundle=tampered_bundle)
    v6_res = v6.verify(
        crash_state=crash_state,
        baseline_output=baseline_output,
        report=tampered_report,
    )
    assert v6_res.v6_verified is False
    assert "V6_CANONICAL_DIGEST_MISMATCH" in v6_res.reason_codes

    # 2. Relatório forjado alegando PASS apesar de passive_recovery_only=False
    forged_pass = replace(
        valid_report,
        passive_recovery_only=False,
        verdict=RecoveryVerdict.PASS,
    )
    v6_forged = v6.verify(
        crash_state=crash_state,
        baseline_output=baseline_output,
        report=forged_pass,
    )
    assert v6_forged.v6_verified is False
    assert "V6_PASS_VERDICT_WITH_FAILED_LEVEL" in v6_forged.reason_codes


# =============================================================================
# 4. Contratos Imutáveis e Catálogo JSON Schema Draft 2020-12
# =============================================================================


def test_db_t30_contracts_are_immutable_and_all_schemas_valid_draft_2020_12() -> None:
    """Valida meta-schema Draft 2020-12, `additionalProperties: false` e imutabilidade."""
    names = list_db_recovery_schema_names()
    assert names == (
        "CrashState",
        "RecoveredLogicalState",
        "CanonicalEvidenceDigestBundle",
        "RecoveryDeterminismReport",
    )
    for name in names:
        schema = get_db_recovery_schema(name)
        Draft202012Validator.check_schema(schema)
        assert schema["additionalProperties"] is False
        assert name in AACA_DB_RECOVERY_SCHEMAS

    crash_state = _build_canonical_crash_state()
    with pytest.raises(FrozenInstanceError):
        crash_state.crash_id = "mutated"  # type: ignore[misc]

    # Campo extra deve ser rejeitado por `additionalProperties: false`
    crash_dict = crash_state.to_dict()
    crash_dict["unexpected_extra_field"] = True
    with pytest.raises(ValidationError):
        validate_db_recovery_schema("CrashState", crash_dict)

    # Menos de 3 execuções no Nível 1 é rejeitado no construtor do verificador
    with pytest.raises(AacaDbRecoveryError) as exc_info:
        RecoveryDeterminismVerifier(level1_runs=2)
    assert exc_info.value.reason_code == "INVALID_LEVEL1_RUN_COUNT"


def test_db_t30_entrypoint_and_v6_audit_helper_enforce_3_of_3_levels_fail_closed() -> None:
    """Confirma que `verify_recovery_determinism_db_t30` + `audit_recovery_determinism_report_v6` enforçam 3/3 níveis e `V6`."""
    crash_state = _build_canonical_crash_state()
    report = verify_recovery_determinism_db_t30(
        crash_state,
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    ok, reasons = audit_recovery_determinism_report_v6(report)
    assert ok is True
    assert reasons == ()

    # Falha fechada em tipo inválido
    bad_ok, bad_reasons = audit_recovery_determinism_report_v6({"verdict": "PASS"})
    assert bad_ok is False
    assert "invalid_db_t30_recovery_report_type" in bad_reasons

    # Falha fechada em adulteração de digest bundle mesmo com flags PASS
    assert report.canonical_digest_bundle is not None
    tampered = replace(
        report,
        canonical_digest_bundle=replace(
            report.canonical_digest_bundle,
            bundle_digest_sha256="0" * 64,
        ),
    )
    tampered_ok, tampered_reasons = audit_recovery_determinism_report_v6(tampered)
    assert tampered_ok is False
    assert "V6_CANONICAL_DIGEST_MISMATCH" in tampered_reasons


def test_recovery_preserves_order_and_scales_linearly_on_large_wal() -> None:
    """Comprova ordem determinística, digest JCS/SHA-256 e ausência de regressão quadrática em 5.000 entradas WAL."""

    class _CountingStr(str):
        comparisons: int = 0

        def __eq__(self, other: object) -> bool:
            type(self).comparisons += 1
            return super().__eq__(other)

        def __hash__(self) -> int:
            return super().__hash__()

    wal_entries: list[WalEntry] = []
    expected_committed: list[str] = []
    expected_discarded_set: set[str] = set()
    seq = 1

    # 1. Commits pré-checkpoint (<= 500), incluindo duplicatas para validar deduplicação determinística
    for idx in range(400):
        tx_id = _CountingStr(f"tx-pre-{idx:04d}")
        wal_entries.append(WalEntry(seq=seq, tx_id=tx_id, op=WalRecordOp.COMMIT, commit_seq=seq))
        expected_committed.append(str(tx_id))
        seq += 1
    for idx in range(100):
        tx_id = _CountingStr(f"tx-pre-{idx:04d}")
        wal_entries.append(WalEntry(seq=seq, tx_id=tx_id, op=WalRecordOp.COMMIT, commit_seq=100))
        seq += 1

    checkpoint_seq = 500

    # 2. Commits pós-checkpoint em espaço limitado de chaves (1.500 PUT + 1.500 COMMIT = 3.000 entradas)
    for idx in range(1_500):
        tx_id = _CountingStr(f"tx-post-{idx:04d}")
        slot_key = f"slot:{idx % 8}"
        wal_entries.append(
            WalEntry(seq=seq, tx_id=tx_id, op=WalRecordOp.PUT, key=slot_key, value=idx)
        )
        seq += 1
        wal_entries.append(WalEntry(seq=seq, tx_id=tx_id, op=WalRecordOp.COMMIT, commit_seq=seq))
        expected_committed.append(str(tx_id))
        seq += 1

    # 3. Transações abortadas (1.000 entradas, incluindo 100 ABORTs duplicados)
    for idx in range(900):
        tx_id = _CountingStr(f"tx-abort-{idx:04d}")
        wal_entries.append(WalEntry(seq=seq, tx_id=tx_id, op=WalRecordOp.ABORT))
        expected_discarded_set.add(str(tx_id))
        seq += 1
    for idx in range(100):
        tx_id = _CountingStr(f"tx-abort-{idx:04d}")
        wal_entries.append(WalEntry(seq=seq, tx_id=tx_id, op=WalRecordOp.ABORT))
        seq += 1

    # 4. Transações em voo sem COMMIT/ABORT (500 entradas -> descartadas em ordem ordenada)
    for idx in range(500):
        tx_id = _CountingStr(f"tx-inflight-{idx:04d}")
        wal_entries.append(
            WalEntry(seq=seq, tx_id=tx_id, op=WalRecordOp.PUT, key="slot:inflight", value=idx)
        )
        expected_discarded_set.add(str(tx_id))
        seq += 1

    assert len(wal_entries) == 5_000

    crash_state = CrashState(
        crash_id="crash-db-t30-scale-5000",
        checkpoint_seq=checkpoint_seq,
        checkpoint_kv=(("slot:0", -1),),
        wal_entries=tuple(wal_entries),
        o0_i19_envelopes=(),
        o0_i20_envelopes=(),
        commit_receipts=(),
        effect_ledger_records=(),
        captured_at_utc="2026-12-27T12:00:00Z",
    )

    engine = DeterministicWalRecoveryEngine()
    _CountingStr.comparisons = 0
    out_first = engine.recover(crash_state, authority=PassiveRecoveryAuthority())
    comparisons_first = _CountingStr.comparisons

    out_second = engine.recover(crash_state, authority=PassiveRecoveryAuthority())

    assert out_first.logical_state.committed_tx_ids == tuple(expected_committed)
    assert out_first.logical_state.discarded_tx_ids == tuple(sorted(expected_discarded_set))
    assert out_first.logical_state == out_second.logical_state
    assert "slot:inflight" not in out_first.logical_state.kv_mapping()
    assert aema_p30_primitives.jcs_canonicalize_aema(
        out_first.logical_state.to_dict()
    ) == aema_p30_primitives.jcs_canonicalize_aema(out_second.logical_state.to_dict())

    # Lookups O(1) por set mantêm comparações de igualdade estritamente lineares (O(W) << O(W * T))
    assert comparisons_first <= len(wal_entries) * 4, (
        f"Regressão quadrática detectada em recover(): {comparisons_first} comparações "
        f"para {len(wal_entries)} entradas WAL"
    )

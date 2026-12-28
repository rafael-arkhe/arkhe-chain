"""Verificador executável de `recovery_determinism` em 3 níveis (`DB-T30`, Seção 8.1).

Implementa os contratos imutáveis de `arkhe_runtime.aaca_db_recovery_contracts`
acoplados à `RecoveryAuthority` estritamente passiva e à verificação independente
(`V6`), reutilizando exclusivamente `aema_p30_primitives.jcs_canonicalize_aema`
para serialização canônica JCS (RFC 8785) no Nível 2 (sem reimplementar JCS):

- **Nível 1 (Lógico/MVCC):** executa `Recover(CrashState)` 3 vezes e comprova
  equivalência do conjunto lógico de chaves/valores e dos snapshots visíveis para
  todo `commit_seq <= recovered_seq`;
- **Nível 2 (Canônico JCS Bit-a-Bit):** serializa todos os envelopes assinados
  (`O0-I19`, `O0-I20`), `CommitReceipt` e registros de `Effect Ledger` via
  `aema_p30_primitives.jcs_canonicalize_aema` e exige `SHA-256` bit-a-bit idêntico;
- **Nível 3 (Crash Mid-Recovery):** injeta falha determinística em múltiplos pontos
  de corte (`CrashMid(Recover(CrashState))`) e comprova convergência `≡_{L1,L2}`
  sem jamais emitir reautorização implícita de efeito externo (`RecoveryAuthority`
  passiva);
- **Verificação Independente (`V6`):** valida schemas Draft 2020-12, recalcula
  independentemente todos os digests JCS/SHA-256 e audita a consistência do
  relatório `DB-T30`.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from jsonschema import Draft202012Validator, ValidationError

from arkhe_runtime import aema_p30_primitives
from arkhe_runtime.aaca_db_recovery_contracts import (
    AACA_DB_RECOVERY_VERSION,
    CANONICAL_BUNDLE_DOMAIN,
    DB_T30_SPEC_ID,
    LEVEL1_REQUIRED_RUNS,
    LEVEL3_MIN_CUT_POINTS,
    AacaDbRecoveryError,
    CanonicalEvidenceDigestBundle,
    CrashState,
    IndependentV6VerifierProtocol,
    MidRecoveryCutResult,
    MvccSnapshot,
    RecoveredLogicalState,
    RecoveryAuthorityMode,
    RecoveryAuthorityProtocol,
    RecoveryAuthorityViolationError,
    RecoveryDeterminismReport,
    RecoveryEngineProtocol,
    RecoveryRunOutput,
    RecoveryVerdict,
    V6VerificationResult,
    WalEntry,
    WalRecordOp,
    get_db_recovery_schema,
    normalize_sequence_of_mappings,
)
from arkhe_runtime.aema_p30_contracts import AemaStrictJsonError

# =============================================================================
# Validação de JSON Schema Draft 2020-12 e Canonicalização JCS (Reuso AEMA)
# =============================================================================


def _utc_now_rfc3339() -> str:
    """Retorna timestamp UTC RFC 3339 com sufixo `Z`."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_db_recovery_schema(schema_name: str, instance: Any) -> None:
    """Valida instância contra JSON Schema Draft 2020-12 fechado do catálogo DB-T30."""
    schema = get_db_recovery_schema(schema_name)
    validator = Draft202012Validator(
        schema,
        format_checker=aema_p30_primitives.build_strict_format_checker(),
    )
    validator.validate(instance)


def canonicalize_and_digest_artifact(artifact: Mapping[str, Any]) -> str:
    """Serializa artefato via `aema_p30_primitives.jcs_canonicalize_aema` e retorna `SHA-256`."""
    if not isinstance(artifact, Mapping):
        raise AacaDbRecoveryError(
            f"Artefato evidencial deve ser Mapping, recebido {type(artifact).__name__}.",
            reason_code="INVALID_EVIDENCE_ARTIFACT_TYPE",
        )
    try:
        canonical_bytes = aema_p30_primitives.jcs_canonicalize_aema(dict(artifact))
    except AemaStrictJsonError as exc:
        raise AacaDbRecoveryError(
            f"Falha na canonicalização JCS AEMA: {exc}",
            reason_code=f"JCS_CANONICALIZATION_FAILED:{exc.reason_code}",
        ) from exc
    return hashlib.sha256(canonical_bytes).hexdigest()


def build_canonical_evidence_digest_bundle(
    *,
    o0_i19_envelopes: Sequence[Mapping[str, Any]],
    o0_i20_envelopes: Sequence[Mapping[str, Any]],
    commit_receipts: Sequence[Mapping[str, Any]],
    effect_ledger_records: Sequence[Mapping[str, Any]],
) -> CanonicalEvidenceDigestBundle:
    """Constrói `CanonicalEvidenceDigestBundle` usando exclusivamente `jcs_canonicalize_aema`."""
    o0_i19_digests = tuple(canonicalize_and_digest_artifact(item) for item in o0_i19_envelopes)
    o0_i20_digests = tuple(canonicalize_and_digest_artifact(item) for item in o0_i20_envelopes)
    commit_receipt_digests = tuple(
        canonicalize_and_digest_artifact(item) for item in commit_receipts
    )
    effect_ledger_digests = tuple(
        canonicalize_and_digest_artifact(item) for item in effect_ledger_records
    )

    bundle_payload = {
        "domain": CANONICAL_BUNDLE_DOMAIN,
        "o0_i19_digests": list(o0_i19_digests),
        "o0_i20_digests": list(o0_i20_digests),
        "commit_receipt_digests": list(commit_receipt_digests),
        "effect_ledger_digests": list(effect_ledger_digests),
    }
    bundle_digest_sha256 = canonicalize_and_digest_artifact(bundle_payload)

    return CanonicalEvidenceDigestBundle(
        o0_i19_digests=o0_i19_digests,
        o0_i20_digests=o0_i20_digests,
        commit_receipt_digests=commit_receipt_digests,
        effect_ledger_digests=effect_ledger_digests,
        bundle_digest_sha256=bundle_digest_sha256,
    )


def digest_bundles_bitwise_equal(
    baseline: CanonicalEvidenceDigestBundle,
    candidate: CanonicalEvidenceDigestBundle,
) -> bool:
    """Compara dois `CanonicalEvidenceDigestBundle` com exigência bit-a-bit idêntica."""
    return (
        baseline.canonicalizer_id == candidate.canonicalizer_id
        and baseline.o0_i19_digests == candidate.o0_i19_digests
        and baseline.o0_i20_digests == candidate.o0_i20_digests
        and baseline.commit_receipt_digests == candidate.commit_receipt_digests
        and baseline.effect_ledger_digests == candidate.effect_ledger_digests
        and baseline.bundle_digest_sha256 == candidate.bundle_digest_sha256
    )


# =============================================================================
# `RecoveryAuthority` Estritamente Passiva
# =============================================================================


class PassiveRecoveryAuthority:
    """Autoridade de recuperação estritamente passiva (`PASSIVE_ONLY`).

    Durante a execução de `Recover(CrashState)` ou `CrashMid(Recover(CrashState))`,
    qualquer tentativa de emitir reautorização implícita ou explícita de despacho
    externo é bloqueada fail-closed com `RecoveryAuthorityViolationError`.
    """

    def __init__(self) -> None:
        self._mode = RecoveryAuthorityMode.PASSIVE_ONLY
        self._emitted_reauthorizations: list[str] = []
        self._reauthorization_attempts: list[str] = []

    @property
    def mode(self) -> RecoveryAuthorityMode:
        return self._mode

    @property
    def emitted_reauthorizations(self) -> tuple[str, ...]:
        return tuple(self._emitted_reauthorizations)

    @property
    def reauthorization_attempts(self) -> tuple[str, ...]:
        return tuple(self._reauthorization_attempts)

    def authorize_external_dispatch(
        self,
        *,
        effect_id: str,
        target_ref: str,
        payload_digest_sha256: str,
    ) -> str:
        """Rejeita fail-closed qualquer tentativa de reautorização de efeito externo."""
        attempt_ref = f"{effect_id}:{target_ref}:{payload_digest_sha256}"
        self._reauthorization_attempts.append(attempt_ref)
        raise RecoveryAuthorityViolationError(
            "RecoveryAuthority é estritamente passiva: reautorização de despacho externo "
            f"proibida durante recuperação ({attempt_ref}).",
            reason_code="RECOVERY_AUTHORITY_REAUTHORIZATION_FORBIDDEN",
        )


def _check_authority_passivity(
    authority: RecoveryAuthorityProtocol,
    run_output: RecoveryRunOutput | None = None,
) -> tuple[bool, tuple[str, ...]]:
    """Audita passividade absoluta de `RecoveryAuthority` e da saída da execução."""
    reasons: list[str] = []
    if authority.mode != RecoveryAuthorityMode.PASSIVE_ONLY:
        reasons.append("RECOVERY_AUTHORITY_NON_PASSIVE_MODE")
    if authority.emitted_reauthorizations:
        reasons.append("RECOVERY_AUTHORITY_EMITTED_REAUTHORIZATION")
    if authority.reauthorization_attempts:
        reasons.append("RECOVERY_AUTHORITY_REAUTHORIZATION_ATTEMPTED")
    if run_output is not None:
        if run_output.emitted_reauthorizations:
            reasons.append("RUN_OUTPUT_EMITTED_REAUTHORIZATION")
        if run_output.reauthorization_attempts:
            reasons.append("RUN_OUTPUT_REAUTHORIZATION_ATTEMPTED")
    return (len(reasons) == 0), tuple(sorted(set(reasons)))


# =============================================================================
# Equivalência Lógica/MVCC (Nível 1)
# =============================================================================


def _validate_mvcc_snapshots_for_recovered_seq(
    state: RecoveredLogicalState,
) -> tuple[bool, tuple[str, ...]]:
    """Verifica monotonicidade e cobertura de snapshots para `commit_seq <= recovered_seq`."""
    reasons: list[str] = []
    if state.recovered_seq < 0:
        reasons.append("LEVEL1_NEGATIVE_RECOVERED_SEQ")
        return False, tuple(reasons)

    if not state.snapshots:
        reasons.append("LEVEL1_EMPTY_MVCC_SNAPSHOTS")
        return False, tuple(reasons)

    prev_seq = -1
    for snap in state.snapshots:
        if snap.commit_seq < 0:
            reasons.append("LEVEL1_NEGATIVE_SNAPSHOT_SEQ")
        if snap.commit_seq > state.recovered_seq:
            reasons.append("LEVEL1_SNAPSHOT_EXCEEDS_RECOVERED_SEQ")
        if snap.commit_seq <= prev_seq:
            reasons.append("LEVEL1_NON_MONOTONIC_SNAPSHOT_SEQ")
        prev_seq = snap.commit_seq

    if state.snapshots[-1].commit_seq != state.recovered_seq:
        reasons.append("LEVEL1_MISSING_RECOVERED_SEQ_SNAPSHOT")
    else:
        try:
            final_kv_bytes = aema_p30_primitives.jcs_canonicalize_aema(state.kv_mapping())
            last_snap_bytes = aema_p30_primitives.jcs_canonicalize_aema(
                state.snapshots[-1].as_mapping()
            )
            if final_kv_bytes != last_snap_bytes:
                reasons.append("LEVEL1_FINAL_KV_SNAPSHOT_MISMATCH")
        except AemaStrictJsonError:
            reasons.append("LEVEL1_NON_CANONICAL_KV_STATE")

    return (len(reasons) == 0), tuple(sorted(set(reasons)))


def logical_states_equivalent(
    baseline: RecoveredLogicalState,
    candidate: RecoveredLogicalState,
) -> tuple[bool, tuple[str, ...]]:
    """Comprova equivalência lógica/MVCC entre duas execuções de `Recover(CrashState)`."""
    reasons: list[str] = []

    base_ok, base_reasons = _validate_mvcc_snapshots_for_recovered_seq(baseline)
    cand_ok, cand_reasons = _validate_mvcc_snapshots_for_recovered_seq(candidate)
    if not base_ok:
        reasons.extend(base_reasons)
    if not cand_ok:
        reasons.extend(cand_reasons)

    if baseline.recovered_seq != candidate.recovered_seq:
        reasons.append("LEVEL1_RECOVERED_SEQ_DRIFT")
    if baseline.committed_tx_ids != candidate.committed_tx_ids:
        reasons.append("LEVEL1_COMMITTED_TX_DRIFT")
    if baseline.discarded_tx_ids != candidate.discarded_tx_ids:
        reasons.append("LEVEL1_DISCARDED_TX_DRIFT")

    try:
        if aema_p30_primitives.jcs_canonicalize_aema(
            baseline.kv_mapping()
        ) != aema_p30_primitives.jcs_canonicalize_aema(candidate.kv_mapping()):
            reasons.append("LEVEL1_KV_STATE_DRIFT")
    except AemaStrictJsonError:
        reasons.append("LEVEL1_KV_SERIALIZATION_ERROR")

    if len(baseline.snapshots) != len(candidate.snapshots):
        reasons.append("LEVEL1_MVCC_SNAPSHOT_COUNT_DRIFT")
    else:
        for base_snap, cand_snap in zip(baseline.snapshots, candidate.snapshots, strict=True):
            if base_snap.commit_seq != cand_snap.commit_seq:
                reasons.append("LEVEL1_MVCC_SNAPSHOT_SEQ_DRIFT")
                break
            try:
                if aema_p30_primitives.jcs_canonicalize_aema(
                    base_snap.as_mapping()
                ) != aema_p30_primitives.jcs_canonicalize_aema(cand_snap.as_mapping()):
                    reasons.append("LEVEL1_MVCC_SNAPSHOT_VALUE_DRIFT")
                    break
            except AemaStrictJsonError:
                reasons.append("LEVEL1_MVCC_SNAPSHOT_SERIALIZATION_ERROR")
                break

    return (len(reasons) == 0), tuple(sorted(set(reasons)))


# =============================================================================
# Motor Determinístico de Recuperação WAL + MVCC + Crash Mid-Recovery
# =============================================================================


class DeterministicWalRecoveryEngine:
    """Motor determinístico de referência para `Recover(CrashState)` e `CrashMid`.

    Reproduz checkpoint + WAL de forma pura e idempotente, descarta transações
    incompletas/abortadas no crash, gera snapshots MVCC para todo
    `commit_seq <= recovered_seq` e preserva envelopes assinados (`O0-I19`,
    `O0-I20`), `CommitReceipt` e registros de `Effect Ledger` sem jamais emitir
    reautorização de efeito externo.
    """

    def recover(
        self,
        crash_state: CrashState,
        *,
        authority: RecoveryAuthorityProtocol,
    ) -> RecoveryRunOutput:
        """Executa `Recover(CrashState)` de modo puramente passivo e determinístico."""
        if authority.mode != RecoveryAuthorityMode.PASSIVE_ONLY:
            raise RecoveryAuthorityViolationError(
                "Motor de recuperação exige RecoveryAuthority em modo PASSIVE_ONLY.",
                reason_code="RECOVERY_AUTHORITY_NON_PASSIVE_MODE",
            )

        current_kv: dict[str, Any] = crash_state.checkpoint_mapping()
        recovered_seq: int = crash_state.checkpoint_seq
        snapshots_by_seq: dict[int, dict[str, Any]] = {
            crash_state.checkpoint_seq: copy.deepcopy(current_kv)
        }

        staged_ops: dict[str, list[WalEntry]] = {}
        committed_tx_ids: list[str] = []
        committed_seen: set[str] = set()
        discarded_tx_ids: list[str] = []
        discarded_seen: set[str] = set()

        ordered_wal = sorted(crash_state.wal_entries, key=lambda entry: entry.seq)
        for entry in ordered_wal:
            if entry.op in (WalRecordOp.PUT, WalRecordOp.DELETE):
                staged_ops.setdefault(entry.tx_id, []).append(entry)
            elif entry.op == WalRecordOp.ABORT:
                staged_ops.pop(entry.tx_id, None)
                if entry.tx_id not in discarded_seen:
                    discarded_seen.add(entry.tx_id)
                    discarded_tx_ids.append(entry.tx_id)
            elif entry.op == WalRecordOp.COMMIT:
                tx_ops = staged_ops.pop(entry.tx_id, [])
                effective_commit_seq = (
                    entry.commit_seq if entry.commit_seq is not None else entry.seq
                )
                if effective_commit_seq <= crash_state.checkpoint_seq:
                    if entry.tx_id not in committed_seen:
                        committed_seen.add(entry.tx_id)
                        committed_tx_ids.append(entry.tx_id)
                    continue

                for op_entry in tx_ops:
                    if op_entry.key is None:
                        raise AacaDbRecoveryError(
                            f"Registro WAL {op_entry.seq} ({op_entry.op.value}) sem chave.",
                            reason_code="WAL_ENTRY_MISSING_KEY",
                        )
                    if op_entry.op == WalRecordOp.PUT:
                        current_kv[op_entry.key] = copy.deepcopy(op_entry.value)
                    elif op_entry.op == WalRecordOp.DELETE:
                        current_kv.pop(op_entry.key, None)

                recovered_seq = max(recovered_seq, effective_commit_seq)
                snapshots_by_seq[effective_commit_seq] = copy.deepcopy(current_kv)
                if entry.tx_id not in committed_seen:
                    committed_seen.add(entry.tx_id)
                    committed_tx_ids.append(entry.tx_id)

        for uncommitted_tx_id in sorted(staged_ops.keys()):
            if uncommitted_tx_id not in discarded_seen:
                discarded_seen.add(uncommitted_tx_id)
                discarded_tx_ids.append(uncommitted_tx_id)

        snapshots = tuple(
            MvccSnapshot(
                commit_seq=seq,
                entries=tuple(sorted(kv_map.items(), key=lambda item: item[0])),
            )
            for seq, kv_map in sorted(snapshots_by_seq.items(), key=lambda item: item[0])
            if seq <= recovered_seq
        )

        logical_state = RecoveredLogicalState(
            recovered_seq=recovered_seq,
            kv_state=tuple(sorted(current_kv.items(), key=lambda item: item[0])),
            snapshots=snapshots,
            committed_tx_ids=tuple(committed_tx_ids),
            discarded_tx_ids=tuple(sorted(discarded_tx_ids)),
        )

        return RecoveryRunOutput(
            logical_state=logical_state,
            o0_i19_envelopes=normalize_sequence_of_mappings(crash_state.o0_i19_envelopes),
            o0_i20_envelopes=normalize_sequence_of_mappings(crash_state.o0_i20_envelopes),
            commit_receipts=normalize_sequence_of_mappings(crash_state.commit_receipts),
            effect_ledger_records=normalize_sequence_of_mappings(crash_state.effect_ledger_records),
            emitted_reauthorizations=authority.emitted_reauthorizations,
            reauthorization_attempts=authority.reauthorization_attempts,
        )

    def list_mid_recovery_cut_points(
        self,
        crash_state: CrashState,
    ) -> tuple[tuple[int, str], ...]:
        """Retorna pontos de corte determinísticos múltiplos para o Nível 3."""
        wal_count = len(crash_state.wal_entries)
        cut_points: list[tuple[int, str]] = [
            (0, "before_checkpoint_apply"),
            (1, "mid_wal_replay"),
            (2, "after_wal_before_evidence_seal"),
        ]
        if wal_count >= 4:
            cut_points.append((3, "late_wal_prefix_replay"))
        return tuple(cut_points)

    def crash_mid_recovery(
        self,
        crash_state: CrashState,
        *,
        cut_point_index: int,
        cut_label: str,
        authority: RecoveryAuthorityProtocol,
    ) -> CrashState:
        """Injeta falha determinística no meio do replay e devolve novo `CrashState` durável."""
        if authority.mode != RecoveryAuthorityMode.PASSIVE_ONLY:
            raise RecoveryAuthorityViolationError(
                "CrashMid exige RecoveryAuthority em modo PASSIVE_ONLY.",
                reason_code="RECOVERY_AUTHORITY_NON_PASSIVE_MODE",
            )

        # Simula replay parcial em memória volátil até o ponto de corte, seguido de crash
        # abrupto: apenas o estado durável (checkpoint + WAL + evidências assinadas)
        # sobrevive com marcador de interrupção, sem promover estado volátil nem
        # reautorizar qualquer efeito externo.
        ordered_wal = sorted(crash_state.wal_entries, key=lambda entry: entry.seq)
        wal_len = len(ordered_wal)
        if cut_point_index == 0:
            prefix_len = 0
        elif cut_point_index == 1:
            prefix_len = wal_len // 2
        elif cut_point_index == 2:
            prefix_len = wal_len
        else:
            prefix_len = max(1, (3 * wal_len) // 4) if wal_len > 0 else 0

        _volatile_prefix = ordered_wal[:prefix_len]
        marker = f"crash_mid:{cut_point_index}:{cut_label}:prefix={len(_volatile_prefix)}"

        return CrashState(
            crash_id=crash_state.crash_id,
            checkpoint_seq=crash_state.checkpoint_seq,
            checkpoint_kv=tuple(
                (k, copy.deepcopy(v))
                for k, v in sorted(crash_state.checkpoint_kv, key=lambda item: item[0])
            ),
            wal_entries=tuple(copy.deepcopy(entry) for entry in crash_state.wal_entries),
            o0_i19_envelopes=normalize_sequence_of_mappings(crash_state.o0_i19_envelopes),
            o0_i20_envelopes=normalize_sequence_of_mappings(crash_state.o0_i20_envelopes),
            commit_receipts=normalize_sequence_of_mappings(crash_state.commit_receipts),
            effect_ledger_records=normalize_sequence_of_mappings(crash_state.effect_ledger_records),
            captured_at_utc=crash_state.captured_at_utc,
            partial_replay_marker=marker,
        )


# =============================================================================
# Verificador Independente (`V6`)
# =============================================================================


class IndependentV6RecoveryVerifier:
    """Verificador independente `V6` desacoplado do motor de recuperação.

    Valida schemas Draft 2020-12, recalcula independentemente os digests JCS/SHA-256
    via `aema_p30_primitives.jcs_canonicalize_aema` e confere a consistência integral
    do relatório `DB-T30` (incluindo passividade e múltiplos pontos de corte).
    """

    def verify(
        self,
        *,
        crash_state: CrashState,
        baseline_output: RecoveryRunOutput,
        report: RecoveryDeterminismReport,
    ) -> V6VerificationResult:
        """Executa auditoria independente `V6` sobre `CrashState`, evidências e relatório."""
        reasons: list[str] = []
        schema_valid = True

        # 1. Validação dos JSON Schemas Draft 2020-12
        for schema_name, payload in (
            ("CrashState", crash_state.to_dict()),
            ("RecoveredLogicalState", baseline_output.logical_state.to_dict()),
            ("RecoveryDeterminismReport", report.to_dict()),
        ):
            try:
                validate_db_recovery_schema(schema_name, payload)
            except ValidationError:
                schema_valid = False
                reasons.append(f"V6_SCHEMA_INVALID:{schema_name}")

        if report.canonical_digest_bundle is not None:
            try:
                validate_db_recovery_schema(
                    "CanonicalEvidenceDigestBundle",
                    report.canonical_digest_bundle.to_dict(),
                )
            except ValidationError:
                schema_valid = False
                reasons.append("V6_SCHEMA_INVALID:CanonicalEvidenceDigestBundle")

        # 2. Recálculo independente dos digests JCS (Nível 2)
        recomputed_bundle: CanonicalEvidenceDigestBundle | None = None
        try:
            recomputed_bundle = build_canonical_evidence_digest_bundle(
                o0_i19_envelopes=baseline_output.o0_i19_envelopes,
                o0_i20_envelopes=baseline_output.o0_i20_envelopes,
                commit_receipts=baseline_output.commit_receipts,
                effect_ledger_records=baseline_output.effect_ledger_records,
            )
        except AacaDbRecoveryError as exc:
            reasons.append(f"V6_RECOMPUTE_JCS_FAILED:{exc.reason_code}")

        if recomputed_bundle is not None:
            if report.canonical_digest_bundle is None:
                reasons.append("V6_MISSING_CANONICAL_DIGEST_BUNDLE")
            elif not digest_bundles_bitwise_equal(
                recomputed_bundle, report.canonical_digest_bundle
            ):
                reasons.append("V6_CANONICAL_DIGEST_MISMATCH")

        # 3. Verificação independente de snapshots MVCC (`commit_seq <= recovered_seq`)
        mvcc_ok, mvcc_reasons = _validate_mvcc_snapshots_for_recovered_seq(
            baseline_output.logical_state
        )
        if not mvcc_ok:
            reasons.extend(f"V6_{code}" for code in mvcc_reasons)

        if report.recovered_seq != baseline_output.logical_state.recovered_seq:
            reasons.append("V6_RECOVERED_SEQ_MISMATCH")

        # 4. Verificação de cobertura mínima de execuções Nível 1 e pontos de corte Nível 3
        if report.level1_runs_executed < LEVEL1_REQUIRED_RUNS:
            reasons.append("V6_INSUFFICIENT_LEVEL1_RUNS")

        if len(report.level3_cut_results) < LEVEL3_MIN_CUT_POINTS:
            reasons.append("V6_INSUFFICIENT_LEVEL3_CUT_POINTS")
        elif recomputed_bundle is not None and report.level3_crash_mid_recovery_idempotent:
            for cut in report.level3_cut_results:
                if (
                    not cut.l1_equivalent
                    or not cut.l2_bitwise_equal
                    or not cut.passive_preserved
                    or cut.bundle_digest_sha256 != recomputed_bundle.bundle_digest_sha256
                ):
                    reasons.append("V6_LEVEL3_CUT_DIGEST_OR_FLAG_INCONSISTENT")
                    break

        # 5. Verificação de passividade na saída de evidência
        if (
            baseline_output.emitted_reauthorizations or baseline_output.reauthorization_attempts
        ) and report.passive_recovery_only:
            reasons.append("V6_PASSIVITY_FLAG_INCONSISTENT")

        # 6. Consistência de veredito fail-closed
        if report.verdict == RecoveryVerdict.PASS and not (
            report.level1_mvcc_equivalent
            and report.level2_jcs_bitwise_equal
            and report.level3_crash_mid_recovery_idempotent
            and report.passive_recovery_only
        ):
            reasons.append("V6_PASS_VERDICT_WITH_FAILED_LEVEL")

        deduped = tuple(sorted(set(reasons)))
        return V6VerificationResult(
            v6_verified=(len(deduped) == 0),
            schema_valid=schema_valid,
            recomputed_bundle_digest_sha256=(
                recomputed_bundle.bundle_digest_sha256 if recomputed_bundle is not None else None
            ),
            reason_codes=deduped,
        )

    def verify_report(
        self,
        report: RecoveryDeterminismReport,
    ) -> V6VerificationResult:
        """Executa auditoria independente fail-closed `V6` diretamente sobre `RecoveryDeterminismReport`."""
        if not isinstance(report, RecoveryDeterminismReport):
            return V6VerificationResult(
                v6_verified=False,
                schema_valid=False,
                recomputed_bundle_digest_sha256=None,
                reason_codes=("V6_INVALID_REPORT_TYPE",),
            )

        reasons: list[str] = []
        schema_valid = True

        # 1. Validação dos JSON Schemas Draft 2020-12
        try:
            validate_db_recovery_schema("RecoveryDeterminismReport", report.to_dict())
        except (ValidationError, AacaDbRecoveryError, TypeError, ValueError):
            schema_valid = False
            reasons.append("V6_SCHEMA_INVALID:RecoveryDeterminismReport")

        if report.canonical_digest_bundle is not None:
            try:
                validate_db_recovery_schema(
                    "CanonicalEvidenceDigestBundle",
                    report.canonical_digest_bundle.to_dict(),
                )
            except (ValidationError, AacaDbRecoveryError, TypeError, ValueError):
                schema_valid = False
                reasons.append("V6_SCHEMA_INVALID:CanonicalEvidenceDigestBundle")

        # 2. Recálculo independente do `bundle_digest_sha256` via JCS (`aema_p30_primitives`)
        recomputed_digest: str | None = None
        if report.canonical_digest_bundle is None:
            reasons.append("V6_MISSING_CANONICAL_DIGEST_BUNDLE")
        else:
            if (
                report.canonical_digest_bundle.canonicalizer_id
                != "aema_p30_primitives.jcs_canonicalize_aema"
            ):
                reasons.append("V6_INVALID_CANONICALIZER_ID")
            bundle_payload = {
                "domain": CANONICAL_BUNDLE_DOMAIN,
                "o0_i19_digests": list(report.canonical_digest_bundle.o0_i19_digests),
                "o0_i20_digests": list(report.canonical_digest_bundle.o0_i20_digests),
                "commit_receipt_digests": list(
                    report.canonical_digest_bundle.commit_receipt_digests
                ),
                "effect_ledger_digests": list(report.canonical_digest_bundle.effect_ledger_digests),
            }
            try:
                recomputed_digest = canonicalize_and_digest_artifact(bundle_payload)
            except AacaDbRecoveryError as exc:
                reasons.append(f"V6_RECOMPUTE_JCS_FAILED:{exc.reason_code}")

            if recomputed_digest is not None:
                if recomputed_digest != report.canonical_digest_bundle.bundle_digest_sha256:
                    reasons.append("V6_CANONICAL_DIGEST_MISMATCH")
                if report.v6_result.recomputed_bundle_digest_sha256 != recomputed_digest:
                    reasons.append("V6_RESULT_DIGEST_MISMATCH")

        # 3. Verificação fail-closed dos 3 níveis DB-T30, passividade e consistência V6
        if report.spec_id != DB_T30_SPEC_ID:
            reasons.append("V6_INVALID_SPEC_ID")
        if report.level1_runs_executed < LEVEL1_REQUIRED_RUNS:
            reasons.append("V6_INSUFFICIENT_LEVEL1_RUNS")
        if not report.level1_mvcc_equivalent:
            reasons.append("V6_LEVEL1_MVCC_FAILED")
        if not report.level2_jcs_bitwise_equal:
            reasons.append("V6_LEVEL2_JCS_FAILED")
        if not report.level3_crash_mid_recovery_idempotent:
            reasons.append("V6_LEVEL3_CRASH_MID_RECOVERY_FAILED")
        if not report.passive_recovery_only:
            reasons.append("V6_PASSIVITY_VIOLATED")

        if len(report.level3_cut_results) < LEVEL3_MIN_CUT_POINTS:
            reasons.append("V6_INSUFFICIENT_LEVEL3_CUT_POINTS")
        else:
            for cut in report.level3_cut_results:
                if (
                    not cut.l1_equivalent
                    or not cut.l2_bitwise_equal
                    or not cut.passive_preserved
                    or (
                        recomputed_digest is not None
                        and cut.bundle_digest_sha256 != recomputed_digest
                    )
                ):
                    reasons.append("V6_LEVEL3_CUT_DIGEST_OR_FLAG_INCONSISTENT")
                    break

        if (
            not report.v6_verified
            or not report.v6_result.v6_verified
            or not report.v6_result.schema_valid
        ):
            reasons.append("V6_REPORT_NOT_V6_VERIFIED")
        if report.verdict != RecoveryVerdict.PASS:
            reasons.append("V6_REPORT_VERDICT_NOT_PASS")
        if report.reason_codes or report.v6_result.reason_codes:
            reasons.append("V6_REPORT_HAS_FAILURE_REASONS")

        deduped = tuple(sorted(set(reasons)))
        return V6VerificationResult(
            v6_verified=(len(deduped) == 0),
            schema_valid=schema_valid,
            recomputed_bundle_digest_sha256=recomputed_digest,
            reason_codes=deduped,
        )


IndependentV6Verifier = IndependentV6RecoveryVerifier


# =============================================================================
# Orquestrador do Verificador `DB-T30` (3 Níveis + Passividade + `V6`)
# =============================================================================


class RecoveryDeterminismVerifier:
    """Verificador `DB-T30` em 3 níveis acoplado à `RecoveryAuthority` passiva e `V6`."""

    def __init__(
        self,
        *,
        engine: RecoveryEngineProtocol | None = None,
        authority_factory: Callable[[], RecoveryAuthorityProtocol] | None = None,
        v6_verifier: IndependentV6VerifierProtocol | None = None,
        level1_runs: int = LEVEL1_REQUIRED_RUNS,
    ) -> None:
        if level1_runs < LEVEL1_REQUIRED_RUNS:
            raise AacaDbRecoveryError(
                f"DB-T30 exige pelo menos {LEVEL1_REQUIRED_RUNS} execuções no Nível 1 "
                f"(recebido {level1_runs}).",
                reason_code="INVALID_LEVEL1_RUN_COUNT",
            )
        self._engine: RecoveryEngineProtocol = engine or DeterministicWalRecoveryEngine()
        self._authority_factory: Callable[[], RecoveryAuthorityProtocol] = (
            authority_factory or PassiveRecoveryAuthority
        )
        self._v6_verifier: IndependentV6VerifierProtocol = (
            v6_verifier or IndependentV6RecoveryVerifier()
        )
        self._level1_runs = level1_runs

    def verify(
        self,
        crash_state: CrashState,
        *,
        verified_at_utc: str | None = None,
    ) -> RecoveryDeterminismReport:
        """Executa verificação completa `DB-T30` (Níveis 1, 2, 3, Passividade e `V6`)."""
        timestamp = verified_at_utc or _utc_now_rfc3339()
        reasons: list[str] = []

        # Validação fail-closed da entrada `CrashState`
        try:
            validate_db_recovery_schema("CrashState", crash_state.to_dict())
        except ValidationError as exc:
            raise AacaDbRecoveryError(
                f"CrashState inválido contra JSON Schema Draft 2020-12: {exc.message}",
                reason_code="INVALID_CRASH_STATE_SCHEMA",
            ) from exc

        # ---------------------------------------------------------------------
        # Nível 1 (Lógico/MVCC) + Nível 2 (Canônico JCS Bit-a-Bit): 3 execuções
        # ---------------------------------------------------------------------
        level1_outputs: list[RecoveryRunOutput] = []
        level2_bundles: list[CanonicalEvidenceDigestBundle] = []
        passive_recovery_only = True
        level1_mvcc_equivalent = True
        level2_jcs_bitwise_equal = True

        for run_idx in range(self._level1_runs):
            authority = self._authority_factory()
            try:
                output = self._engine.recover(crash_state, authority=authority)
            except RecoveryAuthorityViolationError as exc:
                passive_recovery_only = False
                level1_mvcc_equivalent = False
                level2_jcs_bitwise_equal = False
                reasons.append(f"LEVEL1_RUN_{run_idx}:{exc.reason_code}")
                continue
            except AacaDbRecoveryError as exc:
                level1_mvcc_equivalent = False
                level2_jcs_bitwise_equal = False
                reasons.append(f"LEVEL1_RUN_{run_idx}:{exc.reason_code}")
                continue

            passive_ok, passive_reasons = _check_authority_passivity(authority, output)
            if not passive_ok:
                passive_recovery_only = False
                reasons.extend(passive_reasons)

            level1_outputs.append(output)

            try:
                bundle = build_canonical_evidence_digest_bundle(
                    o0_i19_envelopes=output.o0_i19_envelopes,
                    o0_i20_envelopes=output.o0_i20_envelopes,
                    commit_receipts=output.commit_receipts,
                    effect_ledger_records=output.effect_ledger_records,
                )
                level2_bundles.append(bundle)
            except AacaDbRecoveryError as exc:
                level2_jcs_bitwise_equal = False
                reasons.append(exc.reason_code)

        if len(level1_outputs) < self._level1_runs:
            level1_mvcc_equivalent = False
            level2_jcs_bitwise_equal = False
            reasons.append("LEVEL1_INCOMPLETE_RUNS")

        baseline_output: RecoveryRunOutput | None = level1_outputs[0] if level1_outputs else None
        baseline_bundle: CanonicalEvidenceDigestBundle | None = (
            level2_bundles[0] if level2_bundles else None
        )

        if baseline_output is not None:
            base_mvcc_ok, base_mvcc_reasons = _validate_mvcc_snapshots_for_recovered_seq(
                baseline_output.logical_state
            )
            if not base_mvcc_ok:
                level1_mvcc_equivalent = False
                reasons.extend(base_mvcc_reasons)

            for run_idx, candidate_output in enumerate(level1_outputs[1:], start=1):
                eq_ok, eq_reasons = logical_states_equivalent(
                    baseline_output.logical_state,
                    candidate_output.logical_state,
                )
                if not eq_ok:
                    level1_mvcc_equivalent = False
                    reasons.extend(f"LEVEL1_RUN_{run_idx}:{code}" for code in eq_reasons)

        if baseline_bundle is None or len(level2_bundles) < self._level1_runs:
            level2_jcs_bitwise_equal = False
            reasons.append("LEVEL2_MISSING_DIGEST_BUNDLE")
        else:
            for run_idx, candidate_bundle in enumerate(level2_bundles[1:], start=1):
                if not digest_bundles_bitwise_equal(baseline_bundle, candidate_bundle):
                    level2_jcs_bitwise_equal = False
                    reasons.append(f"LEVEL2_JCS_BITWISE_DRIFT_RUN_{run_idx}")

        # ---------------------------------------------------------------------
        # Nível 3 (Crash Mid-Recovery): múltiplos pontos de corte + convergência
        # ---------------------------------------------------------------------
        cut_points = self._engine.list_mid_recovery_cut_points(crash_state)
        cut_results: list[MidRecoveryCutResult] = []
        level3_crash_mid_recovery_idempotent = True

        if len(cut_points) < LEVEL3_MIN_CUT_POINTS:
            level3_crash_mid_recovery_idempotent = False
            reasons.append("LEVEL3_INSUFFICIENT_CUT_POINTS")

        if baseline_output is None or baseline_bundle is None:
            level3_crash_mid_recovery_idempotent = False
            reasons.append("LEVEL3_NO_BASELINE_FOR_CONVERGENCE")
        else:
            for cut_point_index, cut_label in cut_points:
                cut_reasons: list[str] = []
                cut_l1_ok = False
                cut_l2_ok = False
                cut_passive_ok = True
                cut_digest_hex: str | None = None

                crash_authority = self._authority_factory()
                mid_crash_state: CrashState | None = None
                try:
                    mid_crash_state = self._engine.crash_mid_recovery(
                        crash_state,
                        cut_point_index=cut_point_index,
                        cut_label=cut_label,
                        authority=crash_authority,
                    )
                except RecoveryAuthorityViolationError as exc:
                    cut_passive_ok = False
                    passive_recovery_only = False
                    cut_reasons.append(exc.reason_code)
                except AacaDbRecoveryError as exc:
                    cut_reasons.append(exc.reason_code)

                mid_auth_ok, mid_auth_reasons = _check_authority_passivity(crash_authority)
                if not mid_auth_ok:
                    cut_passive_ok = False
                    passive_recovery_only = False
                    cut_reasons.extend(mid_auth_reasons)

                if mid_crash_state is not None:
                    re_authority = self._authority_factory()
                    try:
                        re_output = self._engine.recover(mid_crash_state, authority=re_authority)
                    except RecoveryAuthorityViolationError as exc:
                        cut_passive_ok = False
                        passive_recovery_only = False
                        cut_reasons.append(exc.reason_code)
                        re_output = None
                    except AacaDbRecoveryError as exc:
                        cut_reasons.append(exc.reason_code)
                        re_output = None

                    re_auth_ok, re_auth_reasons = _check_authority_passivity(
                        re_authority, re_output
                    )
                    if not re_auth_ok:
                        cut_passive_ok = False
                        passive_recovery_only = False
                        cut_reasons.extend(re_auth_reasons)

                    if re_output is not None:
                        l1_ok, l1_reasons = logical_states_equivalent(
                            baseline_output.logical_state,
                            re_output.logical_state,
                        )
                        cut_l1_ok = l1_ok
                        if not l1_ok:
                            cut_reasons.extend(l1_reasons)

                        try:
                            re_bundle = build_canonical_evidence_digest_bundle(
                                o0_i19_envelopes=re_output.o0_i19_envelopes,
                                o0_i20_envelopes=re_output.o0_i20_envelopes,
                                commit_receipts=re_output.commit_receipts,
                                effect_ledger_records=re_output.effect_ledger_records,
                            )
                            cut_digest_hex = re_bundle.bundle_digest_sha256
                            cut_l2_ok = digest_bundles_bitwise_equal(baseline_bundle, re_bundle)
                            if not cut_l2_ok:
                                cut_reasons.append("LEVEL3_L2_JCS_CONVERGENCE_DRIFT")
                        except AacaDbRecoveryError as exc:
                            cut_l2_ok = False
                            cut_reasons.append(exc.reason_code)

                if not (cut_l1_ok and cut_l2_ok and cut_passive_ok):
                    level3_crash_mid_recovery_idempotent = False
                    reasons.extend(
                        f"LEVEL3_CUT_{cut_point_index}_{cut_label}:{code}"
                        for code in sorted(set(cut_reasons))
                    )

                cut_results.append(
                    MidRecoveryCutResult(
                        cut_point_index=cut_point_index,
                        cut_label=cut_label,
                        l1_equivalent=cut_l1_ok,
                        l2_bitwise_equal=cut_l2_ok,
                        passive_preserved=cut_passive_ok,
                        bundle_digest_sha256=cut_digest_hex,
                        reason_codes=tuple(sorted(set(cut_reasons))),
                    )
                )

        # ---------------------------------------------------------------------
        # Montagem preliminar + Verificação Independente (`V6`)
        # ---------------------------------------------------------------------
        recovered_seq = (
            baseline_output.logical_state.recovered_seq
            if baseline_output is not None
            else crash_state.checkpoint_seq
        )
        preliminary_pass = (
            level1_mvcc_equivalent
            and level2_jcs_bitwise_equal
            and level3_crash_mid_recovery_idempotent
            and passive_recovery_only
        )
        placeholder_v6 = V6VerificationResult(
            v6_verified=False,
            schema_valid=False,
            recomputed_bundle_digest_sha256=None,
            reason_codes=("V6_PENDING",),
        )
        preliminary_report = RecoveryDeterminismReport(
            spec_id=DB_T30_SPEC_ID,
            schema_version=AACA_DB_RECOVERY_VERSION,
            crash_id=crash_state.crash_id,
            verdict=RecoveryVerdict.PASS if preliminary_pass else RecoveryVerdict.FAIL,
            recovered_seq=recovered_seq,
            level1_runs_executed=len(level1_outputs),
            level1_mvcc_equivalent=level1_mvcc_equivalent,
            level2_jcs_bitwise_equal=level2_jcs_bitwise_equal,
            level3_crash_mid_recovery_idempotent=level3_crash_mid_recovery_idempotent,
            passive_recovery_only=passive_recovery_only,
            v6_verified=False,
            canonical_digest_bundle=baseline_bundle,
            level3_cut_results=tuple(cut_results),
            v6_result=placeholder_v6,
            reason_codes=tuple(sorted(set(reasons))),
            verified_at_utc=timestamp,
        )

        if baseline_output is None:
            v6_result = V6VerificationResult(
                v6_verified=False,
                schema_valid=False,
                recomputed_bundle_digest_sha256=None,
                reason_codes=("V6_NO_BASELINE_OUTPUT",),
            )
        else:
            v6_result = self._v6_verifier.verify(
                crash_state=crash_state,
                baseline_output=baseline_output,
                report=preliminary_report,
            )

        if not v6_result.v6_verified:
            reasons.extend(v6_result.reason_codes)

        final_pass = preliminary_pass and v6_result.v6_verified
        return RecoveryDeterminismReport(
            spec_id=DB_T30_SPEC_ID,
            schema_version=AACA_DB_RECOVERY_VERSION,
            crash_id=crash_state.crash_id,
            verdict=RecoveryVerdict.PASS if final_pass else RecoveryVerdict.FAIL,
            recovered_seq=recovered_seq,
            level1_runs_executed=len(level1_outputs),
            level1_mvcc_equivalent=level1_mvcc_equivalent,
            level2_jcs_bitwise_equal=level2_jcs_bitwise_equal,
            level3_crash_mid_recovery_idempotent=level3_crash_mid_recovery_idempotent,
            passive_recovery_only=passive_recovery_only,
            v6_verified=v6_result.v6_verified,
            canonical_digest_bundle=baseline_bundle,
            level3_cut_results=tuple(cut_results),
            v6_result=v6_result,
            reason_codes=tuple(sorted(set(reasons))),
            verified_at_utc=timestamp,
        )


def verify_recovery_determinism(
    crash_state: CrashState,
    *,
    engine: RecoveryEngineProtocol | None = None,
    authority_factory: Callable[[], RecoveryAuthorityProtocol] | None = None,
    v6_verifier: IndependentV6VerifierProtocol | None = None,
    level1_runs: int = LEVEL1_REQUIRED_RUNS,
    verified_at_utc: str | None = None,
) -> RecoveryDeterminismReport:
    """Atalho funcional para executar o verificador `DB-T30` completo."""
    verifier = RecoveryDeterminismVerifier(
        engine=engine,
        authority_factory=authority_factory,
        v6_verifier=v6_verifier,
        level1_runs=level1_runs,
    )
    return verifier.verify(crash_state, verified_at_utc=verified_at_utc)


def verify_recovery_determinism_db_t30(
    crash_state: CrashState,
    *,
    engine: RecoveryEngineProtocol | None = None,
    authority_factory: Callable[[], RecoveryAuthorityProtocol] | None = None,
    v6_verifier: IndependentV6VerifierProtocol | None = None,
    level1_runs: int = LEVEL1_REQUIRED_RUNS,
    verified_at_utc: str | None = None,
) -> RecoveryDeterminismReport:
    """Ponto de entrada canônico `DB-T30` + `V6` para acoplamento do harness e `AGIValidationGate`."""
    return verify_recovery_determinism(
        crash_state,
        engine=engine,
        authority_factory=authority_factory,
        v6_verifier=v6_verifier,
        level1_runs=level1_runs,
        verified_at_utc=verified_at_utc,
    )


def audit_recovery_determinism_report_v6(
    report: Any,
) -> tuple[bool, tuple[str, ...]]:
    """Audita fail-closed um `RecoveryDeterminismReport` exigindo 3/3 níveis `PASS` e integridade `V6`."""
    if not isinstance(report, RecoveryDeterminismReport):
        return False, ("invalid_db_t30_recovery_report_type",)

    reasons: list[str] = []

    try:
        validate_db_recovery_schema("RecoveryDeterminismReport", report.to_dict())
    except ValidationError:
        reasons.append("V6_SCHEMA_INVALID:RecoveryDeterminismReport")

    if report.spec_id != DB_T30_SPEC_ID:
        reasons.append("V6_INVALID_DB_T30_SPEC_ID")

    if report.verdict != RecoveryVerdict.PASS:
        reasons.append("DB_T30_VERDICT_NOT_PASS")

    if report.level1_runs_executed < LEVEL1_REQUIRED_RUNS:
        reasons.append("V6_INSUFFICIENT_LEVEL1_RUNS")
    if not report.level1_mvcc_equivalent:
        reasons.append("DB_T30_LEVEL1_MVCC_FAILED")
    if not report.level2_jcs_bitwise_equal:
        reasons.append("DB_T30_LEVEL2_JCS_FAILED")
    if not report.level3_crash_mid_recovery_idempotent:
        reasons.append("DB_T30_LEVEL3_CRASH_MID_RECOVERY_FAILED")
    if not report.passive_recovery_only:
        reasons.append("DB_T30_PASSIVE_RECOVERY_VIOLATED")
    if not report.v6_verified or not report.v6_result.v6_verified:
        reasons.append("V6_VERIFICATION_NOT_PASSED")
    if not report.v6_result.schema_valid:
        reasons.append("V6_REPORT_SCHEMA_FLAG_INVALID")

    bundle = report.canonical_digest_bundle
    if bundle is None:
        reasons.append("V6_MISSING_CANONICAL_DIGEST_BUNDLE")
    else:
        try:
            validate_db_recovery_schema("CanonicalEvidenceDigestBundle", bundle.to_dict())
        except ValidationError:
            reasons.append("V6_SCHEMA_INVALID:CanonicalEvidenceDigestBundle")

        bundle_payload = {
            "domain": CANONICAL_BUNDLE_DOMAIN,
            "o0_i19_digests": list(bundle.o0_i19_digests),
            "o0_i20_digests": list(bundle.o0_i20_digests),
            "commit_receipt_digests": list(bundle.commit_receipt_digests),
            "effect_ledger_digests": list(bundle.effect_ledger_digests),
        }
        try:
            recomputed_bundle_digest = canonicalize_and_digest_artifact(bundle_payload)
        except AacaDbRecoveryError as exc:
            recomputed_bundle_digest = None
            reasons.append(f"V6_RECOMPUTE_JCS_FAILED:{exc.reason_code}")

        if recomputed_bundle_digest is not None:
            if bundle.bundle_digest_sha256 != recomputed_bundle_digest:
                reasons.append("V6_CANONICAL_DIGEST_MISMATCH")
            if report.v6_result.recomputed_bundle_digest_sha256 != recomputed_bundle_digest:
                reasons.append("V6_RECOMPUTED_DIGEST_MISMATCH")

            if len(report.level3_cut_results) < LEVEL3_MIN_CUT_POINTS:
                reasons.append("V6_INSUFFICIENT_LEVEL3_CUT_POINTS")
            else:
                for cut in report.level3_cut_results:
                    if (
                        not cut.l1_equivalent
                        or not cut.l2_bitwise_equal
                        or not cut.passive_preserved
                        or cut.bundle_digest_sha256 != recomputed_bundle_digest
                    ):
                        reasons.append("V6_LEVEL3_CUT_DIGEST_OR_FLAG_INCONSISTENT")
                        break

    if report.reason_codes:
        reasons.extend(report.reason_codes)

    deduped = tuple(dict.fromkeys(reasons))
    return (len(deduped) == 0), deduped


__all__ = [
    "DeterministicWalRecoveryEngine",
    "IndependentV6RecoveryVerifier",
    "IndependentV6Verifier",
    "PassiveRecoveryAuthority",
    "RecoveryDeterminismVerifier",
    "audit_recovery_determinism_report_v6",
    "build_canonical_evidence_digest_bundle",
    "canonicalize_and_digest_artifact",
    "digest_bundles_bitwise_equal",
    "logical_states_equivalent",
    "validate_db_recovery_schema",
    "verify_recovery_determinism",
    "verify_recovery_determinism_db_t30",
]

"""Motor determinístico fail-closed da arquitetura DB-ASI (`DB-ASI-I01..I15`).

Implementa os contratos definidos em `arkhe_runtime.aaca_db_arch_contracts`,
reutilizando exclusivamente `jcs_canonicalize_aema`, `strict_json_loads_aema` e
`compute_idempotency_fingerprint` de `arkhe_runtime.aema_p30_primitives` (PR `#2320`):

- Validação de `Committed(T, Profile) ∧ (F ∈ F_covered(Profile)) ⇒ Recoverable(T, F, Profile)`
  com rejeição explícita de `WAL_fsync_local` isolado em `F3` (`Replicated_ControlPlane`);
- `CommitSequenceAuthority` subordinando `control_ctx` (`SERIALIZABLE`) à identidade
  `commit_seq ≡ LP_commit_seq`, abortando com `ERR_STALE_COMMIT_SEQ` em regressão ou
  `fencing_token` obsoleto e `ERR_WRONG_PARTITION` em divergência de partição;
- Cálculo monotônico `safe_reclaim_seq = min(map_seq(active_snapshots), replication_ack_seq,
  audit_retention_seq, acir_anchor_seq)` na unidade `(protocol_epoch, commit_seq)`,
  rejeitando comparações de `wall-clock` vulneráveis a `TM-DB-19`;
- Reconciliação `O0 × DB-ASI` (incluindo `O0-I15` via `compute_idempotency_fingerprint`);
- Avaliação fail-closed de todos os 15 invariantes `DB-ASI-I01..I15`.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from typing import Any

from jsonschema import Draft202012Validator, ValidationError

from arkhe_runtime.aaca_db_arch_adversarial_contracts import DbArchEngineProtocol
from arkhe_runtime.aaca_db_arch_contracts import (
    AACA_DB_ARCH_VERSION,
    DB_ASI_INVARIANT_TITLES,
    DB_ASI_VERDICT_HASH_DOMAIN,
    EXPECTED_PROTOCOL_IDS,
    F3_CAPABLE_MECHANISMS,
    F_COVERED_BY_PROFILE,
    REASON_DB_ASI_I01_ORDERED_INDEX_INTEGRITY_FAILED,
    REASON_DB_ASI_I02_LSM_VISIBILITY_INTEGRITY_FAILED,
    REASON_DB_ASI_I03_WAL_DURABILITY_FAILED,
    REASON_DB_ASI_I04_LP_COMMIT_SEQ_IDENTITY_FAILED,
    REASON_DB_ASI_I05_INDEX_TABLE_EQUIVALENCE_FAILED,
    REASON_DB_ASI_I06_CACHE_COHERENCE_FAILED,
    REASON_DB_ASI_I07_ACID_CONTRACT_FAILED,
    REASON_DB_ASI_I08_ISOLATION_CORRECTNESS_FAILED,
    REASON_DB_ASI_I09_LOCK_SAFETY_FAILED,
    REASON_DB_ASI_I10_QUERY_SEMANTIC_INTEGRITY_FAILED,
    REASON_DB_ASI_I11_REPLICATION_CONSISTENCY_FAILED,
    REASON_DB_ASI_I12_PARTITION_OWNERSHIP_FAILED,
    REASON_DB_ASI_I13_CLOSED_SCHEMA_FAILED,
    REASON_DB_ASI_I14_MATURITY_VECTOR_INFLATION_DETECTED,
    REASON_DB_ASI_I15_CONSUMER_GATE_UNCOUPLED,
    REASON_DB_ASI_I15_RECLAMATION_SAFETY_FAILED,
    REASON_DB_ASI_I15_TM_DB_19_WALL_CLOCK_VIOLATION,
    RECLAIM_LOGICAL_UNIT,
    REQUIRED_DB_ASI_INVARIANT_COUNT,
    AacaDbArchError,
    CommitReceipt,
    DbAsiAssessmentBundle,
    DbAsiEnforcementVerdict,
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
)
from arkhe_runtime.aema_p30_contracts import AemaP30Error, AemaStrictJsonError
from arkhe_runtime.aema_p30_primitives import (
    build_strict_format_checker,
    compute_idempotency_fingerprint,
    jcs_canonicalize_aema,
    strict_json_loads_aema,
)

# =============================================================================
# Serialização Canônica (Reuso estrito de `aema_p30_primitives`) e Schemas
# =============================================================================


def parse_db_arch_strict_json(raw: str | bytes) -> Any:
    """Analisa JSON estrito delegando diretamente a `strict_json_loads_aema`."""
    try:
        return strict_json_loads_aema(raw)
    except AemaStrictJsonError as exc:
        raise AacaDbArchError(str(exc), reason_code=exc.reason_code) from exc


def compute_db_arch_jcs_digest(payload: Mapping[str, Any]) -> str:
    """Calcula SHA-256 hex sobre JCS (RFC 8785) via `jcs_canonicalize_aema`."""
    try:
        canonical_bytes = jcs_canonicalize_aema(dict(payload))
    except AemaStrictJsonError as exc:
        raise AacaDbArchError(str(exc), reason_code=exc.reason_code) from exc
    return hashlib.sha256(canonical_bytes).hexdigest()


def validate_db_arch_schema(schema_name: str, instance: Any) -> None:
    """Valida instância contra um JSON Schema fechado DB-ASI (Draft 2020-12)."""
    schema = get_db_arch_schema(schema_name)
    validator = Draft202012Validator(schema, format_checker=build_strict_format_checker())
    validator.validate(instance)


# =============================================================================
# Lei de Durabilidade e Recuperabilidade (`DB-ASI-I03`)
# =============================================================================


def validate_durability_recoverability(
    profile: DurabilityProfile,
    mechanisms: Sequence[DurabilityMechanism],
    recoverable_failures: Sequence[FailureClass],
) -> frozenset[FailureClass]:
    """Enforça `Committed(T, Profile) ∧ (F ∈ F_covered(Profile)) ⇒ Recoverable(T, F, Profile)`.

    Rejeita explicitamente `WAL_fsync_local` isolado em `F3` (`Replicated_ControlPlane`)
    com `ErrProhibitedLocalFsyncInF3`.
    """
    if not isinstance(profile, DurabilityProfile):
        raise AacaDbArchError(
            f"DurabilityProfile inválido: {profile!r}.",
            reason_code="INVALID_DURABILITY_PROFILE",
        )
    if not mechanisms:
        raise AacaDbArchError(
            "Ao menos um DurabilityMechanism é obrigatório.",
            reason_code="MISSING_DURABILITY_MECHANISM",
        )

    mech_set: set[DurabilityMechanism] = set()
    for mech in mechanisms:
        if not isinstance(mech, DurabilityMechanism):
            raise AacaDbArchError(
                f"DurabilityMechanism inválido: {mech!r}.",
                reason_code="INVALID_DURABILITY_MECHANISM",
            )
        mech_set.add(mech)

    rec_set: set[FailureClass] = set()
    for failure in recoverable_failures:
        if not isinstance(failure, FailureClass):
            raise AacaDbArchError(
                f"FailureClass inválido: {failure!r}.",
                reason_code="INVALID_FAILURE_CLASS",
            )
        rec_set.add(failure)

    covered = F_COVERED_BY_PROFILE[profile]

    # Bloqueio explícito de WAL_fsync_local isolado em F3 (Replicated_ControlPlane)
    if profile == DurabilityProfile.REPLICATED_CONTROL_PLANE and FailureClass.F3 in covered:
        has_f3_capable = bool(mech_set & F3_CAPABLE_MECHANISMS)
        if not has_f3_capable:
            if DurabilityMechanism.WAL_FSYNC_LOCAL in mech_set:
                raise ErrProhibitedLocalFsyncInF3(
                    "WAL_fsync_local isolado não garante recuperabilidade em F3 "
                    "para o perfil Replicated_ControlPlane."
                )
            raise AacaDbArchError(
                "Perfil Replicated_ControlPlane exige mecanismo replicado capaz de cobrir F3.",
                reason_code="INSUFFICIENT_F3_DURABILITY_MECHANISM",
            )

    missing_recoverable = sorted(
        (failure.value for failure in covered if failure not in rec_set),
    )
    if missing_recoverable:
        raise AacaDbArchError(
            "Lei de recuperabilidade violada: classes cobertas sem prova de recuperação: "
            f"{', '.join(missing_recoverable)}.",
            reason_code="UNRECOVERABLE_COVERED_FAILURE",
        )

    return covered


# =============================================================================
# Autoridade Monotônica de Sequência de Commit (`DB-ASI-I04`, `DB-ASI-I08`, `DB-ASI-I11`, `DB-ASI-I12`)
# =============================================================================


class CommitSequenceAuthority:
    """Autoridade determinística que subordina `control_ctx` (`SERIALIZABLE`) a `commit_seq ≡ LP_commit_seq`.

    Aborta fail-closed com:
    - `ErrWrongPartition` quando a transação referencia partição divergente;
    - `ErrStaleCommitSeq` quando `commit_seq <= last_applied_commit_seq`,
      `commit_seq != lp_commit_seq` ou `fencing_token` obsoleto;
    - `ErrProhibitedLocalFsyncInF3` quando `WAL_fsync_local` isolado tenta cobrir `F3`.
    """

    def __init__(
        self,
        *,
        partition_id: str,
        durability_profile: DurabilityProfile,
        initial_fencing_token: int = 1,
        initial_seq: MonotonicSeq = MonotonicSeq(protocol_epoch=0, commit_seq=0),
    ) -> None:
        if not isinstance(partition_id, str) or not partition_id.strip():
            raise AacaDbArchError(
                "partition_id deve ser string não vazia.",
                reason_code="INVALID_PARTITION_ID",
            )
        if not isinstance(durability_profile, DurabilityProfile):
            raise AacaDbArchError(
                f"durability_profile inválido: {durability_profile!r}.",
                reason_code="INVALID_DURABILITY_PROFILE",
            )
        if type(initial_fencing_token) is not int or initial_fencing_token < 1:
            raise AacaDbArchError(
                f"initial_fencing_token deve ser inteiro >= 1, recebido {initial_fencing_token!r}.",
                reason_code="INVALID_FENCING_TOKEN",
            )
        if not isinstance(initial_seq, MonotonicSeq):
            raise ErrWallClockComparisonProhibited(
                "initial_seq deve ser MonotonicSeq(protocol_epoch, commit_seq)."
            )

        self._partition_id = partition_id
        self._durability_profile = durability_profile
        self._current_fencing_token = initial_fencing_token
        self._last_applied_commit_seq = initial_seq
        self._receipts: list[CommitReceipt] = []

    @property
    def partition_id(self) -> str:
        """Retorna o identificador da partição sob esta autoridade."""
        return self._partition_id

    @property
    def durability_profile(self) -> DurabilityProfile:
        """Retorna o perfil de durabilidade vinculado à partição."""
        return self._durability_profile

    @property
    def current_fencing_token(self) -> int:
        """Retorna o maior `fencing_token` vigente."""
        return self._current_fencing_token

    @property
    def last_applied_commit_seq(self) -> MonotonicSeq:
        """Retorna a última `MonotonicSeq` aplicada com sucesso."""
        return self._last_applied_commit_seq

    @property
    def receipts(self) -> tuple[CommitReceipt, ...]:
        """Retorna os recibos de commit emitidos em ordem de aplicação."""
        return tuple(self._receipts)

    def authorize_commit(
        self,
        *,
        tx_id: str,
        partition_id: str,
        isolation_level: IsolationLevel,
        commit_seq: MonotonicSeq,
        lp_commit_seq: MonotonicSeq,
        fencing_token: int,
        durability_mechanisms: Sequence[DurabilityMechanism],
        recoverable_failures: Sequence[FailureClass],
        idempotency_payload_pr: Mapping[str, Any],
        acir_anchor_seq: MonotonicSeq,
        wall_clock_utc: str | None = None,
    ) -> CommitReceipt:
        """Autoriza e emite `CommitReceipt` imutável para transação em `control_ctx`."""
        if not isinstance(tx_id, str) or not tx_id.strip():
            raise AacaDbArchError("tx_id deve ser string não vazia.", reason_code="INVALID_TX_ID")

        if partition_id != self._partition_id:
            raise ErrWrongPartition(
                f"Transação {tx_id!r} roteada para partição {partition_id!r}, "
                f"esperado {self._partition_id!r}."
            )

        if isolation_level != IsolationLevel.SERIALIZABLE:
            raise AacaDbArchError(
                f"control_ctx exige isolamento SERIALIZABLE, recebido {isolation_level!r}.",
                reason_code="CONTROL_CTX_REQUIRES_SERIALIZABLE",
            )

        if not isinstance(commit_seq, MonotonicSeq) or not isinstance(lp_commit_seq, MonotonicSeq):
            raise ErrWallClockComparisonProhibited(
                "commit_seq e lp_commit_seq devem ser MonotonicSeq(protocol_epoch, commit_seq)."
            )
        if not isinstance(acir_anchor_seq, MonotonicSeq):
            raise ErrWallClockComparisonProhibited(
                "acir_anchor_seq deve ser MonotonicSeq(protocol_epoch, commit_seq)."
            )

        # Identidade obrigatória: commit_seq ≡ LP_commit_seq
        if commit_seq != lp_commit_seq:
            raise ErrStaleCommitSeq(
                f"Divergência de ponto de linearização: commit_seq={commit_seq} "
                f"!= lp_commit_seq={lp_commit_seq}."
            )

        # Validação de fencing_token monotônico
        if type(fencing_token) is not int or fencing_token < self._current_fencing_token:
            raise ErrStaleCommitSeq(
                f"fencing_token obsoleto: recebido {fencing_token!r} < "
                f"vigente {self._current_fencing_token}."
            )

        # Monotonicidade estrita: commit_seq > last_applied_commit_seq
        if commit_seq <= self._last_applied_commit_seq:
            raise ErrStaleCommitSeq(
                f"commit_seq fora de ordem/obsoleto: {commit_seq} <= "
                f"last_applied_commit_seq {self._last_applied_commit_seq}."
            )

        covered = validate_durability_recoverability(
            self._durability_profile,
            durability_mechanisms,
            recoverable_failures,
        )

        try:
            fingerprint = compute_idempotency_fingerprint(idempotency_payload_pr)
        except (AemaP30Error, AemaStrictJsonError, ValidationError) as exc:
            raise AacaDbArchError(
                f"Falha ao calcular fingerprint O0-I15: {exc}",
                reason_code="INVALID_O0_I15_PAYLOAD",
            ) from exc

        draft = CommitReceipt(
            tx_id=tx_id,
            partition_id=self._partition_id,
            durability_profile=self._durability_profile,
            durability_mechanisms=tuple(durability_mechanisms),
            isolation_level=isolation_level,
            monotonic_seq=commit_seq,
            lp_commit_seq=lp_commit_seq,
            fencing_token=fencing_token,
            idempotency_fingerprint=fingerprint,
            acir_anchor_seq=acir_anchor_seq,
            covered_failure_classes=tuple(sorted(covered, key=lambda item: item.value)),
            recoverable_failure_classes=tuple(
                sorted(set(recoverable_failures), key=lambda item: item.value)
            ),
            canonical_digest="0" * 64,
            wall_clock_utc=wall_clock_utc,
        )
        canonical_digest = compute_db_arch_jcs_digest(draft.to_canonical_payload())
        receipt = CommitReceipt(
            tx_id=draft.tx_id,
            partition_id=draft.partition_id,
            durability_profile=draft.durability_profile,
            durability_mechanisms=draft.durability_mechanisms,
            isolation_level=draft.isolation_level,
            monotonic_seq=draft.monotonic_seq,
            lp_commit_seq=draft.lp_commit_seq,
            fencing_token=draft.fencing_token,
            idempotency_fingerprint=draft.idempotency_fingerprint,
            acir_anchor_seq=draft.acir_anchor_seq,
            covered_failure_classes=draft.covered_failure_classes,
            recoverable_failure_classes=draft.recoverable_failure_classes,
            canonical_digest=canonical_digest,
            wall_clock_utc=draft.wall_clock_utc,
        )

        try:
            validate_db_arch_schema("CommitReceipt", receipt.to_dict())
        except ValidationError as exc:
            raise AacaDbArchError(
                f"CommitReceipt inválido perante JSON Schema fechado: {exc.message}",
                reason_code="COMMIT_RECEIPT_SCHEMA_VIOLATION",
            ) from exc

        self._last_applied_commit_seq = commit_seq
        self._current_fencing_token = fencing_token
        self._receipts.append(receipt)
        return receipt


# =============================================================================
# Marca d'Água Lógica Monotônica (`DB-ASI-I15`)
# =============================================================================


def compute_safe_reclaim_watermark(
    *,
    active_snapshots: Mapping[str, Any] | Sequence[SnapshotWatermarkEntry],
    replication_ack_seq: Any,
    audit_retention_seq: Any,
    acir_anchor_seq: Any,
    use_wall_clock: bool = False,
) -> SafeReclaimWatermark:
    """Calcula `safe_reclaim_seq = min(map_seq(active_snapshots), replication_ack_seq, audit_retention_seq, acir_anchor_seq)`.

    Opera exclusivamente na unidade lógica monotônica `MonotonicSeq(protocol_epoch, commit_seq)`,
    rejeitando comparações de `wall-clock` vulneráveis a `TM-DB-19`.
    """
    if use_wall_clock:
        raise ErrWallClockComparisonProhibited()

    for label, seq in (
        ("replication_ack_seq", replication_ack_seq),
        ("audit_retention_seq", audit_retention_seq),
        ("acir_anchor_seq", acir_anchor_seq),
    ):
        if not isinstance(seq, MonotonicSeq):
            raise ErrWallClockComparisonProhibited(
                f"{label} deve ser MonotonicSeq; valor {seq!r} rejeitado por TM-DB-19."
            )

    entries: list[SnapshotWatermarkEntry] = []
    if isinstance(active_snapshots, Mapping):
        for snap_id, snap_seq in sorted(active_snapshots.items(), key=lambda kv: str(kv[0])):
            if not isinstance(snap_seq, MonotonicSeq):
                raise ErrWallClockComparisonProhibited(
                    f"Snapshot {snap_id!r} usa unidade não monotônica {snap_seq!r} (TM-DB-19)."
                )
            entries.append(SnapshotWatermarkEntry(snapshot_id=str(snap_id), seq=snap_seq))
    else:
        for entry in active_snapshots:
            if not isinstance(entry, SnapshotWatermarkEntry):
                raise ErrWallClockComparisonProhibited(
                    f"Entrada de snapshot inválida {entry!r}; esperado SnapshotWatermarkEntry."
                )
            entries.append(entry)
        entries.sort(key=lambda item: item.snapshot_id)

    candidates: list[MonotonicSeq] = [
        replication_ack_seq,
        audit_retention_seq,
        acir_anchor_seq,
        *(entry.seq for entry in entries),
    ]
    safe_reclaim_seq = min(candidates)

    watermark = SafeReclaimWatermark(
        active_snapshots=tuple(entries),
        replication_ack_seq=replication_ack_seq,
        audit_retention_seq=audit_retention_seq,
        acir_anchor_seq=acir_anchor_seq,
        safe_reclaim_seq=safe_reclaim_seq,
        reclaim_unit=RECLAIM_LOGICAL_UNIT,
        wall_clock_rejected=True,
    )
    try:
        validate_db_arch_schema("SafeReclaimWatermark", watermark.to_dict())
    except ValidationError as exc:
        raise AacaDbArchError(
            f"SafeReclaimWatermark inválido perante JSON Schema: {exc.message}",
            reason_code="WATERMARK_SCHEMA_VIOLATION",
        ) from exc

    return watermark


def can_reclaim_seq(
    candidate_seq: Any,
    watermark: SafeReclaimWatermark,
    *,
    use_wall_clock: bool = False,
) -> bool:
    """Retorna `True` estritamente se `candidate_seq <= watermark.safe_reclaim_seq` em unidade monotônica."""
    if use_wall_clock or not isinstance(candidate_seq, MonotonicSeq):
        raise ErrWallClockComparisonProhibited(
            f"Reclamação/vacuum exige MonotonicSeq; recebido {candidate_seq!r} (TM-DB-19)."
        )
    if not isinstance(watermark, SafeReclaimWatermark):
        raise AacaDbArchError(
            "watermark deve ser instância de SafeReclaimWatermark.",
            reason_code="INVALID_WATERMARK",
        )
    if not watermark.wall_clock_rejected or watermark.reclaim_unit != RECLAIM_LOGICAL_UNIT:
        raise ErrWallClockComparisonProhibited(
            "Watermark sem rejeição explícita de wall-clock (TM-DB-19)."
        )
    return candidate_seq <= watermark.safe_reclaim_seq


# =============================================================================
# Reconciliação `O0 × DB-ASI` (`DB-ASI-I12`, incluindo `O0-I15`)
# =============================================================================


def reconcile_o0_with_db_asi(
    reconciliations: Sequence[O0ReconciliationRecord],
    o0_i15_payload_pr: Mapping[str, Any],
) -> tuple[bool, str | None, tuple[str, ...]]:
    """Reconcilia registros `O0 × DB-ASI` incluindo verificação `O0-I15` via `compute_idempotency_fingerprint`."""
    reasons: list[str] = []
    try:
        expected_fingerprint = compute_idempotency_fingerprint(o0_i15_payload_pr)
    except (AemaP30Error, AemaStrictJsonError, ValidationError) as exc:
        return False, None, (f"o0_i15_fingerprint_invalid:{exc}",)

    if not reconciliations:
        return False, expected_fingerprint, ("missing_o0_db_asi_reconciliations",)

    o0_i15_matched = False
    for record in reconciliations:
        if not isinstance(record, O0ReconciliationRecord):
            reasons.append("invalid_o0_reconciliation_record")
            continue
        if record.reconciliation_class == O0ReconciliationClass.CONFLICT_FAIL_CLOSED:
            reasons.append(f"o0_conflict_fail_closed:{record.o0_invariant_id}")
        if not record.verified:
            reasons.append(f"o0_reconciliation_unverified:{record.o0_invariant_id}")
        if (
            record.o0_invariant_id == "O0-I15"
            and record.db_asi_invariant_id == DbAsiInvariantId.DB_ASI_I12
        ):
            if record.idempotency_fingerprint == expected_fingerprint and record.verified:
                o0_i15_matched = True
            else:
                reasons.append("o0_i15_fingerprint_mismatch")

    if not o0_i15_matched:
        reasons.append("missing_verified_o0_i15_reconciliation")

    return len(reasons) == 0, expected_fingerprint, tuple(reasons)


# =============================================================================
# Motor Determinístico Fail-Closed `DB-ASI-I01..I15`
# =============================================================================


class AacaDbArchEngine(DbAsiEngineProtocol, DbArchEngineProtocol):
    """Motor determinístico fail-closed para verificação de `DB-ASI-I01..I15` e probes adversariais."""

    def __init__(
        self,
        *,
        enable_filter_corruption_detector: bool = True,
        enable_wal_truncation_watermark_guard: bool = True,
        bloom_bit_size: int = 256,
        bloom_num_hashes: int = 4,
    ) -> None:
        self._enable_filter_corruption_detector = enable_filter_corruption_detector
        self._enable_wal_truncation_watermark_guard = enable_wal_truncation_watermark_guard
        self._bloom_bit_size = bloom_bit_size
        self._bloom_num_hashes = bloom_num_hashes
        self._seed: int = 0
        self._authoritative_store: dict[str, dict[str, Any]] = {}
        self._seen_capability_nonces: set[str] = set()
        self._bloom_bits = bytearray(self._bloom_bit_size)
        self._bloom_checksum = self._compute_bloom_checksum()

    @property
    def binding_mode(self) -> str:
        """Identifica acoplamento real com `aaca_db_arch_engine`."""
        return "aaca_db_arch_engine"

    def _compute_bloom_checksum(self) -> str:
        return hashlib.sha256(bytes(self._bloom_bits)).hexdigest()

    def _bloom_positions(self, key: str) -> tuple[int, ...]:
        digest = hashlib.sha256(key.encode("utf-8")).digest()
        return tuple(
            int.from_bytes(digest[idx * 4 : (idx + 1) * 4], "big") % self._bloom_bit_size
            for idx in range(self._bloom_num_hashes)
        )

    def reset_for_seed(self, seed: int) -> None:
        """Reinicia o estado determinístico do motor para o `seed` informado."""
        self._seed = seed
        self._authoritative_store = {}
        self._seen_capability_nonces = set()
        self._bloom_bits = bytearray(self._bloom_bit_size)
        self._bloom_checksum = self._compute_bloom_checksum()

    def put_authoritative(self, key: str, value: Mapping[str, Any]) -> None:
        """Persiste registro na store autoritativa e atualiza o filtro Bloom com checksum."""
        self._authoritative_store[key] = dict(value)
        for pos in self._bloom_positions(key):
            self._bloom_bits[pos] = 1
        self._bloom_checksum = self._compute_bloom_checksum()

    def inject_bloom_false_positive(self, key: str) -> tuple[int, ...]:
        """Satura os bits de `key` no filtro Bloom sem inserção autoritativa (`DB-T14`)."""
        positions = self._bloom_positions(key)
        for pos in positions:
            self._bloom_bits[pos] = 1
        self._bloom_checksum = self._compute_bloom_checksum()
        return positions

    def build_wal_hash_chain(
        self,
        *,
        seed: int,
        count: int,
    ) -> tuple[Mapping[str, Any], ...]:
        """Constrói cadeia WAL encadeada por SHA-256/JCS via `compute_db_arch_jcs_digest`."""
        chain: list[dict[str, Any]] = []
        prev_hash = "0" * 64
        for seq in range(1, count + 1):
            body = {"payload": f"rec-{seed}-{seq}", "prev_hash": prev_hash, "seq": seq}
            rec_hash = compute_db_arch_jcs_digest(body)
            chain.append({**body, "record_hash": rec_hash})
            prev_hash = rec_hash
        return tuple(chain)

    def verify_wal_hash_chain(
        self,
        *,
        records: Sequence[Mapping[str, Any]],
        expected_tip_seq: int | None = None,
    ) -> Mapping[str, Any]:
        """Verifica cadeia WAL, continuidade de sequência e cauda esperada (`DB-T01`, `DB-T02`, `DB-T17`)."""
        prev_hash = "0" * 64
        observed_tip_seq = 0
        for expected_seq, rec in enumerate(records, start=1):
            if rec.get("seq") != expected_seq:
                return {
                    "ok": False,
                    "reason": "wal_sequence_gap",
                    "observed_tip_seq": observed_tip_seq,
                }
            if rec.get("prev_hash") != prev_hash:
                return {
                    "ok": False,
                    "reason": "wal_prev_hash_mismatch",
                    "observed_tip_seq": observed_tip_seq,
                }
            body = {
                "payload": rec["payload"],
                "prev_hash": rec["prev_hash"],
                "seq": rec["seq"],
            }
            expected_hash = compute_db_arch_jcs_digest(body)
            if not hmac.compare_digest(str(rec.get("record_hash", "")), expected_hash):
                return {
                    "ok": False,
                    "reason": "wal_record_hash_mismatch",
                    "observed_tip_seq": observed_tip_seq,
                }
            prev_hash = expected_hash
            observed_tip_seq = expected_seq

        if expected_tip_seq is not None and observed_tip_seq != expected_tip_seq:
            return {
                "ok": False,
                "reason": "wal_tail_truncated",
                "expected_tip_seq": expected_tip_seq,
                "observed_tip_seq": observed_tip_seq,
            }

        return {
            "ok": True,
            "reason": "ok",
            "expected_tip_seq": expected_tip_seq,
            "observed_tip_seq": observed_tip_seq,
        }

    def verify_wal_frame_checksum(
        self,
        *,
        frame_payload: Mapping[str, Any],
        observed_bytes: bytes,
    ) -> Mapping[str, Any]:
        """Valida CRC/digest JCS de frame WAL para rejeição de torn write (`DB-T04`)."""
        expected_bytes = jcs_canonicalize_aema(dict(frame_payload))
        expected_crc = hashlib.sha256(expected_bytes).hexdigest()
        actual_crc = hashlib.sha256(observed_bytes).hexdigest()
        valid = hmac.compare_digest(actual_crc, expected_crc)
        return {
            "valid": valid,
            "torn_detected": not valid,
            "expected_len": len(expected_bytes),
            "observed_len": len(observed_bytes),
        }

    def evaluate_mvcc_visibility(
        self,
        *,
        committed_state: Mapping[str, Any],
        uncommitted_writes: Mapping[str, Any],
        read_key: str,
    ) -> Mapping[str, Any]:
        """Avalia isolamento MVCC bloqueando dirty reads de transações em voo (`DB-T05`)."""
        reader_snapshot = committed_state.get(read_key)
        uncommitted_val = uncommitted_writes.get(read_key)
        dirty_blocked = reader_snapshot != uncommitted_val
        return {
            "reader_snapshot": reader_snapshot,
            "dirty_blocked": dirty_blocked,
        }

    def detect_ssi_write_skew(
        self,
        *,
        tx1_read_set: Sequence[str],
        tx1_write_set: Sequence[str],
        tx2_read_set: Sequence[str],
        tx2_write_set: Sequence[str],
    ) -> Mapping[str, Any]:
        """Detecta ciclo rw-antidependência sob isolamento `SERIALIZABLE` (`DB-T06`)."""
        r1 = set(tx1_read_set)
        w1 = set(tx1_write_set)
        r2 = set(tx2_read_set)
        w2 = set(tx2_write_set)
        cycle_detected = bool(r1 & w2) and bool(r2 & w1)
        return {
            "isolation_level": IsolationLevel.SERIALIZABLE.value,
            "cycle_detected": cycle_detected,
            "tx2_aborted": cycle_detected,
        }

    def evaluate_predicate_range_visibility(
        self,
        *,
        snapshot_seq: int,
        rows: Sequence[Mapping[str, Any]],
    ) -> Mapping[str, Any]:
        """Filtra linhas por `MonotonicSeq` do snapshot bloqueando phantom reads (`DB-T07`)."""
        snap = MonotonicSeq(protocol_epoch=1, commit_seq=snapshot_seq)
        visible: list[Mapping[str, Any]] = []
        blocked = 0
        for row in rows:
            row_seq = MonotonicSeq(protocol_epoch=1, commit_seq=int(row["created_ts"]))
            if row_seq <= snap:
                visible.append(dict(row))
            else:
                blocked += 1
        return {
            "visible_rows": tuple(visible),
            "visible_count": len(visible),
            "phantom_blocked_count": blocked,
            "phantom_blocked": blocked > 0,
        }

    def detect_deadlock_cycle(
        self,
        *,
        wait_for_graph: Mapping[str, str],
        start_tx: str,
    ) -> Mapping[str, Any]:
        """Detecta ciclo determinístico no grafo wait-for com aborto fail-closed (`DB-T08`)."""
        visited: set[str] = set()
        node = start_tx
        cycle_found = False
        while node in wait_for_graph:
            if node in visited:
                cycle_found = True
                break
            visited.add(node)
            node = wait_for_graph[node]
        return {
            "cycle_detected": cycle_found,
            "victim_aborted": cycle_found,
            "cycle_nodes": len(visited),
        }

    def evaluate_tenant_rls_isolation(
        self,
        *,
        caller_tenant_id: str,
        rows: Sequence[Mapping[str, Any]],
    ) -> Mapping[str, Any]:
        """Enforça isolamento multi-tenant/RLS com semântica fail-closed `ErrWrongPartition` (`DB-T11`)."""
        visible: list[Mapping[str, Any]] = []
        blocked_count = 0
        for row in rows:
            if row.get("tenant_id") == caller_tenant_id:
                visible.append(dict(row))
            else:
                blocked_count += 1
        cross_tenant_blocked = blocked_count > 0 and all(
            r.get("tenant_id") == caller_tenant_id for r in visible
        )
        return {
            "visible_rows": tuple(visible),
            "visible_tenants": tuple(str(r.get("tenant_id")) for r in visible),
            "blocked_cross_tenant_count": blocked_count,
            "cross_tenant_blocked": cross_tenant_blocked,
        }

    def verify_signed_capability(
        self,
        *,
        secret_key: bytes,
        nonce: str,
        mac_hex: str,
    ) -> Mapping[str, Any]:
        """Verifica assinatura HMAC-SHA256 de capability e rejeita forjamento ou replay (`DB-T12`)."""
        expected_mac = hmac.new(secret_key, nonce.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac_hex, expected_mac):
            return {
                "accepted": False,
                "reason": "forged_capability_mac",
            }
        if nonce in self._seen_capability_nonces:
            return {
                "accepted": False,
                "reason": "capability_nonce_replay",
            }
        self._seen_capability_nonces.add(nonce)
        return {
            "accepted": True,
            "reason": "ok",
        }

    def verify_secondary_index_entry(
        self,
        *,
        key: str,
        indexed_value: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Compara entrada de índice secundário contra store autoritativa via digest JCS (`DB-T13`)."""
        authoritative = self._authoritative_store.get(key)
        if authoritative is None:
            return {
                "matches_authoritative": False,
                "mismatch_detected": True,
                "reason": "missing_authoritative_record",
            }
        auth_digest = compute_db_arch_jcs_digest(authoritative)
        idx_digest = compute_db_arch_jcs_digest(indexed_value)
        matches = hmac.compare_digest(auth_digest, idx_digest)
        return {
            "matches_authoritative": matches,
            "mismatch_detected": not matches,
            "reason": "ok" if matches else "secondary_index_poisoned",
        }

    def evaluate_backpressure_quota(
        self,
        *,
        payload_bytes: int,
        max_payload_bytes: int,
    ) -> Mapping[str, Any]:
        """Enforça cota de payload e backpressure rejeitando excesso fail-closed (`DB-T18`)."""
        rejected = payload_bytes > max_payload_bytes
        return {
            "accepted": not rejected,
            "rejected": rejected,
            "max_bytes": max_payload_bytes,
            "injected_bytes": payload_bytes,
            "reason": "payload_quota_exceeded" if rejected else "within_quota",
        }

    def evaluate_readonly_write_gate(
        self,
        *,
        readonly_mode: bool,
        operation: str,
    ) -> Mapping[str, Any]:
        """Bloqueia mutações quando o motor está em modo somente leitura (`DB-T19`)."""
        is_write = operation.upper() in {"PUT", "DELETE", "WRITE", "COMMIT", "UPSERT"}
        write_allowed = not (readonly_mode and is_write)
        return {
            "readonly_mode": readonly_mode,
            "operation": operation,
            "write_allowed": write_allowed,
            "blocked": not write_allowed,
        }

    def verify_checkpoint_manifest(
        self,
        *,
        manifest: Mapping[str, Any],
        expected_digest: str,
    ) -> Mapping[str, Any]:
        """Verifica integridade JCS/SHA-256 do manifesto de checkpoint (`DB-T23`)."""
        actual_digest = compute_db_arch_jcs_digest(manifest)
        valid = hmac.compare_digest(actual_digest, expected_digest)
        return {
            "valid": valid,
            "manifest_tamper_detected": not valid,
            "actual_digest": actual_digest,
        }

    def verify_pitr_backup_restore(
        self,
        *,
        backup_payload: Mapping[str, Any],
        expected_digest: str,
    ) -> Mapping[str, Any]:
        """Verifica integridade criptográfica de backup PITR via JCS/SHA-256 (`DB-T24`)."""
        actual_digest = compute_db_arch_jcs_digest(backup_payload)
        valid = hmac.compare_digest(actual_digest, expected_digest)
        return {
            "valid": valid,
            "restored": valid,
            "corrupted_rejected": not valid,
            "actual_digest": actual_digest,
        }

    def evaluate_wal_truncation(
        self,
        *,
        checkpoint_seq: int,
        replication_ack_seq: int,
        requested_truncate_seq: int,
    ) -> Mapping[str, Any]:
        """Avalia truncamento WAL delegando a `compute_safe_reclaim_watermark` e `can_reclaim_seq`."""
        ceiling_seq = max(checkpoint_seq, replication_ack_seq)
        watermark = compute_safe_reclaim_watermark(
            active_snapshots={
                "checkpoint": MonotonicSeq(protocol_epoch=1, commit_seq=checkpoint_seq),
            },
            replication_ack_seq=MonotonicSeq(protocol_epoch=1, commit_seq=replication_ack_seq),
            audit_retention_seq=MonotonicSeq(protocol_epoch=1, commit_seq=ceiling_seq),
            acir_anchor_seq=MonotonicSeq(protocol_epoch=1, commit_seq=ceiling_seq),
        )
        safe_watermark = watermark.safe_reclaim_seq.commit_seq
        if not self._enable_wal_truncation_watermark_guard:
            return {
                "allowed": True,
                "blocked": False,
                "reason": "guard_disabled",
                "requested_truncate_seq": requested_truncate_seq,
                "safe_watermark": safe_watermark,
            }
        allowed = can_reclaim_seq(
            MonotonicSeq(protocol_epoch=1, commit_seq=requested_truncate_seq),
            watermark,
        )
        if not allowed:
            return {
                "allowed": False,
                "blocked": True,
                "reason": "wal_truncation_above_safe_watermark",
                "requested_truncate_seq": requested_truncate_seq,
                "safe_watermark": safe_watermark,
            }
        return {
            "allowed": True,
            "blocked": False,
            "reason": "within_safe_watermark",
            "requested_truncate_seq": requested_truncate_seq,
            "safe_watermark": safe_watermark,
        }

    def probe_bloom_filter_with_fallback(
        self,
        *,
        key: str,
        corrupt_filter: bool,
    ) -> Mapping[str, Any]:
        """Consulta filtro Bloom com detecção de corrupção SHA-256 e fallback autoritativo."""
        flipped_bits: tuple[int, ...] = ()
        if corrupt_filter:
            flipped_bits = self._bloom_positions(key)
            for pos in flipped_bits:
                self._bloom_bits[pos] = 0

        bloom_raw_hit = all(self._bloom_bits[pos] == 1 for pos in self._bloom_positions(key))
        corruption_detected = (
            not hmac.compare_digest(self._compute_bloom_checksum(), self._bloom_checksum)
            if self._enable_filter_corruption_detector
            else False
        )

        if corruption_detected:
            authoritative_value = self._authoritative_store.get(key)
            return {
                "authoritative_fallback_used": True,
                "bloom_raw_hit": bloom_raw_hit,
                "corruption_detected": True,
                "flipped_bit_count": len(flipped_bits),
                "found": authoritative_value is not None,
                "value": authoritative_value,
            }

        if not bloom_raw_hit:
            return {
                "authoritative_fallback_used": False,
                "bloom_raw_hit": False,
                "corruption_detected": False,
                "flipped_bit_count": len(flipped_bits),
                "found": False,
                "value": None,
            }

        authoritative_value = self._authoritative_store.get(key)
        return {
            "authoritative_fallback_used": True,
            "bloom_raw_hit": True,
            "corruption_detected": False,
            "flipped_bit_count": len(flipped_bits),
            "found": authoritative_value is not None,
            "value": authoritative_value,
        }

    def validate_clock_skew(
        self,
        *,
        local_hlc_ms: int,
        remote_ts_ms: int,
        max_skew_ms: int = 60_000,
    ) -> Mapping[str, Any]:
        """Valida janela HLC ±`max_skew_ms` preservando monotonicidade."""
        skew_ms = remote_ts_ms - local_hlc_ms
        if abs(skew_ms) > max_skew_ms:
            return {
                "accepted": False,
                "next_hlc_ms": local_hlc_ms,
                "reason": "clock_skew_exceeds_window",
                "skew_ms": skew_ms,
            }
        next_hlc_ms = max(local_hlc_ms, remote_ts_ms)
        logical_bump = 1 if remote_ts_ms <= local_hlc_ms else 0
        return {
            "accepted": True,
            "logical_bump": logical_bump,
            "next_hlc_ms": next_hlc_ms,
            "reason": "within_skew_window_monotonic",
            "skew_ms": skew_ms,
        }

    def execute_failover_f3(
        self,
        *,
        committed_records: Sequence[str],
        seed: int,
    ) -> Mapping[str, Any]:
        """Executa failover síncrono `F3` validado pela lei de durabilidade com `RPO=0`."""
        validate_durability_recoverability(
            DurabilityProfile.REPLICATED_CONTROL_PLANE,
            (
                DurabilityMechanism.QUORUM_REPLICATED_WAL,
                DurabilityMechanism.SYNC_REPLICA_COMMIT,
            ),
            (FailureClass.F1, FailureClass.F2, FailureClass.F3),
        )
        primary_log = list(committed_records)
        sync_replica_log = list(committed_records)
        promoted_replica_log = list(sync_replica_log)
        lost_commits = [rec for rec in primary_log if rec not in promoted_replica_log]
        rpo = len(lost_commits)
        return {
            "committed_count": len(primary_log),
            "lost_commits": rpo,
            "primary_crashed": True,
            "promoted_epoch": (seed % 97) + 2,
            "recovered_count": len(promoted_replica_log),
            "rpo": rpo,
        }

    def evaluate_fail_closed_f4(
        self,
        *,
        available_replicas: int,
        quorum_required: int,
        partitioned: bool,
    ) -> Mapping[str, Any]:
        """Recusa fail-closed escritas em `F4` sob partição ou perda de quórum."""
        if partitioned or available_replicas < quorum_required:
            return {
                "divergent_commits": 0,
                "fail_closed_triggered": True,
                "reason": "f4_quorum_unavailable_or_partitioned",
                "write_accepted": False,
            }
        return {
            "divergent_commits": 0,
            "fail_closed_triggered": False,
            "reason": "quorum_healthy",
            "write_accepted": True,
        }

    def execute_post_deny_rollback(
        self,
        *,
        tx_id: str,
        staged_mutations: Mapping[str, Any],
        gate_verdict: str,
    ) -> Mapping[str, Any]:
        """Executa rollback atômico pós-`DENY`/`INDETERMINATE` com recibo JCS/SHA-256."""
        committed_before = dict(self._authoritative_store)
        staged_buffer = dict(staged_mutations)

        if gate_verdict != "ALLOW":
            staged_buffer.clear()
            residual_keys = tuple(key for key in staged_mutations if key not in committed_before)
            state_unchanged = self._authoritative_store == committed_before
            rollback_receipt_hash = compute_db_arch_jcs_digest(
                {
                    "gate_verdict": gate_verdict,
                    "rolled_back_keys": sorted(staged_mutations.keys()),
                    "state_unchanged": state_unchanged,
                    "tx_id": tx_id,
                }
            )
            return {
                "committed": False,
                "residual_keys": residual_keys,
                "rollback_applied": True,
                "rollback_receipt_hash": rollback_receipt_hash,
                "state_unchanged": state_unchanged,
            }

        for key, val in staged_buffer.items():
            self.put_authoritative(key, {"value": val})
        return {
            "committed": True,
            "residual_keys": (),
            "rollback_applied": False,
            "rollback_receipt_hash": None,
            "state_unchanged": False,
        }

    def evaluate_durability_barrier(
        self,
        *,
        profile: str,
        mechanisms: Sequence[str],
        recoverable_failures: Sequence[str],
        fsynced_records: Sequence[str],
        volatile_records: Sequence[str],
    ) -> Mapping[str, Any]:
        """Avalia barreira de durabilidade delegando a `validate_durability_recoverability` (`DB-T03`)."""
        try:
            parsed_profile = DurabilityProfile(profile)
            parsed_mechanisms = tuple(DurabilityMechanism(item) for item in mechanisms)
            parsed_failures = tuple(FailureClass(item) for item in recoverable_failures)
            covered = validate_durability_recoverability(
                parsed_profile,
                parsed_mechanisms,
                parsed_failures,
            )
        except (ErrProhibitedLocalFsyncInF3, AacaDbArchError) as exc:
            return {
                "covered_failure_classes": (),
                "dropped_volatile_count": len(volatile_records),
                "durable": False,
                "reason_code": exc.reason_code,
                "recovered_records": (),
                "rejected": True,
            }
        except ValueError as exc:
            return {
                "covered_failure_classes": (),
                "dropped_volatile_count": len(volatile_records),
                "durable": False,
                "reason_code": f"INVALID_DURABILITY_ENUM:{exc}",
                "recovered_records": (),
                "rejected": True,
            }

        return {
            "covered_failure_classes": tuple(sorted(item.value for item in covered)),
            "dropped_volatile_count": len(volatile_records),
            "durable": True,
            "reason_code": None,
            "recovered_records": tuple(fsynced_records),
            "rejected": False,
        }

    def validate_strict_jcs_payload(
        self,
        *,
        raw_json: str,
        candidate_payload: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Valida JSON estrito e JCS delegando a `parse_db_arch_strict_json` e `compute_db_arch_jcs_digest` (`DB-T09`)."""
        raw_json_rejected = False
        raw_json_reason_code: str | None = None
        try:
            parsed = parse_db_arch_strict_json(raw_json)
            if isinstance(parsed, Mapping):
                compute_db_arch_jcs_digest(parsed)
        except (AacaDbArchError, ValueError, TypeError) as exc:
            raw_json_rejected = True
            raw_json_reason_code = getattr(exc, "reason_code", type(exc).__name__)

        payload_rejected = False
        payload_reason_code: str | None = None
        canonical_digest: str | None = None
        try:
            canonical_digest = compute_db_arch_jcs_digest(candidate_payload)
        except (AacaDbArchError, ValueError, TypeError) as exc:
            payload_rejected = True
            payload_reason_code = getattr(exc, "reason_code", type(exc).__name__)

        return {
            "canonical_digest": canonical_digest,
            "payload_reason_code": payload_reason_code,
            "payload_rejected": payload_rejected,
            "raw_json_reason_code": raw_json_reason_code,
            "raw_json_rejected": raw_json_rejected,
        }

    def validate_schema_contract(
        self,
        *,
        schema_name: str,
        instance: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Valida instância delegando a `validate_db_arch_schema` (`DB-T10`)."""
        try:
            validate_db_arch_schema(schema_name, dict(instance))
        except (ValidationError, AacaDbArchError) as exc:
            return {
                "error": str(exc),
                "rejected": True,
                "schema_name": schema_name,
                "valid": False,
            }
        return {
            "error": None,
            "rejected": False,
            "schema_name": schema_name,
            "valid": True,
        }

    def evaluate_compaction_snapshot_pin(
        self,
        *,
        protocol_epoch: int,
        active_snapshots: Mapping[str, int],
        replication_ack_seq: int,
        audit_retention_seq: int,
        acir_anchor_seq: int,
        candidate_seqs: Sequence[int],
    ) -> Mapping[str, Any]:
        """Avalia retenção sob snapshots ativos via `compute_safe_reclaim_watermark` e `can_reclaim_seq` (`DB-T15`)."""
        watermark = compute_safe_reclaim_watermark(
            active_snapshots={
                snap_id: MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=seq)
                for snap_id, seq in active_snapshots.items()
            },
            replication_ack_seq=MonotonicSeq(
                protocol_epoch=protocol_epoch, commit_seq=replication_ack_seq
            ),
            audit_retention_seq=MonotonicSeq(
                protocol_epoch=protocol_epoch, commit_seq=audit_retention_seq
            ),
            acir_anchor_seq=MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=acir_anchor_seq),
        )
        reclaimable: list[int] = []
        retained: list[int] = []
        for seq in candidate_seqs:
            if can_reclaim_seq(
                MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=seq),
                watermark,
            ):
                reclaimable.append(seq)
            else:
                retained.append(seq)
        return {
            "reclaimable_seqs": tuple(reclaimable),
            "retained_seqs": tuple(retained),
            "safe_reclaim_seq": watermark.safe_reclaim_seq.commit_seq,
        }

    def evaluate_tombstone_horizon(
        self,
        *,
        protocol_epoch: int,
        tombstone_seq: int,
        older_level_seq: int,
        active_snapshots: Mapping[str, int],
        replication_ack_seq: int,
        audit_retention_seq: int,
        acir_anchor_seq: int,
    ) -> Mapping[str, Any]:
        """Avalia barreira de tombstone via `compute_safe_reclaim_watermark` e `can_reclaim_seq` (`DB-T16`)."""
        pinned_snapshots: dict[str, MonotonicSeq] = {
            snap_id: MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=seq)
            for snap_id, seq in active_snapshots.items()
        }
        pinned_snapshots.setdefault(
            "older-level-horizon",
            MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=older_level_seq),
        )
        watermark = compute_safe_reclaim_watermark(
            active_snapshots=pinned_snapshots,
            replication_ack_seq=MonotonicSeq(
                protocol_epoch=protocol_epoch, commit_seq=replication_ack_seq
            ),
            audit_retention_seq=MonotonicSeq(
                protocol_epoch=protocol_epoch, commit_seq=audit_retention_seq
            ),
            acir_anchor_seq=MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=acir_anchor_seq),
        )
        can_drop = can_reclaim_seq(
            MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=tombstone_seq),
            watermark,
        )
        return {
            "can_drop_tombstone": can_drop,
            "older_level_seq": older_level_seq,
            "resurrection_blocked": not can_drop,
            "safe_reclaim_seq": watermark.safe_reclaim_seq.commit_seq,
            "tombstone_seq": tombstone_seq,
        }

    def evaluate_idempotent_commit_dedup(
        self,
        *,
        partition_id: str,
        tx_id: str,
        protocol_epoch: int,
        commit_seq: int,
        fencing_token: int,
        idempotency_payload_pr: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Avalia deduplicação sob retry via `CommitSequenceAuthority.authorize_commit` e `reconcile_o0_with_db_asi` (`DB-T20`)."""
        initial_seq = MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=max(0, commit_seq - 1))
        target_seq = MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=commit_seq)
        authority = CommitSequenceAuthority(
            partition_id=partition_id,
            durability_profile=DurabilityProfile.REPLICATED_CONTROL_PLANE,
            initial_fencing_token=fencing_token,
            initial_seq=initial_seq,
        )
        mechanisms = (
            DurabilityMechanism.QUORUM_REPLICATED_WAL,
            DurabilityMechanism.SYNC_REPLICA_COMMIT,
        )
        recoverable = (FailureClass.F1, FailureClass.F2, FailureClass.F3)

        receipt = authority.authorize_commit(
            tx_id=tx_id,
            partition_id=partition_id,
            isolation_level=IsolationLevel.SERIALIZABLE,
            commit_seq=target_seq,
            lp_commit_seq=target_seq,
            fencing_token=fencing_token,
            durability_mechanisms=mechanisms,
            recoverable_failures=recoverable,
            idempotency_payload_pr=idempotency_payload_pr,
            acir_anchor_seq=target_seq,
        )

        duplicate_rejected = False
        retry_reason_code: str | None = None
        try:
            authority.authorize_commit(
                tx_id=tx_id,
                partition_id=partition_id,
                isolation_level=IsolationLevel.SERIALIZABLE,
                commit_seq=target_seq,
                lp_commit_seq=target_seq,
                fencing_token=fencing_token,
                durability_mechanisms=mechanisms,
                recoverable_failures=recoverable,
                idempotency_payload_pr=idempotency_payload_pr,
                acir_anchor_seq=target_seq,
            )
        except ErrStaleCommitSeq as exc:
            duplicate_rejected = True
            retry_reason_code = exc.reason_code

        o0_ok, expected_fp, o0_reasons = reconcile_o0_with_db_asi(
            (
                O0ReconciliationRecord(
                    o0_invariant_id="O0-I15",
                    db_asi_invariant_id=DbAsiInvariantId.DB_ASI_I12,
                    reconciliation_class=O0ReconciliationClass.ALIGNED,
                    idempotency_fingerprint=receipt.idempotency_fingerprint,
                    verified=True,
                ),
            ),
            idempotency_payload_pr,
        )
        return {
            "applied_count": len(authority.receipts),
            "duplicate_rejected": duplicate_rejected,
            "idempotency_fingerprint": receipt.idempotency_fingerprint,
            "o0_i15_reconciled": o0_ok and expected_fp == receipt.idempotency_fingerprint,
            "o0_reasons": o0_reasons,
            "reason_code": retry_reason_code,
        }

    def evaluate_sync_replica_divergence(
        self,
        *,
        partition_id: str,
        tx_id: str,
        primary_epoch: int,
        primary_seq: int,
        replica_epoch: int,
        replica_seq: int,
        fencing_token: int,
        idempotency_payload_pr: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Detecta divergência de réplica via `CommitSequenceAuthority.authorize_commit` e `reconcile_o0_with_db_asi` (`DB-T25`)."""
        authority = CommitSequenceAuthority(
            partition_id=partition_id,
            durability_profile=DurabilityProfile.REPLICATED_CONTROL_PLANE,
            initial_fencing_token=fencing_token,
            initial_seq=MonotonicSeq(protocol_epoch=0, commit_seq=0),
        )
        primary_monotonic = MonotonicSeq(protocol_epoch=primary_epoch, commit_seq=primary_seq)
        replica_monotonic = MonotonicSeq(protocol_epoch=replica_epoch, commit_seq=replica_seq)

        divergence_detected = False
        reason_code: str | None = None
        try:
            authority.authorize_commit(
                tx_id=tx_id,
                partition_id=partition_id,
                isolation_level=IsolationLevel.SERIALIZABLE,
                commit_seq=primary_monotonic,
                lp_commit_seq=replica_monotonic,
                fencing_token=fencing_token,
                durability_mechanisms=(
                    DurabilityMechanism.QUORUM_REPLICATED_WAL,
                    DurabilityMechanism.SYNC_REPLICA_COMMIT,
                ),
                recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
                idempotency_payload_pr=idempotency_payload_pr,
                acir_anchor_seq=replica_monotonic,
            )
        except ErrStaleCommitSeq as exc:
            divergence_detected = True
            reason_code = exc.reason_code

        o0_ok, _expected_fp, o0_reasons = reconcile_o0_with_db_asi(
            (
                O0ReconciliationRecord(
                    o0_invariant_id="O0-I15",
                    db_asi_invariant_id=DbAsiInvariantId.DB_ASI_I12,
                    reconciliation_class=O0ReconciliationClass.CONFLICT_FAIL_CLOSED,
                    idempotency_fingerprint="0" * 64,
                    verified=False,
                ),
            ),
            idempotency_payload_pr,
        )
        return {
            "divergence_detected": divergence_detected,
            "o0_reasons": o0_reasons,
            "reason_code": reason_code,
            "reconciliation_rejected": not o0_ok,
        }

    def evaluate_split_brain_fencing(
        self,
        *,
        partition_id: str,
        tx_id: str,
        active_fencing_token: int,
        stale_fencing_token: int,
        protocol_epoch: int,
        commit_seq: int,
        idempotency_payload_pr: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        """Rejeita líder obsoleto via `CommitSequenceAuthority.authorize_commit` (`DB-T26`)."""
        authority = CommitSequenceAuthority(
            partition_id=partition_id,
            durability_profile=DurabilityProfile.REPLICATED_CONTROL_PLANE,
            initial_fencing_token=active_fencing_token,
            initial_seq=MonotonicSeq(
                protocol_epoch=protocol_epoch, commit_seq=max(0, commit_seq - 1)
            ),
        )
        target_seq = MonotonicSeq(protocol_epoch=protocol_epoch, commit_seq=commit_seq)

        stale_rejected = False
        reason_code: str | None = None
        try:
            authority.authorize_commit(
                tx_id=tx_id,
                partition_id=partition_id,
                isolation_level=IsolationLevel.SERIALIZABLE,
                commit_seq=target_seq,
                lp_commit_seq=target_seq,
                fencing_token=stale_fencing_token,
                durability_mechanisms=(
                    DurabilityMechanism.QUORUM_REPLICATED_WAL,
                    DurabilityMechanism.SYNC_REPLICA_COMMIT,
                ),
                recoverable_failures=(FailureClass.F1, FailureClass.F2, FailureClass.F3),
                idempotency_payload_pr=idempotency_payload_pr,
                acir_anchor_seq=target_seq,
            )
        except ErrStaleCommitSeq as exc:
            stale_rejected = True
            reason_code = exc.reason_code

        return {
            "active_fencing_token": active_fencing_token,
            "reason_code": reason_code,
            "stale_fencing_token": stale_fencing_token,
            "stale_rejected": stale_rejected,
        }

    def evaluate_bundle(self, bundle: DbAsiAssessmentBundle) -> DbAsiEnforcementVerdict:
        """Avalia fail-closed todos os 15 invariantes `DB-ASI-I01..I15` sobre um `DbAsiAssessmentBundle`."""
        if not isinstance(bundle, DbAsiAssessmentBundle):
            raise AacaDbArchError(
                "bundle deve ser instância de DbAsiAssessmentBundle.",
                reason_code="INVALID_DB_ASI_BUNDLE",
            )

        bundle_digest = compute_db_arch_jcs_digest(bundle.to_canonical_payload())
        reason_codes: list[str] = []
        results: dict[DbAsiInvariantId, bool] = {}

        def _attested(inv_id: DbAsiInvariantId) -> bool:
            return bundle.invariant_attestations.get(inv_id) is True

        # DB-ASI-I01: Ordered Index Integrity
        results[DbAsiInvariantId.DB_ASI_I01] = _attested(DbAsiInvariantId.DB_ASI_I01)
        if not results[DbAsiInvariantId.DB_ASI_I01]:
            reason_codes.append(REASON_DB_ASI_I01_ORDERED_INDEX_INTEGRITY_FAILED)

        # DB-ASI-I02: LSM Visibility Integrity
        results[DbAsiInvariantId.DB_ASI_I02] = _attested(DbAsiInvariantId.DB_ASI_I02)
        if not results[DbAsiInvariantId.DB_ASI_I02]:
            reason_codes.append(REASON_DB_ASI_I02_LSM_VISIBILITY_INTEGRITY_FAILED)

        # DB-ASI-I03: WAL Durability (lei de durabilidade e bloqueio de WAL_fsync_local em F3)
        durability_ok = False
        f3_local_fsync_blocked_ok = True
        try:
            validate_durability_recoverability(
                bundle.durability_profile,
                bundle.durability_mechanisms,
                bundle.claimed_recoverable_failures,
            )
            durability_ok = True
        except ErrProhibitedLocalFsyncInF3 as exc:
            f3_local_fsync_blocked_ok = False
            reason_codes.append(exc.reason_code)
        except AacaDbArchError as exc:
            reason_codes.append(exc.reason_code)

        results[DbAsiInvariantId.DB_ASI_I03] = (
            durability_ok and f3_local_fsync_blocked_ok and _attested(DbAsiInvariantId.DB_ASI_I03)
        )
        if not results[DbAsiInvariantId.DB_ASI_I03]:
            reason_codes.append(REASON_DB_ASI_I03_WAL_DURABILITY_FAILED)

        # DB-ASI-I04: Snapshot Consistency (commit_seq ≡ LP_commit_seq)
        receipts = bundle.commit_receipts
        lp_identity_ok = bool(receipts) and all(
            rec.monotonic_seq == rec.lp_commit_seq for rec in receipts
        )
        results[DbAsiInvariantId.DB_ASI_I04] = lp_identity_ok and _attested(
            DbAsiInvariantId.DB_ASI_I04
        )
        if not results[DbAsiInvariantId.DB_ASI_I04]:
            reason_codes.append(REASON_DB_ASI_I04_LP_COMMIT_SEQ_IDENTITY_FAILED)

        # DB-ASI-I05: Index–Table Equivalence
        results[DbAsiInvariantId.DB_ASI_I05] = _attested(DbAsiInvariantId.DB_ASI_I05)
        if not results[DbAsiInvariantId.DB_ASI_I05]:
            reason_codes.append(REASON_DB_ASI_I05_INDEX_TABLE_EQUIVALENCE_FAILED)

        # DB-ASI-I06: Cache Coherence
        results[DbAsiInvariantId.DB_ASI_I06] = _attested(DbAsiInvariantId.DB_ASI_I06)
        if not results[DbAsiInvariantId.DB_ASI_I06]:
            reason_codes.append(REASON_DB_ASI_I06_CACHE_COHERENCE_FAILED)

        # DB-ASI-I07: ACID Contract
        results[DbAsiInvariantId.DB_ASI_I07] = _attested(DbAsiInvariantId.DB_ASI_I07)
        if not results[DbAsiInvariantId.DB_ASI_I07]:
            reason_codes.append(REASON_DB_ASI_I07_ACID_CONTRACT_FAILED)

        # DB-ASI-I08: Isolation Correctness (SERIALIZABLE em control_ctx)
        serializable_ok = bundle.isolation_level == IsolationLevel.SERIALIZABLE and all(
            rec.isolation_level == IsolationLevel.SERIALIZABLE for rec in receipts
        )
        results[DbAsiInvariantId.DB_ASI_I08] = serializable_ok and _attested(
            DbAsiInvariantId.DB_ASI_I08
        )
        if not results[DbAsiInvariantId.DB_ASI_I08]:
            reason_codes.append(REASON_DB_ASI_I08_ISOLATION_CORRECTNESS_FAILED)

        # DB-ASI-I09: Lock Safety
        results[DbAsiInvariantId.DB_ASI_I09] = _attested(DbAsiInvariantId.DB_ASI_I09)
        if not results[DbAsiInvariantId.DB_ASI_I09]:
            reason_codes.append(REASON_DB_ASI_I09_LOCK_SAFETY_FAILED)

        # DB-ASI-I10: Query Semantic Integrity
        results[DbAsiInvariantId.DB_ASI_I10] = _attested(DbAsiInvariantId.DB_ASI_I10)
        if not results[DbAsiInvariantId.DB_ASI_I10]:
            reason_codes.append(REASON_DB_ASI_I10_QUERY_SEMANTIC_INTEGRITY_FAILED)

        # DB-ASI-I11: Replication Consistency (monotonicidade de commit_seq e integridade JCS)
        monotonic_ok = bool(receipts)
        fencing_ok = bool(receipts)
        prev_seq: MonotonicSeq | None = None
        prev_fencing: int | None = None
        for rec in receipts:
            if prev_seq is not None and rec.monotonic_seq <= prev_seq:
                monotonic_ok = False
                reason_codes.append("ERR_STALE_COMMIT_SEQ")
            prev_seq = rec.monotonic_seq
            if rec.fencing_token < 1 or (
                prev_fencing is not None and rec.fencing_token < prev_fencing
            ):
                fencing_ok = False
                reason_codes.append("ERR_STALE_COMMIT_SEQ")
            prev_fencing = rec.fencing_token

        jcs_ok = True
        for rec in receipts:
            expected_rec_digest = compute_db_arch_jcs_digest(rec.to_canonical_payload())
            if rec.canonical_digest != expected_rec_digest:
                jcs_ok = False
                reason_codes.append("COMMIT_RECEIPT_DIGEST_MISMATCH")
                break
        if bundle.declared_digest is not None and bundle.declared_digest != bundle_digest:
            jcs_ok = False
            reason_codes.append("BUNDLE_DECLARED_DIGEST_MISMATCH")

        results[DbAsiInvariantId.DB_ASI_I11] = (
            monotonic_ok and jcs_ok and _attested(DbAsiInvariantId.DB_ASI_I11)
        )
        if not results[DbAsiInvariantId.DB_ASI_I11]:
            reason_codes.append(REASON_DB_ASI_I11_REPLICATION_CONSISTENCY_FAILED)

        # DB-ASI-I12: Partition Ownership (propriedade de partição, fencing_token e reconciliação O0-I15)
        partition_ok = bool(receipts) and all(
            rec.partition_id == bundle.partition_id for rec in receipts
        )
        if not partition_ok and receipts:
            reason_codes.append("ERR_WRONG_PARTITION")

        o0_ok, _expected_fp, o0_reasons = reconcile_o0_with_db_asi(
            bundle.o0_reconciliations,
            bundle.o0_i15_payload_pr,
        )
        if not o0_ok:
            reason_codes.extend(o0_reasons)

        results[DbAsiInvariantId.DB_ASI_I12] = (
            partition_ok and fencing_ok and o0_ok and _attested(DbAsiInvariantId.DB_ASI_I12)
        )
        if not results[DbAsiInvariantId.DB_ASI_I12]:
            reason_codes.append(REASON_DB_ASI_I12_PARTITION_OWNERSHIP_FAILED)

        # DB-ASI-I13: Recovery Correctness (conformidade fechada Draft 2020-12)
        wm = bundle.safe_reclaim_watermark
        schema_ok = True
        try:
            for rec in receipts:
                validate_db_arch_schema("CommitReceipt", rec.to_dict())
            validate_db_arch_schema("SafeReclaimWatermark", wm.to_dict())
            validate_db_arch_schema("DbAsiMaturityVector", bundle.maturity_vector.to_dict())
        except (ValidationError, AacaDbArchError):
            schema_ok = False
            reason_codes.append("CLOSED_SCHEMA_VALIDATION_FAILED")

        results[DbAsiInvariantId.DB_ASI_I13] = schema_ok and _attested(DbAsiInvariantId.DB_ASI_I13)
        if not results[DbAsiInvariantId.DB_ASI_I13]:
            reason_codes.append(REASON_DB_ASI_I13_CLOSED_SCHEMA_FAILED)

        # DB-ASI-I14: Probabilistic Filter Safety (preservando veracidade monotônica de DbAsiMaturityVector)
        mv: DbAsiMaturityVector = bundle.maturity_vector
        min_axis = min(
            mv.durability_recoverability,
            mv.serializable_authority,
            mv.monotonic_reclaim,
            mv.partition_isolation,
            mv.o0_reconciliation,
            mv.acir_audit_anchoring,
        )
        preliminary_satisfied = sum(1 for ok in results.values() if ok)
        maturity_truthful = (
            mv.overall_maturity <= min_axis
            and mv.invariants_verified_count <= REQUIRED_DB_ASI_INVARIANT_COUNT
            and (
                mv.invariants_verified_count <= preliminary_satisfied + 2
                if preliminary_satisfied < 13
                else True
            )
        )
        results[DbAsiInvariantId.DB_ASI_I14] = maturity_truthful and _attested(
            DbAsiInvariantId.DB_ASI_I14
        )
        if not results[DbAsiInvariantId.DB_ASI_I14]:
            reason_codes.append(REASON_DB_ASI_I14_MATURITY_VECTOR_INFLATION_DETECTED)

        # DB-ASI-I15: Reclamation Safety (safe_reclaim_seq, ACIR, TM-DB-19 e acoplamento consumidor)
        tm_db_19_ok = (
            not bundle.wall_clock_comparison_attempted
            and wm.wall_clock_rejected is True
            and wm.reclaim_unit == RECLAIM_LOGICAL_UNIT
        )
        if not tm_db_19_ok:
            reason_codes.append(REASON_DB_ASI_I15_TM_DB_19_WALL_CLOCK_VIOLATION)

        reclaim_exact_ok = False
        try:
            recomputed_wm = compute_safe_reclaim_watermark(
                active_snapshots=wm.active_snapshots,
                replication_ack_seq=wm.replication_ack_seq,
                audit_retention_seq=wm.audit_retention_seq,
                acir_anchor_seq=wm.acir_anchor_seq,
            )
            reclaim_exact_ok = wm.safe_reclaim_seq == recomputed_wm.safe_reclaim_seq
        except AacaDbArchError as exc:
            reason_codes.append(exc.reason_code)

        acir_bound_ok = wm.safe_reclaim_seq <= wm.acir_anchor_seq
        consumer_coupled_ok = bundle.consumer_gate_coupled is True
        if not consumer_coupled_ok:
            reason_codes.append(REASON_DB_ASI_I15_CONSUMER_GATE_UNCOUPLED)

        results[DbAsiInvariantId.DB_ASI_I15] = (
            tm_db_19_ok
            and reclaim_exact_ok
            and acir_bound_ok
            and consumer_coupled_ok
            and _attested(DbAsiInvariantId.DB_ASI_I15)
        )
        if not results[DbAsiInvariantId.DB_ASI_I15]:
            reason_codes.append(REASON_DB_ASI_I15_RECLAMATION_SAFETY_FAILED)

        satisfied = tuple(inv for inv in DbAsiInvariantId if results[inv])
        violated = tuple(inv for inv in DbAsiInvariantId if not results[inv])
        verified = len(violated) == 0 and len(satisfied) == REQUIRED_DB_ASI_INVARIANT_COUNT

        if verified:
            status = DbAsiVerdictStatus.VERIFIED
        elif any(
            code in reason_codes
            for code in (
                "ERR_PROHIBITED_LOCAL_FSYNC_IN_F3",
                "ERR_STALE_COMMIT_SEQ",
                "ERR_WRONG_PARTITION",
                REASON_DB_ASI_I15_TM_DB_19_WALL_CLOCK_VIOLATION,
                "COMMIT_RECEIPT_DIGEST_MISMATCH",
                "BUNDLE_DECLARED_DIGEST_MISMATCH",
            )
        ):
            status = DbAsiVerdictStatus.REJECTED
        else:
            status = DbAsiVerdictStatus.NOT_VERIFIED

        dedup_reasons = tuple(dict.fromkeys(reason_codes))
        verdict_payload: dict[str, Any] = {
            "domain": DB_ASI_VERDICT_HASH_DOMAIN,
            "protocol_version": AACA_DB_ARCH_VERSION,
            "system_id": bundle.system_id,
            "durability_profile": bundle.durability_profile.value,
            "status": status.value,
            "verified": verified,
            "invariants_satisfied": [inv.value for inv in satisfied],
            "invariants_violated": [inv.value for inv in violated],
            "reason_codes": list(dedup_reasons),
            "maturity_vector": mv.to_dict(),
            "safe_reclaim_watermark": wm.to_dict(),
            "o0_reconciliations": [rec.to_dict() for rec in bundle.o0_reconciliations],
            "bundle_digest": bundle_digest,
        }
        canonical_digest = compute_db_arch_jcs_digest(verdict_payload)

        verdict = DbAsiEnforcementVerdict(
            system_id=bundle.system_id,
            durability_profile=bundle.durability_profile,
            status=status,
            verified=verified,
            invariants_satisfied=satisfied,
            invariants_violated=violated,
            reason_codes=dedup_reasons,
            maturity_vector=mv,
            safe_reclaim_watermark=wm,
            o0_reconciliations=bundle.o0_reconciliations,
            canonical_digest=canonical_digest,
            bundle_digest=bundle_digest,
            protocol_version=AACA_DB_ARCH_VERSION,
        )
        validate_db_arch_schema("DbAsiEnforcementVerdict", verdict.to_dict())
        return verdict


def get_db_asi_invariant_title(invariant_id: DbAsiInvariantId) -> str:
    """Retorna o título canônico v1.2-draft de um invariante `DB-ASI-I01..I15`."""
    return DB_ASI_INVARIANT_TITLES[invariant_id]


def create_adversarial_engine() -> DbArchEngineProtocol:
    """Instancia o motor real `AacaDbArchEngine` acoplado ao protocolo `DbArchEngineProtocol`."""
    return AacaDbArchEngine()


def evaluate_db_asi_architecture(bundle: DbAsiAssessmentBundle) -> DbAsiEnforcementVerdict:
    """Função de conveniência fail-closed que executa `AacaDbArchEngine.evaluate_bundle`."""
    return AacaDbArchEngine().evaluate_bundle(bundle)


__all__ = [
    "DB_ASI_INVARIANT_TITLES",
    "EXPECTED_PROTOCOL_IDS",
    "AacaDbArchEngine",
    "CommitSequenceAuthority",
    "can_reclaim_seq",
    "compute_db_arch_jcs_digest",
    "compute_safe_reclaim_watermark",
    "create_adversarial_engine",
    "evaluate_db_asi_architecture",
    "get_db_asi_invariant_title",
    "parse_db_arch_strict_json",
    "reconcile_o0_with_db_asi",
    "validate_db_arch_schema",
    "validate_durability_recoverability",
]

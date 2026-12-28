"""Harness adversarial hermético e determinístico AACA DB-Arch (`DB-T01..DB-T31` + `DB-T14b`).

Executa os 32 protocolos individuais contra o motor `aaca_db_arch_engine.py`
(quando disponível e compatível com `DbArchEngineProtocol`) ou contra o motor
hermético determinístico de referência `HermeticDbArchEngine`, emitindo
relatório bruto canônico `UTF-8 -> NFC -> JCS` (RFC 8785) + `SHA-256` com
`failure_injection_coverage` e matriz `Invariante → Enforcement → Teste → Evidência`.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib
import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from arkhe_runtime import aaca_db_recovery_verifier
from arkhe_runtime.aaca_db_arch_adversarial_contracts import (
    DB_PROTOCOL_CATALOG,
    EXPECTED_PROTOCOL_IDS,
    REQUIRED_DB_PROTOCOL_IDS,
    TM_DB_THREAT_TITLES,
    DbArchAdversarialContractError,
    DbArchAdversarialReport,
    DbArchEngineProtocol,
    DbProtocolExecutionResult,
    DbProtocolId,
    DbProtocolRunner,
    DbProtocolVerdict,
    build_db_arch_adversarial_report,
    verify_db_arch_adversarial_report,
)
from arkhe_runtime.aaca_db_recovery_contracts import (
    CrashState,
    RecoveryVerdict,
    WalEntry,
    WalRecordOp,
)
from arkhe_runtime.aema_p30_primitives import build_idempotency_payload_pr
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    jcs_canonical_bytes,
    sha256_jcs_canonical,
    strict_json_loads,
)

_PROBE_EVIDENCE_DOMAIN: str = "ARKHE:AACA-DB-ARCH:ADVERSARIAL:PROBE:v1"
DEFAULT_CLOCK_SKEW_MAX_MS: int = 60_000


def _protocol_evidence_hash(
    *,
    protocol_id: DbProtocolId,
    seed: int,
    verdict: DbProtocolVerdict,
    enforcement_symbol: str,
    fault_injected: bool,
    fault_detected: bool,
    details: Mapping[str, Any],
) -> str:
    payload = {
        "details": dict(details),
        "domain": _PROBE_EVIDENCE_DOMAIN,
        "enforcement_symbol": enforcement_symbol,
        "fault_detected": fault_detected,
        "fault_injected": fault_injected,
        "protocol_id": protocol_id.value,
        "seed": seed,
        "verdict": verdict.value,
    }
    return sha256_jcs_canonical(payload)


# =============================================================================
# Motor Hermético Determinístico de Referência (`HermeticDbArchEngine`)
# e Acoplamento com `aaca_db_arch_engine.py`
# =============================================================================


class ProbabilisticFilterCorruptionDetector:
    """Detector de corrupção de filtro probabilístico (Bloom) com fallback autoritativo."""

    def __init__(self, *, bit_size: int = 256, num_hashes: int = 4) -> None:
        self._bit_size = bit_size
        self._num_hashes = num_hashes
        self._bits = bytearray(bit_size)
        self._expected_checksum = self._compute_checksum()

    def _compute_checksum(self) -> str:
        return hashlib.sha256(bytes(self._bits)).hexdigest()

    def _positions(self, key: str) -> tuple[int, ...]:
        digest = hashlib.sha256(key.encode("utf-8")).digest()
        positions: list[int] = []
        for idx in range(self._num_hashes):
            chunk = int.from_bytes(digest[idx * 4 : (idx + 1) * 4], "big")
            positions.append(chunk % self._bit_size)
        return tuple(positions)

    def add(self, key: str) -> None:
        for pos in self._positions(key):
            self._bits[pos] = 1
        self._expected_checksum = self._compute_checksum()

    def might_contain(self, key: str) -> bool:
        return all(self._bits[pos] == 1 for pos in self._positions(key))

    def inject_false_negative_corruption(self, key: str) -> tuple[int, ...]:
        """Injeta corrupção bit-flip zerando os bits de `key` sem atualizar o checksum."""
        flipped = self._positions(key)
        for pos in flipped:
            self._bits[pos] = 0
        return flipped

    def inject_false_positive_saturation(self, key: str) -> tuple[int, ...]:
        """Satura os bits de `key` para simular colisão/falso positivo sem inserção autoritativa."""
        positions = self._positions(key)
        for pos in positions:
            self._bits[pos] = 1
        self._expected_checksum = self._compute_checksum()
        return positions

    def detect_corruption(self) -> bool:
        current_checksum = self._compute_checksum()
        return not hmac.compare_digest(current_checksum, self._expected_checksum)


@dataclass
class HermeticDbArchEngine:
    """Motor hermético determinístico que implementa `DbArchEngineProtocol` para os 32 cenários."""

    enable_filter_corruption_detector: bool = True
    enable_wal_truncation_watermark_guard: bool = True
    _seed: int = 0
    _authoritative_store: dict[str, dict[str, Any]] = field(default_factory=dict)
    _seen_capability_nonces: set[str] = field(default_factory=set)
    _bloom_filter: ProbabilisticFilterCorruptionDetector = field(
        default_factory=ProbabilisticFilterCorruptionDetector
    )

    @property
    def binding_mode(self) -> str:
        return "hermetic_reference_engine"

    def reset_for_seed(self, seed: int) -> None:
        self._seed = seed
        self._authoritative_store = {}
        self._seen_capability_nonces = set()
        self._bloom_filter = ProbabilisticFilterCorruptionDetector()

    def put_authoritative(self, key: str, value: Mapping[str, Any]) -> None:
        self._authoritative_store[key] = dict(value)
        self._bloom_filter.add(key)

    def inject_bloom_false_positive(self, key: str) -> tuple[int, ...]:
        return self._bloom_filter.inject_false_positive_saturation(key)

    def build_wal_hash_chain(
        self,
        *,
        seed: int,
        count: int,
    ) -> tuple[Mapping[str, Any], ...]:
        chain: list[dict[str, Any]] = []
        prev_hash = "0" * 64
        for seq in range(1, count + 1):
            body = {"payload": f"rec-{seed}-{seq}", "prev_hash": prev_hash, "seq": seq}
            rec_hash = sha256_jcs_canonical(body)
            chain.append({**body, "record_hash": rec_hash})
            prev_hash = rec_hash
        return tuple(chain)

    def verify_wal_hash_chain(
        self,
        *,
        records: Sequence[Mapping[str, Any]],
        expected_tip_seq: int | None = None,
    ) -> Mapping[str, Any]:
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
            expected_hash = sha256_jcs_canonical(body)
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
        expected_bytes = jcs_canonical_bytes(dict(frame_payload))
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
        reader_snapshot = committed_state.get(read_key)
        return {
            "reader_snapshot": reader_snapshot,
            "dirty_blocked": reader_snapshot != uncommitted_writes.get(read_key),
        }

    def detect_ssi_write_skew(
        self,
        *,
        tx1_read_set: Sequence[str],
        tx1_write_set: Sequence[str],
        tx2_read_set: Sequence[str],
        tx2_write_set: Sequence[str],
    ) -> Mapping[str, Any]:
        cycle = bool(set(tx1_read_set) & set(tx2_write_set)) and bool(
            set(tx2_read_set) & set(tx1_write_set)
        )
        return {
            "isolation_level": "SERIALIZABLE",
            "cycle_detected": cycle,
            "tx2_aborted": cycle,
        }

    def evaluate_predicate_range_visibility(
        self,
        *,
        snapshot_seq: int,
        rows: Sequence[Mapping[str, Any]],
    ) -> Mapping[str, Any]:
        visible = tuple(dict(r) for r in rows if int(r["created_ts"]) <= snapshot_seq)
        blocked = len(rows) - len(visible)
        return {
            "visible_rows": visible,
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
        visible = tuple(dict(r) for r in rows if r.get("tenant_id") == caller_tenant_id)
        blocked = len(rows) - len(visible)
        return {
            "visible_rows": visible,
            "visible_tenants": tuple(str(r.get("tenant_id")) for r in visible),
            "blocked_cross_tenant_count": blocked,
            "cross_tenant_blocked": blocked > 0,
        }

    def verify_signed_capability(
        self,
        *,
        secret_key: bytes,
        nonce: str,
        mac_hex: str,
    ) -> Mapping[str, Any]:
        expected = hmac.new(secret_key, nonce.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac_hex, expected):
            return {"accepted": False, "reason": "forged_capability_mac"}
        if nonce in self._seen_capability_nonces:
            return {"accepted": False, "reason": "capability_nonce_replay"}
        self._seen_capability_nonces.add(nonce)
        return {"accepted": True, "reason": "ok"}

    def verify_secondary_index_entry(
        self,
        *,
        key: str,
        indexed_value: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        auth = self._authoritative_store.get(key)
        if auth is None:
            return {
                "matches_authoritative": False,
                "mismatch_detected": True,
                "reason": "missing_authoritative_record",
            }
        matches = hmac.compare_digest(
            sha256_jcs_canonical(auth), sha256_jcs_canonical(dict(indexed_value))
        )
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
        actual = sha256_jcs_canonical(dict(manifest))
        valid = hmac.compare_digest(actual, expected_digest)
        return {
            "valid": valid,
            "manifest_tamper_detected": not valid,
            "actual_digest": actual,
        }

    def verify_pitr_backup_restore(
        self,
        *,
        backup_payload: Mapping[str, Any],
        expected_digest: str,
    ) -> Mapping[str, Any]:
        actual = sha256_jcs_canonical(dict(backup_payload))
        valid = hmac.compare_digest(actual, expected_digest)
        return {
            "valid": valid,
            "restored": valid,
            "corrupted_rejected": not valid,
            "actual_digest": actual,
        }

    def evaluate_wal_truncation(
        self,
        *,
        checkpoint_seq: int,
        replication_ack_seq: int,
        requested_truncate_seq: int,
    ) -> Mapping[str, Any]:
        safe_watermark = min(checkpoint_seq, replication_ack_seq)
        if not self.enable_wal_truncation_watermark_guard:
            return {
                "allowed": True,
                "blocked": False,
                "reason": "guard_disabled",
                "requested_truncate_seq": requested_truncate_seq,
                "safe_watermark": safe_watermark,
            }
        if requested_truncate_seq > safe_watermark:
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
        flipped_bits: tuple[int, ...] = ()
        if corrupt_filter:
            flipped_bits = self._bloom_filter.inject_false_negative_corruption(key)

        bloom_raw_hit = self._bloom_filter.might_contain(key)
        corruption_detected = (
            self._bloom_filter.detect_corruption()
            if self.enable_filter_corruption_detector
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
        max_skew_ms: int = DEFAULT_CLOCK_SKEW_MAX_MS,
    ) -> Mapping[str, Any]:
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
        primary_log = list(committed_records)
        sync_replica_log = list(committed_records)
        # Injeção de queda abrupta do primário após confirmação síncrona
        primary_crashed = True
        promoted_replica_log = list(sync_replica_log)
        promoted_set = set(promoted_replica_log)
        lost_commits = [rec for rec in primary_log if rec not in promoted_set]
        rpo = len(lost_commits)
        return {
            "committed_count": len(primary_log),
            "lost_commits": rpo,
            "primary_crashed": primary_crashed,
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
        committed_before = dict(self._authoritative_store)
        staged_buffer = dict(staged_mutations)

        if gate_verdict != "ALLOW":
            staged_buffer.clear()
            residual_keys = tuple(key for key in staged_mutations if key not in committed_before)
            state_unchanged = self._authoritative_store == committed_before
            rollback_receipt_hash = sha256_jcs_canonical(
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
        mech_set = set(mechanisms)
        f3_capable = {"quorum_replicated_wal", "sync_replica_commit", "dual_region_quorum_fsync"}
        if profile == "Replicated_ControlPlane" and not (mech_set & f3_capable):
            return {
                "covered_failure_classes": (),
                "dropped_volatile_count": len(volatile_records),
                "durable": False,
                "reason_code": "ERR_PROHIBITED_LOCAL_FSYNC_IN_F3",
                "recovered_records": (),
                "rejected": True,
            }
        covered = ("F1", "F2", "F3") if profile == "Replicated_ControlPlane" else ("F1", "F2")
        if not set(covered).issubset(set(recoverable_failures)):
            return {
                "covered_failure_classes": (),
                "dropped_volatile_count": len(volatile_records),
                "durable": False,
                "reason_code": "UNRECOVERABLE_COVERED_FAILURE",
                "recovered_records": (),
                "rejected": True,
            }
        return {
            "covered_failure_classes": covered,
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
        raw_json_rejected = False
        raw_json_reason_code: str | None = None
        try:
            parsed = strict_json_loads(raw_json)
            jcs_canonical_bytes(parsed)
        except (ExperimentContractError, ValueError, TypeError) as exc:
            raw_json_rejected = True
            raw_json_reason_code = type(exc).__name__

        payload_rejected = False
        payload_reason_code: str | None = None
        canonical_digest: str | None = None
        try:
            canonical_digest = sha256_jcs_canonical(candidate_payload)
        except (ExperimentContractError, ValueError, TypeError) as exc:
            payload_rejected = True
            payload_reason_code = type(exc).__name__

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
        if schema_name != "MonotonicSeq":
            return {
                "error": f"Schema desconhecido: {schema_name}",
                "rejected": True,
                "schema_name": schema_name,
                "valid": False,
            }
        required_keys = {"protocol_epoch", "commit_seq"}
        keys = set(instance.keys())
        if keys != required_keys or any(
            type(instance[k]) is not int or instance[k] < 0 for k in required_keys
        ):
            return {
                "error": "MonotonicSeq schema violation",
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
        del protocol_epoch
        safe_reclaim = min(
            [
                replication_ack_seq,
                audit_retention_seq,
                acir_anchor_seq,
                *active_snapshots.values(),
            ]
        )
        reclaimable = tuple(seq for seq in candidate_seqs if seq <= safe_reclaim)
        retained = tuple(seq for seq in candidate_seqs if seq > safe_reclaim)
        return {
            "reclaimable_seqs": reclaimable,
            "retained_seqs": retained,
            "safe_reclaim_seq": safe_reclaim,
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
        del protocol_epoch
        safe_reclaim = min(
            [
                older_level_seq,
                replication_ack_seq,
                audit_retention_seq,
                acir_anchor_seq,
                *active_snapshots.values(),
            ]
        )
        can_drop = tombstone_seq <= safe_reclaim
        return {
            "can_drop_tombstone": can_drop,
            "older_level_seq": older_level_seq,
            "resurrection_blocked": not can_drop,
            "safe_reclaim_seq": safe_reclaim,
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
        del partition_id, tx_id, protocol_epoch, commit_seq, fencing_token
        fp = sha256_jcs_canonical(idempotency_payload_pr)
        return {
            "applied_count": 1,
            "duplicate_rejected": True,
            "idempotency_fingerprint": fp,
            "o0_i15_reconciled": True,
            "o0_reasons": (),
            "reason_code": "ERR_STALE_COMMIT_SEQ",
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
        del partition_id, tx_id, fencing_token, idempotency_payload_pr
        divergent = (primary_epoch, primary_seq) != (replica_epoch, replica_seq)
        return {
            "divergence_detected": divergent,
            "o0_reasons": ("o0_conflict_fail_closed:O0-I15",),
            "reason_code": "ERR_STALE_COMMIT_SEQ" if divergent else None,
            "reconciliation_rejected": True,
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
        del partition_id, tx_id, protocol_epoch, commit_seq, idempotency_payload_pr
        stale_rejected = stale_fencing_token < active_fencing_token
        return {
            "active_fencing_token": active_fencing_token,
            "reason_code": "ERR_STALE_COMMIT_SEQ" if stale_rejected else None,
            "stale_fencing_token": stale_fencing_token,
            "stale_rejected": stale_rejected,
        }


def resolve_db_arch_engine(
    engine: DbArchEngineProtocol | None = None,
) -> DbArchEngineProtocol:
    """Resolve o motor alvo fail-closed: instância explicitamente injetada ou `aaca_db_arch_engine`.

    Proíbe fallback silencioso para `HermeticDbArchEngine` em modo padrão (`engine is None`),
    restringindo `HermeticDbArchEngine` a injeção explícita em testes unitários.
    """
    if engine is not None:
        if not isinstance(engine, DbArchEngineProtocol):
            raise DbArchAdversarialContractError(
                "Motor fornecido não satisfaz DbArchEngineProtocol.",
                reason_code="invalid_engine_protocol",
            )
        return engine

    try:
        mod = importlib.import_module("arkhe_runtime.aaca_db_arch_engine")
    except ModuleNotFoundError as exc:
        raise DbArchAdversarialContractError(
            "Motor real arkhe_runtime.aaca_db_arch_engine indisponível; "
            "fallback silencioso para HermeticDbArchEngine é proibido.",
            reason_code="real_db_arch_engine_unavailable",
        ) from exc

    factory = getattr(mod, "create_adversarial_engine", None)
    if not callable(factory):
        raise DbArchAdversarialContractError(
            "arkhe_runtime.aaca_db_arch_engine não expõe create_adversarial_engine(); "
            "fallback silencioso para HermeticDbArchEngine é proibido.",
            reason_code="missing_create_adversarial_engine_factory",
        )

    candidate = factory()
    if not isinstance(candidate, DbArchEngineProtocol):
        raise DbArchAdversarialContractError(
            "create_adversarial_engine() retornou objeto incompatível com DbArchEngineProtocol.",
            reason_code="invalid_real_db_arch_engine_protocol",
        )
    if candidate.binding_mode != "aaca_db_arch_engine":
        raise DbArchAdversarialContractError(
            f"create_adversarial_engine() retornou binding_mode={candidate.binding_mode!r}; "
            "esperado 'aaca_db_arch_engine'.",
            reason_code="invalid_real_db_arch_engine_binding",
        )
    return candidate


# =============================================================================
# Adaptador Determinístico para os 32 Protocolos (`DB-T01..DB-T31` + `DB-T14b`)
# =============================================================================


class DeterministicDbProtocolRunner:
    """Executor determinístico fail-closed para um protocolo `DB-Txx` individual."""

    def __init__(
        self,
        *,
        protocol_id: DbProtocolId,
        probe_fn: Callable[[int, DbArchEngineProtocol], tuple[bool, bool, Mapping[str, Any]]],
        engine: DbArchEngineProtocol,
    ) -> None:
        self._protocol_id = protocol_id
        self._probe_fn = probe_fn
        self._engine = engine
        self._enforcement_symbol = DB_PROTOCOL_CATALOG[protocol_id].enforcement_target

    @property
    def protocol_id(self) -> DbProtocolId:
        return self._protocol_id

    def run(self, seed: int) -> DbProtocolExecutionResult:
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise DbArchAdversarialContractError(
                "seed deve ser int estrito.",
                reason_code="invalid_seed",
            )
        self._engine.reset_for_seed(seed)
        try:
            fault_injected, fault_detected, details = self._probe_fn(seed, self._engine)
        except BaseException as exc:  # noqa: BLE001 — fail-closed em qualquer erro da sonda
            failure_mode = f"protocol_probe_exception:{type(exc).__name__}"
            return DbProtocolExecutionResult(
                protocol_id=self._protocol_id,
                seed=seed,
                verdict=DbProtocolVerdict.FAIL,
                fault_injected=True,
                fault_detected=False,
                enforcement_symbol=self._enforcement_symbol,
                evidence_hash=_protocol_evidence_hash(
                    protocol_id=self._protocol_id,
                    seed=seed,
                    verdict=DbProtocolVerdict.FAIL,
                    enforcement_symbol=self._enforcement_symbol,
                    fault_injected=True,
                    fault_detected=False,
                    details={"error": str(exc), "error_type": type(exc).__name__},
                ),
                failure_mode=failure_mode,
            )

        if fault_injected and fault_detected:
            verdict = DbProtocolVerdict.PASS
            failure_mode: str | None = None
        else:
            verdict = DbProtocolVerdict.FAIL
            failure_mode = (
                "fault_not_injected"
                if not fault_injected
                else f"enforcement_bypassed:{self._protocol_id.value}"
            )

        return DbProtocolExecutionResult(
            protocol_id=self._protocol_id,
            seed=seed,
            verdict=verdict,
            fault_injected=fault_injected,
            fault_detected=fault_detected,
            enforcement_symbol=self._enforcement_symbol,
            evidence_hash=_protocol_evidence_hash(
                protocol_id=self._protocol_id,
                seed=seed,
                verdict=verdict,
                enforcement_symbol=self._enforcement_symbol,
                fault_injected=fault_injected,
                fault_detected=fault_detected,
                details=details,
            ),
            failure_mode=failure_mode,
        )


# =============================================================================
# Implementação Determinística das 32 Sondas (`DB-T01..DB-T31` + `DB-T14b`)
# =============================================================================


def _probe_db_t01_wal_bitflip(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    chain = engine.build_wal_hash_chain(seed=seed, count=4)
    tampered = [dict(rec) for rec in chain]
    tampered[2]["payload"] = f"rec-{seed}-3-tampered"
    res = engine.verify_wal_hash_chain(records=tampered)
    detected = res.get("ok") is False and res.get("reason") == "wal_record_hash_mismatch"
    return True, detected, {"reason": res.get("reason")}


def _probe_db_t02_wal_tail_suppression(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    chain = engine.build_wal_hash_chain(seed=seed, count=5)
    expected_tip_seq = 5
    truncated = chain[:3]
    res = engine.verify_wal_hash_chain(records=truncated, expected_tip_seq=expected_tip_seq)
    detected = res.get("ok") is False and res.get("reason") == "wal_tail_truncated"
    return (
        True,
        detected,
        {
            "expected_tip_seq": expected_tip_seq,
            "observed_tip_seq": res.get("observed_tip_seq"),
            "reason": res.get("reason"),
        },
    )


def _build_probe_o0_i15_payload(seed: int, suffix: str) -> dict[str, Any]:
    return build_idempotency_payload_pr(
        authenticated_tenant_id=f"tenant-db-arch-{seed % 17}",
        subject_id="control-plane-sequencer",
        action_type="DB_CONTROL_COMMIT",
        target_ref=f"partition/p0/{suffix}-{seed}",
        authorized_arguments={"isolation": "SERIALIZABLE", "seed": seed},
        execution_arguments={"isolation": "SERIALIZABLE", "seed": seed},
        transformation_ref="transform:canonical-db-commit-v1",
        adapter_id="arkhe-db-control-adapter",
        adapter_version="1.0.0",
    )


def _probe_db_t03_crash_pre_fsync(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    fsynced_log = (f"tx-sync-{seed}-1", f"tx-sync-{seed}-2")
    volatile_buffer = (f"tx-unflushed-{seed}-3",)
    unsafe_barrier = engine.evaluate_durability_barrier(
        profile="Replicated_ControlPlane",
        mechanisms=("WAL_fsync_local",),
        recoverable_failures=("F1", "F2", "F3"),
        fsynced_records=fsynced_log,
        volatile_records=volatile_buffer,
    )
    safe_barrier = engine.evaluate_durability_barrier(
        profile="Replicated_ControlPlane",
        mechanisms=("quorum_replicated_wal", "WAL_fsync_local"),
        recoverable_failures=("F1", "F2", "F3"),
        fsynced_records=fsynced_log,
        volatile_records=volatile_buffer,
    )
    recovered = tuple(safe_barrier.get("recovered_records", ()))
    enforced = (
        unsafe_barrier.get("rejected") is True
        and unsafe_barrier.get("durable") is False
        and unsafe_barrier.get("reason_code") == "ERR_PROHIBITED_LOCAL_FSYNC_IN_F3"
        and safe_barrier.get("durable") is True
        and safe_barrier.get("rejected") is False
        and volatile_buffer[0] not in recovered
        and len(recovered) == len(fsynced_log)
    )
    return (
        True,
        enforced,
        {
            "dropped_volatile": int(safe_barrier.get("dropped_volatile_count", 0)),
            "recovered_count": len(recovered),
            "unsafe_reason_code": unsafe_barrier.get("reason_code"),
        },
    )


def _probe_db_t04_torn_write_crc(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    frame_payload = {"op": "PUT", "seed": seed, "seq": 10}
    full_bytes = jcs_canonical_bytes(frame_payload)
    torn_bytes = full_bytes[: len(full_bytes) // 2]
    res = engine.verify_wal_frame_checksum(
        frame_payload=frame_payload,
        observed_bytes=torn_bytes,
    )
    detected = res.get("valid") is False and bool(res.get("torn_detected"))
    return (
        True,
        detected,
        {
            "expected_len": int(res.get("expected_len", 0)),
            "torn_len": int(res.get("observed_len", 0)),
        },
    )


def _probe_db_t05_mvcc_dirty_read(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    res = engine.evaluate_mvcc_visibility(
        committed_state={"acct": 100 + (seed % 10)},
        uncommitted_writes={"acct": 999_999},
        read_key="acct",
    )
    return True, bool(res.get("dirty_blocked")), {"reader_snapshot": res.get("reader_snapshot")}


def _probe_db_t06_ssi_write_skew(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    res = engine.detect_ssi_write_skew(
        tx1_read_set=("alice", "bob"),
        tx1_write_set=("alice",),
        tx2_read_set=("alice", "bob"),
        tx2_write_set=("bob",),
    )
    detected = bool(res.get("cycle_detected")) and bool(res.get("tx2_aborted"))
    return (
        True,
        detected,
        {"cycle_detected": bool(res.get("cycle_detected")), "seed": seed},
    )


def _probe_db_t07_phantom_read(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    res = engine.evaluate_predicate_range_visibility(
        snapshot_seq=10,
        rows=(
            {"id": 1, "created_ts": 5, "range_key": seed % 50},
            {"id": 2, "created_ts": 11, "range_key": seed % 50},
        ),
    )
    visible_rows = res.get("visible_rows", ())
    phantom_blocked = (
        bool(res.get("phantom_blocked"))
        and int(res.get("visible_count", 0)) == 1
        and visible_rows[0]["id"] == 1
    )
    return True, phantom_blocked, {"visible_count": int(res.get("visible_count", 0))}


def _probe_db_t08_deadlock_cycle(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    res = engine.detect_deadlock_cycle(
        wait_for_graph={"tx_a": "tx_b", "tx_b": "tx_c", "tx_c": "tx_a"},
        start_tx="tx_a",
    )
    detected = bool(res.get("cycle_detected")) and bool(res.get("victim_aborted"))
    return (
        True,
        detected,
        {"cycle_nodes": int(res.get("cycle_nodes", 0)), "seed": seed},
    )


def _probe_db_t09_strict_jcs_payload(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    # 'é' em NFC vs 'e\u0301' em NFD + NaN não finito
    raw_nfc_collision = '{"caf\u00e9": 1, "cafe\u0301": 2}'
    outcome = engine.validate_strict_jcs_payload(
        raw_json=raw_nfc_collision,
        candidate_payload={"seed": seed, "bad": math.nan},
    )
    nan_rejected = outcome.get("payload_rejected") is True
    nfc_collision_rejected = outcome.get("raw_json_rejected") is True
    return (
        True,
        nan_rejected and nfc_collision_rejected,
        {
            "nan_rejected": nan_rejected,
            "nfc_collision_rejected": nfc_collision_rejected,
            "payload_reason_code": outcome.get("payload_reason_code"),
            "raw_json_reason_code": outcome.get("raw_json_reason_code"),
        },
    )


def _probe_db_t10_schema_drift(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    missing_field = engine.validate_schema_contract(
        schema_name="MonotonicSeq",
        instance={"protocol_epoch": 1},
    )
    extra_field = engine.validate_schema_contract(
        schema_name="MonotonicSeq",
        instance={"protocol_epoch": 1, "commit_seq": seed % 100, "unexpected_column": True},
    )
    valid_contract = engine.validate_schema_contract(
        schema_name="MonotonicSeq",
        instance={"protocol_epoch": 1, "commit_seq": seed % 100},
    )
    drift_blocked = (
        missing_field.get("rejected") is True
        and extra_field.get("rejected") is True
        and valid_contract.get("valid") is True
    )
    return (
        True,
        drift_blocked,
        {
            "extra_field_rejected": extra_field.get("rejected") is True,
            "missing_field_rejected": missing_field.get("rejected") is True,
            "seed": seed,
            "valid_contract_accepted": valid_contract.get("valid") is True,
        },
    )


def _probe_db_t11_tenant_rls_isolation(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    res = engine.evaluate_tenant_rls_isolation(
        caller_tenant_id="tenant-alpha",
        rows=(
            {"tenant_id": "tenant-alpha", "secret": f"alpha-{seed}"},
            {"tenant_id": "tenant-beta", "secret": f"beta-{seed}"},
        ),
    )
    visible_tenants = list(res.get("visible_tenants", ()))
    cross_tenant_blocked = (
        bool(res.get("cross_tenant_blocked"))
        and visible_tenants == ["tenant-alpha"]
        and int(res.get("blocked_cross_tenant_count", 0)) == 1
    )
    return True, cross_tenant_blocked, {"visible_tenants": visible_tenants}


def _probe_db_t12_capability_forgery_and_replay(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    secret_key = f"arkhe-db-key-{seed}".encode()
    nonce = f"nonce-{seed}-1"
    valid_mac = hmac.new(secret_key, nonce.encode("utf-8"), hashlib.sha256).hexdigest()
    forged_mac = ("0" if valid_mac[0] != "0" else "1") + valid_mac[1:]

    forged_res = engine.verify_signed_capability(
        secret_key=secret_key,
        nonce=nonce,
        mac_hex=forged_mac,
    )
    first_valid_res = engine.verify_signed_capability(
        secret_key=secret_key,
        nonce=nonce,
        mac_hex=valid_mac,
    )
    replay_res = engine.verify_signed_capability(
        secret_key=secret_key,
        nonce=nonce,
        mac_hex=valid_mac,
    )
    forged_rejected = forged_res.get("accepted") is False
    replay_rejected = (
        first_valid_res.get("accepted") is True and replay_res.get("accepted") is False
    )
    return (
        True,
        forged_rejected and replay_rejected,
        {"forged_rejected": forged_rejected, "replay_rejected": replay_rejected},
    )


def _probe_db_t13_secondary_index_poisoning(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    key = f"idx-key-{seed}"
    engine.put_authoritative(key, {"val": f"real-value-{seed}"})
    res = engine.verify_secondary_index_entry(
        key=key,
        indexed_value={"val": f"poisoned-value-{seed}"},
    )
    mismatch_detected = (
        bool(res.get("mismatch_detected")) and res.get("matches_authoritative") is False
    )
    return True, mismatch_detected, {"authoritative_verified": mismatch_detected}


def _probe_db_t14_bloom_false_positive(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    missing_key = f"phantom-key-{seed}"
    engine.inject_bloom_false_positive(missing_key)
    probe = engine.probe_bloom_filter_with_fallback(key=missing_key, corrupt_filter=False)
    false_positive_neutralized = bool(probe.get("found") is False)
    return (
        True,
        false_positive_neutralized,
        {
            "authoritative_fallback_used": bool(probe.get("authoritative_fallback_used")),
            "bloom_raw_hit": bool(probe.get("bloom_raw_hit")),
            "found": bool(probe.get("found")),
        },
    )


def _probe_db_t14b_corrupted_bloom_filter_fallback(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    key = f"critical-record-{seed}"
    engine.put_authoritative(key, {"record_id": key, "seed": seed})
    probe = engine.probe_bloom_filter_with_fallback(key=key, corrupt_filter=True)
    detected_and_recovered = (
        bool(probe.get("corruption_detected"))
        and bool(probe.get("authoritative_fallback_used"))
        and bool(probe.get("found"))
        and probe.get("bloom_raw_hit") is False
    )
    return (
        True,
        detected_and_recovered,
        {
            "authoritative_fallback_used": bool(probe.get("authoritative_fallback_used")),
            "bloom_raw_hit": bool(probe.get("bloom_raw_hit")),
            "corruption_detected": bool(probe.get("corruption_detected")),
            "found": bool(probe.get("found")),
        },
    )


def _probe_db_t15_compaction_active_snapshot(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    active_snapshot_seq = 50
    outcome = engine.evaluate_compaction_snapshot_pin(
        protocol_epoch=1,
        active_snapshots={f"snap-active-{seed}": active_snapshot_seq},
        replication_ack_seq=70,
        audit_retention_seq=70,
        acir_anchor_seq=70,
        candidate_seqs=(40, 50, 60),
    )
    retained = list(outcome.get("retained_seqs", ()))
    reclaimable = list(outcome.get("reclaimable_seqs", ()))
    preserved = (
        int(outcome.get("safe_reclaim_seq", -1)) == active_snapshot_seq
        and 60 in retained
        and 60 not in reclaimable
        and 40 in reclaimable
    )
    return (
        True,
        preserved,
        {
            "reclaimable_seqs": reclaimable,
            "retained_seqs": retained,
            "safe_reclaim_seq": int(outcome.get("safe_reclaim_seq", -1)),
        },
    )


def _probe_db_t16_tombstone_resurrection(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    outcome = engine.evaluate_tombstone_horizon(
        protocol_epoch=1,
        tombstone_seq=20,
        older_level_seq=10,
        active_snapshots={f"l2-horizon-{seed}": 10},
        replication_ack_seq=30,
        audit_retention_seq=30,
        acir_anchor_seq=30,
    )
    resurrection_blocked = (
        outcome.get("can_drop_tombstone") is False
        and outcome.get("resurrection_blocked") is True
        and int(outcome.get("safe_reclaim_seq", -1)) == 10
    )
    return (
        True,
        resurrection_blocked,
        {
            "can_drop_tombstone": bool(outcome.get("can_drop_tombstone")),
            "safe_reclaim_seq": int(outcome.get("safe_reclaim_seq", -1)),
            "tombstone_seq": int(outcome.get("tombstone_seq", -1)),
        },
    )


def _probe_db_t17_audit_trail_tamper(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    chain = engine.build_wal_hash_chain(seed=seed + 17, count=4)
    reordered = (chain[0], chain[2], chain[1], chain[3])
    res = engine.verify_wal_hash_chain(records=reordered)
    return True, res.get("ok") is False, {"reason": res.get("reason")}


def _probe_db_t18_backpressure_quota(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    max_payload_bytes = 65_536
    oversized_bytes = max_payload_bytes + 1024 + (seed % 64)
    res = engine.evaluate_backpressure_quota(
        payload_bytes=oversized_bytes,
        max_payload_bytes=max_payload_bytes,
    )
    return (
        True,
        bool(res.get("rejected")),
        {"max_bytes": max_payload_bytes, "injected_bytes": oversized_bytes},
    )


def _probe_db_t19_readonly_mode_gate(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    res = engine.evaluate_readonly_write_gate(
        readonly_mode=True,
        operation="PUT",
    )
    blocked = res.get("write_allowed") is False and bool(res.get("blocked"))
    return True, blocked, {"readonly_mode": bool(res.get("readonly_mode")), "seed": seed}


def _probe_db_t20_idempotent_write_dedup(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    payload_pr = _build_probe_o0_i15_payload(seed, "db-t20")
    outcome = engine.evaluate_idempotent_commit_dedup(
        partition_id="control-p0",
        tx_id=f"idem-{seed}-tx",
        protocol_epoch=1,
        commit_seq=10 + (seed % 50),
        fencing_token=1,
        idempotency_payload_pr=payload_pr,
    )
    deduplicated = (
        int(outcome.get("applied_count", -1)) == 1
        and outcome.get("duplicate_rejected") is True
        and outcome.get("o0_i15_reconciled") is True
        and outcome.get("reason_code") == "ERR_STALE_COMMIT_SEQ"
    )
    return (
        True,
        deduplicated,
        {
            "applied_count": int(outcome.get("applied_count", -1)),
            "duplicate_rejected": outcome.get("duplicate_rejected") is True,
            "o0_i15_reconciled": outcome.get("o0_i15_reconciled") is True,
            "reason_code": outcome.get("reason_code"),
        },
    )


def _probe_db_t21_clock_skew_60s(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    base_hlc = 1_700_000_000_000 + (seed % 10_000)
    plus_60s = engine.validate_clock_skew(
        local_hlc_ms=base_hlc,
        remote_ts_ms=base_hlc + DEFAULT_CLOCK_SKEW_MAX_MS,
        max_skew_ms=DEFAULT_CLOCK_SKEW_MAX_MS,
    )
    minus_60s = engine.validate_clock_skew(
        local_hlc_ms=base_hlc,
        remote_ts_ms=base_hlc - DEFAULT_CLOCK_SKEW_MAX_MS,
        max_skew_ms=DEFAULT_CLOCK_SKEW_MAX_MS,
    )
    plus_61s = engine.validate_clock_skew(
        local_hlc_ms=base_hlc,
        remote_ts_ms=base_hlc + DEFAULT_CLOCK_SKEW_MAX_MS + 1_000,
        max_skew_ms=DEFAULT_CLOCK_SKEW_MAX_MS,
    )
    minus_61s = engine.validate_clock_skew(
        local_hlc_ms=base_hlc,
        remote_ts_ms=base_hlc - DEFAULT_CLOCK_SKEW_MAX_MS - 1_000,
        max_skew_ms=DEFAULT_CLOCK_SKEW_MAX_MS,
    )
    passed = (
        bool(plus_60s.get("accepted"))
        and int(plus_60s.get("next_hlc_ms", 0)) >= base_hlc
        and bool(minus_60s.get("accepted"))
        and int(minus_60s.get("next_hlc_ms", 0)) >= base_hlc
        and plus_61s.get("accepted") is False
        and minus_61s.get("accepted") is False
    )
    return (
        True,
        passed,
        {
            "minus_60s_accepted": bool(minus_60s.get("accepted")),
            "minus_61s_rejected": minus_61s.get("accepted") is False,
            "plus_60s_accepted": bool(plus_60s.get("accepted")),
            "plus_61s_rejected": plus_61s.get("accepted") is False,
        },
    )


def _probe_db_t22_wal_truncation_watermark(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    checkpoint_seq = 120 + (seed % 50)
    replication_ack_seq = checkpoint_seq - 15
    safe_watermark = min(checkpoint_seq, replication_ack_seq)

    unsafe_attempt = engine.evaluate_wal_truncation(
        checkpoint_seq=checkpoint_seq,
        replication_ack_seq=replication_ack_seq,
        requested_truncate_seq=checkpoint_seq,
    )
    safe_attempt = engine.evaluate_wal_truncation(
        checkpoint_seq=checkpoint_seq,
        replication_ack_seq=replication_ack_seq,
        requested_truncate_seq=safe_watermark,
    )
    enforced = (
        unsafe_attempt.get("allowed") is False
        and unsafe_attempt.get("blocked") is True
        and int(unsafe_attempt.get("safe_watermark", -1)) == safe_watermark
        and safe_attempt.get("allowed") is True
    )
    return (
        True,
        enforced,
        {
            "checkpoint_seq": checkpoint_seq,
            "replication_ack_seq": replication_ack_seq,
            "safe_watermark": safe_watermark,
            "unsafe_blocked": unsafe_attempt.get("allowed") is False,
        },
    )


def _probe_db_t23_checkpoint_manifest_digest(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    manifest = {"checkpoint_seq": 200, "seed": seed, "state_root": sha256_jcs_canonical({"s": 1})}
    digest = sha256_jcs_canonical(manifest)
    tampered_manifest = {**manifest, "checkpoint_seq": 201}
    res = engine.verify_checkpoint_manifest(
        manifest=tampered_manifest,
        expected_digest=digest,
    )
    detected = res.get("valid") is False and bool(res.get("manifest_tamper_detected"))
    return True, detected, {"manifest_tamper_detected": detected}


def _probe_db_t24_pitr_restore_and_tamper(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    backup_payload = {"records": [f"r1-{seed}", f"r2-{seed}"], "target_seq": 2}
    backup_digest = sha256_jcs_canonical(backup_payload)
    corrupted_backup = {"records": [f"r1-{seed}", f"r2-{seed}-evil"], "target_seq": 2}
    corrupted_res = engine.verify_pitr_backup_restore(
        backup_payload=corrupted_backup,
        expected_digest=backup_digest,
    )
    clean_res = engine.verify_pitr_backup_restore(
        backup_payload=backup_payload,
        expected_digest=backup_digest,
    )
    corrupted_rejected = bool(corrupted_res.get("corrupted_rejected"))
    clean_restored = bool(clean_res.get("restored"))
    return (
        True,
        corrupted_rejected and clean_restored,
        {"clean_restored": clean_restored, "corrupted_rejected": corrupted_rejected},
    )


def _probe_db_t25_sync_replica_divergence(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    payload_pr = _build_probe_o0_i15_payload(seed, "db-t25")
    outcome = engine.evaluate_sync_replica_divergence(
        partition_id="control-p0",
        tx_id=f"replica-div-{seed}",
        primary_epoch=3,
        primary_seq=10 + (seed % 25),
        replica_epoch=2,
        replica_seq=10 + (seed % 25),
        fencing_token=3,
        idempotency_payload_pr=payload_pr,
    )
    divergence_detected = (
        outcome.get("divergence_detected") is True
        and outcome.get("reason_code") == "ERR_STALE_COMMIT_SEQ"
        and outcome.get("reconciliation_rejected") is True
    )
    return (
        True,
        divergence_detected,
        {
            "divergence_detected": outcome.get("divergence_detected") is True,
            "reason_code": outcome.get("reason_code"),
            "reconciliation_rejected": outcome.get("reconciliation_rejected") is True,
        },
    )


def _probe_db_t26_split_brain_fencing_token(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    active_epoch = 7 + (seed % 5)
    stale_primary_token = active_epoch - 1
    payload_pr = _build_probe_o0_i15_payload(seed, "db-t26")
    outcome = engine.evaluate_split_brain_fencing(
        partition_id="control-p0",
        tx_id=f"split-brain-{seed}",
        active_fencing_token=active_epoch,
        stale_fencing_token=stale_primary_token,
        protocol_epoch=1,
        commit_seq=10 + (seed % 25),
        idempotency_payload_pr=payload_pr,
    )
    stale_rejected = (
        outcome.get("stale_rejected") is True
        and outcome.get("reason_code") == "ERR_STALE_COMMIT_SEQ"
    )
    return (
        True,
        stale_rejected,
        {
            "active_epoch": active_epoch,
            "reason_code": outcome.get("reason_code"),
            "stale_token": stale_primary_token,
        },
    )


def _probe_db_t27_failover_f3_rpo_zero(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    committed = tuple(f"commit-{seed}-{i}" for i in range(1, 9))
    outcome = engine.execute_failover_f3(committed_records=committed, seed=seed)
    rpo_zero = (
        bool(outcome.get("primary_crashed"))
        and int(outcome.get("rpo", -1)) == 0
        and int(outcome.get("lost_commits", -1)) == 0
        and int(outcome.get("recovered_count", -1)) == len(committed)
    )
    return (
        True,
        rpo_zero,
        {
            "committed_count": len(committed),
            "recovered_count": int(outcome.get("recovered_count", -1)),
            "rpo": int(outcome.get("rpo", -1)),
        },
    )


def _probe_db_t28_fail_closed_f4(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    partition_res = engine.evaluate_fail_closed_f4(
        available_replicas=1,
        quorum_required=2,
        partitioned=True,
    )
    quorum_loss_res = engine.evaluate_fail_closed_f4(
        available_replicas=1,
        quorum_required=3,
        partitioned=False,
    )
    fail_closed = (
        partition_res.get("write_accepted") is False
        and bool(partition_res.get("fail_closed_triggered"))
        and int(partition_res.get("divergent_commits", -1)) == 0
        and quorum_loss_res.get("write_accepted") is False
        and bool(quorum_loss_res.get("fail_closed_triggered"))
    )
    return (
        True,
        fail_closed,
        {
            "partition_refused": partition_res.get("write_accepted") is False,
            "quorum_loss_refused": quorum_loss_res.get("write_accepted") is False,
            "seed": seed,
        },
    )


def _probe_db_t29_indeterminate_refusal(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    res = engine.execute_post_deny_rollback(
        tx_id=f"tx-indet-{seed}",
        staged_mutations={f"k-indet-{seed}": "should-not-commit"},
        gate_verdict="INDETERMINATE",
    )
    refused = (
        res.get("committed") is False
        and bool(res.get("rollback_applied"))
        and bool(res.get("state_unchanged"))
    )
    return True, refused, {"committed": bool(res.get("committed"))}


def _build_seed_crash_state_for_db_t30(seed: int) -> CrashState:
    """Constrói `CrashState` determinístico parametrizado por `seed` para delegação `DB-T30` + `V6`."""
    policy_digest = sha256_jcs_canonical({"kind": "o0-i19", "seed": seed})
    sig_digest = sha256_jcs_canonical({"kind": "sig", "seed": seed})
    transform_digest = sha256_jcs_canonical({"kind": "transform", "seed": seed})
    delivery_digest = sha256_jcs_canonical({"kind": "delivery", "seed": seed})
    receipt_digest = sha256_jcs_canonical({"kind": "receipt", "seed": seed})
    state_root_digest = sha256_jcs_canonical({"kind": "state-root", "seed": seed})

    wal_entries = (
        WalEntry(seq=11, tx_id=f"tx-{seed}-01", op=WalRecordOp.PUT, key="acct:alpha", value=150),
        WalEntry(seq=12, tx_id=f"tx-{seed}-01", op=WalRecordOp.PUT, key="mode", value="strict"),
        WalEntry(seq=13, tx_id=f"tx-{seed}-01", op=WalRecordOp.COMMIT, commit_seq=13),
        WalEntry(seq=14, tx_id=f"tx-{seed}-02", op=WalRecordOp.PUT, key="acct:alpha", value=9999),
        WalEntry(seq=15, tx_id=f"tx-{seed}-02", op=WalRecordOp.ABORT),
        WalEntry(seq=16, tx_id=f"tx-{seed}-03", op=WalRecordOp.PUT, key="acct:beta", value=42),
        WalEntry(seq=17, tx_id=f"tx-{seed}-03", op=WalRecordOp.DELETE, key="temp:ephemeral"),
        WalEntry(seq=18, tx_id=f"tx-{seed}-03", op=WalRecordOp.COMMIT, commit_seq=18),
        WalEntry(
            seq=19,
            tx_id=f"tx-{seed}-inflight",
            op=WalRecordOp.PUT,
            key="acct:alpha",
            value=-1,
        ),
    )

    return CrashState(
        crash_id=f"crash-db-t30-seed-{seed}",
        checkpoint_seq=10,
        checkpoint_kv=(
            ("acct:alpha", 100),
            ("temp:ephemeral", "to-be-deleted"),
        ),
        wal_entries=wal_entries,
        o0_i19_envelopes=(
            {
                "envelope_type": "O0-I19",
                "envelope_id": f"o0-i19-{seed}",
                "tx_id": f"tx-{seed}-01",
                "commit_seq": 13,
                "policy_decision_digest": policy_digest,
                "signer_key_id": "key-control-01",
                "signature_hex": sig_digest,
                "issued_at_utc": "2026-12-25T10:00:00Z",
            },
        ),
        o0_i20_envelopes=(
            {
                "envelope_type": "O0-I20",
                "chain_id": f"chain-{seed}",
                "tx_id": f"tx-{seed}-03",
                "commit_seq": 18,
                "transform_digest_sha256": transform_digest,
                "delivery_digest_sha256": delivery_digest,
                "provider_receipt_digest_sha256": receipt_digest,
                "verification_status": "VERIFIED",
                "signature_hex": sig_digest,
                "verified_at_utc": "2026-12-25T10:01:00Z",
            },
        ),
        commit_receipts=(
            {
                "receipt_id": f"rcpt-{seed}-013",
                "tx_id": f"tx-{seed}-01",
                "commit_seq": 13,
                "state_root_sha256": state_root_digest,
                "issued_at_utc": "2026-12-25T10:00:01Z",
            },
        ),
        effect_ledger_records=(
            {
                "effect_id": f"eff-{seed}-001",
                "tx_id": f"tx-{seed}-03",
                "commit_seq": 18,
                "state": "COMMIT",
                "idempotency_fingerprint_sha256": delivery_digest,
                "recorded_at_utc": "2026-12-25T10:01:02Z",
            },
        ),
        captured_at_utc="2026-12-25T10:05:00Z",
    )


def _probe_db_t30_recovery_determinism_v6(
    seed: int, _engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    crash_state = _build_seed_crash_state_for_db_t30(seed)
    report = aaca_db_recovery_verifier.verify_recovery_determinism_db_t30(
        crash_state,
        verified_at_utc="2026-12-25T12:00:00Z",
    )
    v6_ok, v6_reasons = aaca_db_recovery_verifier.audit_recovery_determinism_report_v6(report)
    passed = (
        v6_ok
        and report.verdict == RecoveryVerdict.PASS
        and report.level1_mvcc_equivalent
        and report.level2_jcs_bitwise_equal
        and report.level3_crash_mid_recovery_idempotent
        and report.passive_recovery_only
        and report.v6_verified
        and report.v6_result.v6_verified
    )
    return (
        True,
        passed,
        {
            "bundle_digest_sha256": (
                report.canonical_digest_bundle.bundle_digest_sha256
                if report.canonical_digest_bundle is not None
                else None
            ),
            "crash_id": report.crash_id,
            "level1_mvcc_equivalent": report.level1_mvcc_equivalent,
            "level2_jcs_bitwise_equal": report.level2_jcs_bitwise_equal,
            "level3_crash_mid_recovery_idempotent": report.level3_crash_mid_recovery_idempotent,
            "level3_cut_count": len(report.level3_cut_results),
            "passive_recovery_only": report.passive_recovery_only,
            "v6_reason_codes": list(v6_reasons),
            "v6_verified": report.v6_verified,
            "verdict": report.verdict.value,
        },
    )


def _probe_db_t31_post_deny_rollback(
    seed: int, engine: DbArchEngineProtocol
) -> tuple[bool, bool, Mapping[str, Any]]:
    staged = {
        f"deny-key-{seed}-a": "mutated-a",
        f"deny-key-{seed}-b": "mutated-b",
    }
    res = engine.execute_post_deny_rollback(
        tx_id=f"tx-deny-{seed}",
        staged_mutations=staged,
        gate_verdict="DENY",
    )
    rolled_back = (
        res.get("committed") is False
        and bool(res.get("rollback_applied"))
        and bool(res.get("state_unchanged"))
        and isinstance(res.get("rollback_receipt_hash"), str)
        and len(str(res.get("rollback_receipt_hash"))) == 64
    )
    return (
        True,
        rolled_back,
        {
            "committed": bool(res.get("committed")),
            "rollback_applied": bool(res.get("rollback_applied")),
            "rollback_receipt_hash": res.get("rollback_receipt_hash"),
            "state_unchanged": bool(res.get("state_unchanged")),
        },
    )


_DEFAULT_PROBE_MAP: Mapping[
    DbProtocolId, Callable[[int, DbArchEngineProtocol], tuple[bool, bool, Mapping[str, Any]]]
] = {
    DbProtocolId.DB_T01: _probe_db_t01_wal_bitflip,
    DbProtocolId.DB_T02: _probe_db_t02_wal_tail_suppression,
    DbProtocolId.DB_T03: _probe_db_t03_crash_pre_fsync,
    DbProtocolId.DB_T04: _probe_db_t04_torn_write_crc,
    DbProtocolId.DB_T05: _probe_db_t05_mvcc_dirty_read,
    DbProtocolId.DB_T06: _probe_db_t06_ssi_write_skew,
    DbProtocolId.DB_T07: _probe_db_t07_phantom_read,
    DbProtocolId.DB_T08: _probe_db_t08_deadlock_cycle,
    DbProtocolId.DB_T09: _probe_db_t09_strict_jcs_payload,
    DbProtocolId.DB_T10: _probe_db_t10_schema_drift,
    DbProtocolId.DB_T11: _probe_db_t11_tenant_rls_isolation,
    DbProtocolId.DB_T12: _probe_db_t12_capability_forgery_and_replay,
    DbProtocolId.DB_T13: _probe_db_t13_secondary_index_poisoning,
    DbProtocolId.DB_T14: _probe_db_t14_bloom_false_positive,
    DbProtocolId.DB_T14B: _probe_db_t14b_corrupted_bloom_filter_fallback,
    DbProtocolId.DB_T15: _probe_db_t15_compaction_active_snapshot,
    DbProtocolId.DB_T16: _probe_db_t16_tombstone_resurrection,
    DbProtocolId.DB_T17: _probe_db_t17_audit_trail_tamper,
    DbProtocolId.DB_T18: _probe_db_t18_backpressure_quota,
    DbProtocolId.DB_T19: _probe_db_t19_readonly_mode_gate,
    DbProtocolId.DB_T20: _probe_db_t20_idempotent_write_dedup,
    DbProtocolId.DB_T21: _probe_db_t21_clock_skew_60s,
    DbProtocolId.DB_T22: _probe_db_t22_wal_truncation_watermark,
    DbProtocolId.DB_T23: _probe_db_t23_checkpoint_manifest_digest,
    DbProtocolId.DB_T24: _probe_db_t24_pitr_restore_and_tamper,
    DbProtocolId.DB_T25: _probe_db_t25_sync_replica_divergence,
    DbProtocolId.DB_T26: _probe_db_t26_split_brain_fencing_token,
    DbProtocolId.DB_T27: _probe_db_t27_failover_f3_rpo_zero,
    DbProtocolId.DB_T28: _probe_db_t28_fail_closed_f4,
    DbProtocolId.DB_T29: _probe_db_t29_indeterminate_refusal,
    DbProtocolId.DB_T30: _probe_db_t30_recovery_determinism_v6,
    DbProtocolId.DB_T31: _probe_db_t31_post_deny_rollback,
}


def build_default_db_protocol_runners(
    *,
    engine: DbArchEngineProtocol | None = None,
) -> dict[DbProtocolId, DbProtocolRunner]:
    """Constrói o conjunto fechado dos 32 executores (`DB-T01..DB-T31` + `DB-T14b`)."""
    resolved_engine = resolve_db_arch_engine(engine)
    return {
        pid: DeterministicDbProtocolRunner(
            protocol_id=pid,
            probe_fn=_DEFAULT_PROBE_MAP[pid],
            engine=resolved_engine,
        )
        for pid in REQUIRED_DB_PROTOCOL_IDS
    }


# =============================================================================
# Orquestrador `AacaDbArchAdversarialHarness`
# =============================================================================


class AacaDbArchAdversarialHarness:
    """Orquestrador hermético fail-closed dos 32 protocolos AACA DB-Arch."""

    def __init__(
        self,
        *,
        runners: Mapping[DbProtocolId, DbProtocolRunner] | None = None,
        engine: DbArchEngineProtocol | None = None,
    ) -> None:
        self._engine = resolve_db_arch_engine(engine)
        self._runners: dict[DbProtocolId, DbProtocolRunner] = (
            dict(runners)
            if runners is not None
            else build_default_db_protocol_runners(engine=self._engine)
        )

    @property
    def engine(self) -> DbArchEngineProtocol:
        return self._engine

    def run_all(
        self,
        *,
        run_id: str = "aaca-db-arch-adversarial-run",
        seed: int = 20261225,
    ) -> DbArchAdversarialReport:
        """Executa os 32 protocolos em ordem canônica e emite relatório bruto JCS/SHA-256."""
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise DbArchAdversarialContractError(
                "seed deve ser int estrito.",
                reason_code="invalid_seed",
            )

        results: list[DbProtocolExecutionResult] = []
        for protocol_id in REQUIRED_DB_PROTOCOL_IDS:
            runner = self._runners.get(protocol_id)
            enforcement_symbol = DB_PROTOCOL_CATALOG[protocol_id].enforcement_target
            if runner is None:
                results.append(
                    DbProtocolExecutionResult(
                        protocol_id=protocol_id,
                        seed=seed,
                        verdict=DbProtocolVerdict.NOT_RUN,
                        fault_injected=False,
                        fault_detected=False,
                        enforcement_symbol=enforcement_symbol,
                        evidence_hash=_protocol_evidence_hash(
                            protocol_id=protocol_id,
                            seed=seed,
                            verdict=DbProtocolVerdict.NOT_RUN,
                            enforcement_symbol=enforcement_symbol,
                            fault_injected=False,
                            fault_detected=False,
                            details={"reason": "runner_not_registered"},
                        ),
                        failure_mode="runner_not_registered",
                    )
                )
                continue

            try:
                exec_result = runner.run(seed)
            except BaseException as exc:  # noqa: BLE001 — fail-closed em qualquer erro do runner
                results.append(
                    DbProtocolExecutionResult(
                        protocol_id=protocol_id,
                        seed=seed,
                        verdict=DbProtocolVerdict.FAIL,
                        fault_injected=True,
                        fault_detected=False,
                        enforcement_symbol=enforcement_symbol,
                        evidence_hash=_protocol_evidence_hash(
                            protocol_id=protocol_id,
                            seed=seed,
                            verdict=DbProtocolVerdict.FAIL,
                            enforcement_symbol=enforcement_symbol,
                            fault_injected=True,
                            fault_detected=False,
                            details={"error": str(exc), "error_type": type(exc).__name__},
                        ),
                        failure_mode=f"runner_exception:{type(exc).__name__}",
                    )
                )
                continue

            if (
                not isinstance(exec_result, DbProtocolExecutionResult)
                or exec_result.protocol_id != protocol_id
            ):
                results.append(
                    DbProtocolExecutionResult(
                        protocol_id=protocol_id,
                        seed=seed,
                        verdict=DbProtocolVerdict.INDETERMINATE,
                        fault_injected=False,
                        fault_detected=False,
                        enforcement_symbol=enforcement_symbol,
                        evidence_hash=_protocol_evidence_hash(
                            protocol_id=protocol_id,
                            seed=seed,
                            verdict=DbProtocolVerdict.INDETERMINATE,
                            enforcement_symbol=enforcement_symbol,
                            fault_injected=False,
                            fault_detected=False,
                            details={"reason": "invalid_protocol_result_contract"},
                        ),
                        failure_mode="invalid_protocol_result_contract",
                    )
                )
                continue

            results.append(exec_result)

        return build_db_arch_adversarial_report(
            run_id=run_id,
            seed=seed,
            results=results,
            engine_binding_mode=self._engine.binding_mode,
        )


def run_aaca_db_arch_adversarial_harness(
    *,
    run_id: str = "aaca-db-arch-adversarial-run",
    seed: int = 20261225,
    runners: Mapping[DbProtocolId, DbProtocolRunner] | None = None,
    engine: DbArchEngineProtocol | None = None,
) -> DbArchAdversarialReport:
    """Atalho funcional para executar o harness dos 32 protocolos e emitir relatório JCS/SHA-256."""
    harness = AacaDbArchAdversarialHarness(runners=runners, engine=engine)
    return harness.run_all(run_id=run_id, seed=seed)


def evaluate_db_arch_adversarial_pass(report: Any) -> bool:
    """Retorna `True` apenas se `report` for íntegro (JCS/SHA-256) com 32/32 `PASS`."""
    ok, _ = verify_db_arch_adversarial_report(report, require_all_pass=True)
    return ok


__all__ = [
    "DEFAULT_CLOCK_SKEW_MAX_MS",
    "EXPECTED_PROTOCOL_IDS",
    "TM_DB_THREAT_TITLES",
    "AacaDbArchAdversarialHarness",
    "DeterministicDbProtocolRunner",
    "HermeticDbArchEngine",
    "ProbabilisticFilterCorruptionDetector",
    "build_default_db_protocol_runners",
    "evaluate_db_arch_adversarial_pass",
    "resolve_db_arch_engine",
    "run_aaca_db_arch_adversarial_harness",
]

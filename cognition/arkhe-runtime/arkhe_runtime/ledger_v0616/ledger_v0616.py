#!/usr/bin/env python3
"""
LedgerV0616 (v0.6.16-draft) — Complete Self-Contained Hardening of M1/M4 Ledger & Recovery.

Closes all pending findings from the v0.6.15 static audit (H-165..H-172, P1-01..P1-08,
plus carried-over H-143, H-156, H-160, and frozen invariants I-1..I-5):
  - H-165 (I-2): Closed anchor entry schema; `approval_digest` is MANDATORY hex64 on
                 `APPROVED`, FORBIDDEN (must be None) on all other states, and
                 strictly matched against `.recovery_approved.json` in the gate.
  - H-166: Closed anchor root schema, Ed25519 signature by `anchor_authority`, and
           validation of ALL entries in the registry on every load.
  - H-167 (I-3): Post-approval causal continuity separating immutable `snapshot_*`
                 from evolving monotonic `current_*` (`current_head_digest`,
                 `current_event_count`, `current_file_sha256`), verifying byte-prefix
                 derivation from `snapshot_recovered_sha256` on every transaction/audit.
  - H-168 (I-4): Resumable persistent phase state machines across ALL multi-step
                 persistence operations (`quarantine_and_recover_segment`,
                 `resume_from_recovery`, and `_run_tx` + `reconcile_in_flight_tx`).
  - H-169: Closed manifest validation (all 21 fields, `last_valid_event_digest` vs
           count cross-check, path distinctness, full-ancestor anti-symlink check,
           `allowed_root` containment, explicit retention policy).
  - H-172: Complete public operational API (`register_evidence`, `adjudicate_evidence`,
           `issue_m4_receipt`, `transition`, `register_dependency`, `close_dependency`,
           `open_mandatory_inv`, `close_mandatory_inv`, `verify_ledger_integrity`).
"""

import copy
import os
import re
import uuid
from dataclasses import dataclass

from .contracts import (
    ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    ANCHOR_SCHEMA,
    ANCHOR_SIGN_DOMAIN,
    ANCHOR_STATUSES,
    APPROVAL_OP_SCHEMA,
    APPROVAL_SCHEMA,
    APPROVAL_SIGN_DOMAIN,
    APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH,
    BRANCH_B_RESUMABLE_APPROVAL_PHASES,
    EVENT_ALLOWED_KEYS_BY_KIND,
    EVENT_SIGN_DOMAIN,
    MANIFEST_SCHEMA,
    MAX_EVENTS_PER_SEGMENT,
    NCA_001_CONTROLLED_PROFILE,
    QUARANTINE_ALLOWED_SOURCE_STATUSES,
    QUARANTINE_BLOCKED_SOURCE_STATUSES,
    QUARANTINED_SUPERSEDED_RECOVERY_FIELDS,
    RECOVERY_OP_PHASE_ORDER,
    RECOVERY_OP_SCHEMA,
    RETENTION_ENUM,
    ROTATION_INTENT_SCHEMA,
    SEGMENT_EVENT_LIMIT_EXCEEDED,
    SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR,
    TX_INTENT_SCHEMA,
    V0617_ROTATION_REQUIRES_RESEGMENTATION,
    AntiRollbackPolicy,
    MonotonicEpochWitnessProtocol,
    SourceRecoveryPreconditionResult,
    classify_quarantined_superseded_variant_v0617,
    validate_approval_op_v0617,
    validate_recovery_op_v0617,
    validate_rotation_intent_v0617,
    validate_tx_intent_v0617,
)
from .crypto_and_locks_v0616 import (
    ANCHOR_DEPLOYMENT_SCOPE,
    AUTHORITY_SCOPE,
    AdjudicationError,
    AuthorityTrustStore,
    FaultInjectedError,
    IntegrityError,
    KernelFileLock,
    MultiKernelFileLock,
    PrincipalSigner,
    assert_distinct_paths,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    canonical_json,
    is_hex64,
    is_nonneg_int,
    is_pos_int,
    sha256_bytes,
    sha256_file,
    sha256_json,
    strict_json_loads,
    unlink_and_sync,
    validate_identifier,
    write_append_fsync,
    write_atomic_exclusive_link,
    write_atomic_replace,
)
from .domain_semantics_v0616 import (
    ADJ_ENUM,
    ALLOWED_HYP_TRANSITIONS,
    EVENT_KIND_TO_OP,
    KNOWN_EVENT_KINDS,
    NAMESPACE_ENUM,
    POLARITY_ENUM,
    POLICY_VERSION,
    QUAL_ENUM,
    REASON_CODES,
    ProjectionV0616,
    apply_event_semantic,
    compute_m4_pass,
    replay_v0616,
    sign_and_finalize_event,
)

ALLOWED_ANCHOR_TRANSITIONS = frozenset(
    {
        (None, "RESERVED"),
        ("RESERVED", "REGISTERED_CLEAN"),
        ("REGISTERED_CLEAN", "REGISTERED_CLEAN"),
        ("REGISTERED_CLEAN", "QUARANTINED_SUPERSEDED"),
        ("CLEAN_VERIFIED", "CLEAN_VERIFIED"),
        ("CLEAN_VERIFIED", "QUARANTINED_SUPERSEDED"),
        ("APPROVED", "APPROVED"),
        ("APPROVED", "QUARANTINED_SUPERSEDED"),
        (None, "PENDING"),
        (None, "CLEAN_VERIFIED"),
        ("RESERVED", "PENDING"),
        ("RESERVED", "CLEAN_VERIFIED"),
        ("PENDING", "APPROVED"),
    }
)

ANCHOR_ROOT_KEYS = frozenset(
    {
        "schema",
        "policy_version",
        "trust_store_digest",
        "deployment_scope",
        "registry_epoch",
        "entries",
        "entries_digest",
        "authority_principal_id",
        "authority_role",
        "authority_signature_ed25519",
    }
)

ANCHOR_ENTRY_KEYS = frozenset(
    {
        "ledger_id",
        "status",
        "entry_epoch",
        "current_head_digest",
        "current_event_count",
        "current_file_sha256",
        "recovery_op_id",
        "manifest_sha256",
        "snapshot_recovered_sha256",
        "snapshot_head_digest",
        "snapshot_event_count",
        "expected_original_path",
        "expected_quarantine_path",
        "approval_digest",
    }
)

MANIFEST_KEYS = frozenset(
    {
        "schema",
        "policy_version",
        "recovery_op_id",
        "source_ledger_id",
        "recovered_ledger_id",
        "original_path",
        "original_sha256",
        "original_retention_policy",
        "retention_waiver_reason",
        "original_unchanged_during_recovery_verified",
        "quarantine_path",
        "quarantine_sha256",
        "recovered_path",
        "recovered_sha256",
        "last_valid_event_digest",
        "valid_events_recovered",
        "corrupt_tail_bytes_len",
        "verified_by_recovery_procedure",
        "tail_integrity_failed",
        "recovery_status",
        "stop_reason",
    }
)

APPROVAL_KEYS = frozenset(
    {
        "schema",
        "policy_version",
        "authority_scope",
        "trust_store_digest",
        "approver_principal_id",
        "approver_role",
        "approved",
        "recovery_op_id",
        "source_ledger_id",
        "recovered_ledger_id",
        "manifest_sha256",
        "original_sha256",
        "quarantine_sha256",
        "snapshot_recovered_sha256",
        "snapshot_head_digest",
        "snapshot_event_count",
        "approval_digest",
        "signature_ed25519",
    }
)


V0617_SEGMENT_CHAIN_MISMATCH = "V0617_SEGMENT_CHAIN_MISMATCH"
V0617_SEGMENT_ROLLBACK = "V0617_SEGMENT_ROLLBACK"
SEGMENT_CHECKPOINT_SCHEMA = "aaca-segment-checkpoint-v0.6.17"
SEGMENT_CHECKPOINT_SIGN_DOMAIN = "AACA-SEGMENT-CHECKPOINT-v0.6.17"
SEGMENT_CHECKPOINT_RECORD_KIND = "SEGMENT_CHECKPOINT"

SEGMENT_CHECKPOINT_RECORD_KEYS = frozenset(
    {
        "record_kind",
        "schema",
        "policy_version",
        "ledger_id",
        "segment_id",
        "prev_segment_head_digest",
        "prev_segment_file_sha256",
        "base_sequence",
        "state_digest",
        "anchor_epoch",
        "projection_state",
        "authority_principal_id",
        "authority_role",
        "signature_ed25519",
    }
)


@dataclass(frozen=True)
class SegmentCheckpoint:
    """Cabeçalho imutável e assinado que encadeia segmentos sequenciais do LedgerV0616.

    Preserva a continuidade causal entre o segmento anterior arquivado e o novo
    segmento ativo, vinculando `segment_id`, `prev_segment_head_digest`,
    `base_sequence`, `state_digest` e `anchor_epoch` sob assinatura Ed25519 da
    autoridade de âncora.
    """

    segment_id: int
    prev_segment_head_digest: str
    base_sequence: int
    state_digest: str
    anchor_epoch: int
    ledger_id: str
    prev_segment_file_sha256: str
    authority_principal_id: str
    authority_role: str
    signature_ed25519: str
    schema: str = SEGMENT_CHECKPOINT_SCHEMA
    policy_version: str = POLICY_VERSION
    record_kind: str = SEGMENT_CHECKPOINT_RECORD_KIND

    def to_signable_dict(self) -> dict[str, object]:
        """Retorna o corpo canônico assinado pela autoridade de âncora."""
        return {
            "record_kind": self.record_kind,
            "schema": self.schema,
            "policy_version": self.policy_version,
            "ledger_id": self.ledger_id,
            "segment_id": self.segment_id,
            "prev_segment_head_digest": self.prev_segment_head_digest,
            "prev_segment_file_sha256": self.prev_segment_file_sha256,
            "base_sequence": self.base_sequence,
            "state_digest": self.state_digest,
            "anchor_epoch": self.anchor_epoch,
            "authority_principal_id": self.authority_principal_id,
            "authority_role": self.authority_role,
        }

    def to_dict(self) -> dict[str, object]:
        """Retorna a representação canônica completa do checkpoint (sem `projection_state`)."""
        return {
            **self.to_signable_dict(),
            "signature_ed25519": self.signature_ed25519,
        }


def archived_segment_path(p: str, segment_id: int) -> str:
    """Retorna o caminho determinístico de um segmento arquivado pelo seu `segment_id`."""
    if not is_nonneg_int(segment_id):
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: INVALID_SEGMENT_ID ({segment_id!r})")
    return f"{p}.seg.{segment_id:06d}.jsonl"


_PROJECTION_STATE_KEYS = frozenset(
    {
        "evidence",
        "ev_by_h",
        "ev_set_ver",
        "receipts",
        "versions",
        "latest_version",
        "ep_counter",
        "dependencies",
        "open_investigations",
    }
)


def _serialize_projection_state(proj: ProjectionV0616) -> dict[str, object]:
    """Serializa de forma canônica o estado semântico acumulado de `ProjectionV0616`."""
    return {
        "evidence": {k: proj.evidence[k] for k in sorted(proj.evidence)},
        "ev_by_h": {k: list(proj.ev_by_h[k]) for k in sorted(proj.ev_by_h)},
        "ev_set_ver": {k: proj.ev_set_ver[k] for k in sorted(proj.ev_set_ver)},
        "receipts": {k: proj.receipts[k] for k in sorted(proj.receipts)},
        "versions": [
            [h_id, ver, proj.versions[(h_id, ver)]] for h_id, ver in sorted(proj.versions.keys())
        ],
        "latest_version": {k: proj.latest_version[k] for k in sorted(proj.latest_version)},
        "ep_counter": {k: proj.ep_counter[k] for k in sorted(proj.ep_counter)},
        "dependencies": {k: sorted(proj.dependencies[k]) for k in sorted(proj.dependencies)},
        "open_investigations": {
            k: proj.open_investigations[k] for k in sorted(proj.open_investigations)
        },
    }


def _deserialize_projection_state(state: object) -> ProjectionV0616:
    """Reconstrói `ProjectionV0616` a partir de `projection_state` validando schema fechado."""
    if not isinstance(state, dict) or set(state.keys()) != _PROJECTION_STATE_KEYS:
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: MALFORMED_PROJECTION_STATE_KEYS")
    proj = ProjectionV0616()
    if (
        not isinstance(state["evidence"], dict)
        or not isinstance(state["ev_by_h"], dict)
        or not isinstance(state["ev_set_ver"], dict)
        or not isinstance(state["receipts"], dict)
        or not isinstance(state["versions"], list)
        or not isinstance(state["latest_version"], dict)
        or not isinstance(state["ep_counter"], dict)
        or not isinstance(state["dependencies"], dict)
        or not isinstance(state["open_investigations"], dict)
    ):
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: MALFORMED_PROJECTION_STATE_TYPES")

    proj.evidence = copy.deepcopy(state["evidence"])
    proj.ev_by_h = {str(k): list(v) for k, v in state["ev_by_h"].items()}
    proj.ev_set_ver = {str(k): int(v) for k, v in state["ev_set_ver"].items()}
    proj.receipts = copy.deepcopy(state["receipts"])
    for item in state["versions"]:
        if (
            not isinstance(item, list)
            or len(item) != 3
            or not isinstance(item[0], str)
            or not is_pos_int(item[1])
            or not isinstance(item[2], dict)
        ):
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: MALFORMED_PROJECTION_VERSION_ENTRY"
            )
        proj.versions[(item[0], item[1])] = copy.deepcopy(item[2])
    proj.latest_version = {str(k): int(v) for k, v in state["latest_version"].items()}
    proj.ep_counter = {str(k): int(v) for k, v in state["ep_counter"].items()}
    proj.dependencies = {str(k): set(v) for k, v in state["dependencies"].items()}
    proj.open_investigations = {str(k): str(v) for k, v in state["open_investigations"].items()}
    return proj


def _checkpoint_to_record(
    cp: SegmentCheckpoint, projection_state: dict[str, object]
) -> dict[str, object]:
    """Serializa `SegmentCheckpoint` e `projection_state` para a linha de cabeçalho do segmento."""
    return {
        **cp.to_dict(),
        "projection_state": projection_state,
    }


def _segment_head_digest(proj: ProjectionV0616, checkpoint: SegmentCheckpoint | None) -> str:
    """Retorna o head digest acumulado considerando eventual `SegmentCheckpoint` de cabeçalho."""
    if proj.events:
        return proj.events[-1]["event_digest"]
    if checkpoint is not None:
        return checkpoint.prev_segment_head_digest
    return "GENESIS"


def _segment_total_event_count(proj: ProjectionV0616, checkpoint: SegmentCheckpoint | None) -> int:
    """Retorna a contagem acumulada de eventos considerando `base_sequence` do checkpoint."""
    base = checkpoint.base_sequence if checkpoint is not None else 0
    return base + len(proj.events)


def _is_checkpoint_header_candidate(obj: object) -> bool:
    """Identifica se o primeiro registro JSONL de um segmento é um cabeçalho de checkpoint."""
    if not isinstance(obj, dict):
        return False
    return (
        obj.get("record_kind") == SEGMENT_CHECKPOINT_RECORD_KIND
        or obj.get("schema") == SEGMENT_CHECKPOINT_SCHEMA
        or "prev_segment_head_digest" in obj
        or "anchor_epoch" in obj
    )


def _parse_and_verify_segment_checkpoint(
    raw_obj: object,
    trust_store: AuthorityTrustStore,
    expected_ledger_id: str | None = None,
    *,
    allow_reanchored_segment_0: bool = False,
) -> tuple[SegmentCheckpoint, ProjectionV0616]:
    """Valida schema fechado, `state_digest` e assinatura Ed25519 de um `SegmentCheckpoint`."""
    if not isinstance(raw_obj, dict) or set(raw_obj.keys()) != SEGMENT_CHECKPOINT_RECORD_KEYS:
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: MALFORMED_CHECKPOINT_KEYS")
    if (
        raw_obj["record_kind"] != SEGMENT_CHECKPOINT_RECORD_KIND
        or raw_obj["schema"] != SEGMENT_CHECKPOINT_SCHEMA
        or raw_obj["policy_version"] != POLICY_VERSION
    ):
        raise IntegrityError(
            f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_SCHEMA_OR_POLICY_MISMATCH"
        )
    try:
        ledger_id = validate_identifier(raw_obj["ledger_id"], "ledger_id")
    except IntegrityError as exc:
        raise IntegrityError(
            f"{V0617_SEGMENT_CHAIN_MISMATCH}: INVALID_CHECKPOINT_LEDGER_ID"
        ) from exc
    if expected_ledger_id is not None and ledger_id != expected_ledger_id:
        raise IntegrityError(
            f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
            f"({ledger_id} != {expected_ledger_id})"
        )
    segment_id = raw_obj["segment_id"]
    base_sequence = raw_obj["base_sequence"]
    anchor_epoch = raw_obj["anchor_epoch"]
    valid_seg_id = (
        is_nonneg_int(segment_id) if allow_reanchored_segment_0 else is_pos_int(segment_id)
    )
    if not valid_seg_id:
        raise IntegrityError(
            f"{V0617_SEGMENT_ROLLBACK}: INVALID_CHECKPOINT_SEGMENT_ID ({segment_id!r})"
        )
    if not is_pos_int(base_sequence):
        raise IntegrityError(
            f"{V0617_SEGMENT_ROLLBACK}: INVALID_CHECKPOINT_BASE_SEQUENCE ({base_sequence!r})"
        )
    if not is_pos_int(anchor_epoch):
        raise IntegrityError(
            f"{V0617_SEGMENT_ROLLBACK}: INVALID_CHECKPOINT_ANCHOR_EPOCH ({anchor_epoch!r})"
        )
    prev_head = raw_obj["prev_segment_head_digest"]
    prev_file_sha = raw_obj["prev_segment_file_sha256"]
    state_digest = raw_obj["state_digest"]
    if not is_hex64(prev_head) or not is_hex64(prev_file_sha) or not is_hex64(state_digest):
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: INVALID_CHECKPOINT_DIGEST_FORMAT")

    proj_state = raw_obj["projection_state"]
    proj = _deserialize_projection_state(proj_state)
    if sha256_json(proj_state) != state_digest:
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_STATE_DIGEST_MISMATCH")

    authority_principal_id = raw_obj["authority_principal_id"]
    authority_role = raw_obj["authority_role"]
    signature_hex = raw_obj["signature_ed25519"]
    if (
        not isinstance(authority_principal_id, str)
        or not isinstance(authority_role, str)
        or not isinstance(signature_hex, str)
    ):
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: INVALID_CHECKPOINT_SIGNER_FIELDS")

    cp = SegmentCheckpoint(
        segment_id=segment_id,
        prev_segment_head_digest=prev_head,
        base_sequence=base_sequence,
        state_digest=state_digest,
        anchor_epoch=anchor_epoch,
        ledger_id=ledger_id,
        prev_segment_file_sha256=prev_file_sha,
        authority_principal_id=authority_principal_id,
        authority_role=authority_role,
        signature_ed25519=signature_hex,
    )
    try:
        trust_store.verify_action_signature_at_epoch(
            operation="SIGN_ANCHOR_REGISTRY",
            principal_id=cp.authority_principal_id,
            claimed_role=cp.authority_role,
            domain_tag=SEGMENT_CHECKPOINT_SIGN_DOMAIN,
            signed_payload=cp.to_signable_dict(),
            signature_hex=cp.signature_ed25519,
            anchor_seq=cp.anchor_epoch,
        )
    except (IntegrityError, AdjudicationError) as exc:
        raise IntegrityError(
            f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_SIGNATURE_INVALID ({exc})"
        ) from exc
    return cp, proj


def _scan_archived_segment_candidates(persist_path: str) -> list[tuple[int, str]]:
    """Varre o diretório pai uma única vez em O(D) e ordena candidatos em O(M log M)."""
    parent = os.path.dirname(os.path.abspath(persist_path))
    base = os.path.basename(persist_path)
    if not os.path.isdir(parent):
        return []
    pattern = re.compile(rf"^{re.escape(base)}\.seg\.(\d{{6}})\.jsonl$")
    found: list[tuple[int, str]] = []
    for name in os.listdir(parent):
        match = pattern.match(name)
        if match is not None:
            seg_id = int(match.group(1))
            seg_path = os.path.join(parent, name)
            found.append((seg_id, seg_path))
    found.sort(key=lambda item: item[0])
    return found


def _validate_archived_segments_contiguous(
    found: list[tuple[int, str]],
    allowed_root: str | None,
    expected_start_id: int = 0,
) -> list[tuple[int, str]]:
    """Valida em O(M) contiguidade estrita `expected_start_id .. expected_start_id + M - 1`."""
    if (
        not isinstance(expected_start_id, int)
        or isinstance(expected_start_id, bool)
        or expected_start_id < 0
    ):
        raise IntegrityError(
            f"{V0617_SEGMENT_CHAIN_MISMATCH}: INVALID_BASE_SEGMENT_ID ({expected_start_id!r})"
        )
    for idx, (seg_id, seg_path) in enumerate(found):
        expected_id = expected_start_id + idx
        if seg_id != expected_id:
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: ARCHIVED_SEGMENT_SEQUENCE_GAP "
                f"(expected={expected_id}, got={seg_id})"
            )
        assert_safe_path_no_symlinks(seg_path, allowed_root, "archived_segment_path")
    return found


def _discover_archived_segments(
    persist_path: str,
    allowed_root: str | None,
    expected_start_id: int = 0,
) -> list[tuple[int, str]]:
    """Lista segmentos arquivados contíguos `expected_start_id..expected_start_id+M-1` sem symlinks."""
    found = _scan_archived_segment_candidates(persist_path)
    return _validate_archived_segments_contiguous(
        found, allowed_root, expected_start_id=expected_start_id
    )


def _replay_segment_file(
    path: str,
    trust_store: AuthorityTrustStore,
    expected_ledger_id: str | None = None,
    require_checkpoint: bool = False,
    *,
    allow_reanchored_segment_0: bool = False,
) -> tuple[ProjectionV0616, bytes, SegmentCheckpoint | None]:
    """Executa replay estrito de um arquivo de segmento com suporte opcional a `SegmentCheckpoint`."""
    if not os.path.exists(path):
        if require_checkpoint:
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: MISSING_SEGMENT_FILE_WITH_CHECKPOINT"
            )
        return ProjectionV0616(), b"", None
    with open(path, "rb") as f:
        raw_bytes = f.read()
    if not raw_bytes:
        if require_checkpoint:
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: EMPTY_ROTATED_SEGMENT_MISSING_CHECKPOINT"
            )
        return ProjectionV0616(), b"", None

    lines = raw_bytes.splitlines(keepends=True)
    first_line = lines[0]
    if not first_line.endswith(b"\n"):
        if require_checkpoint:
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_MISSING_TRAILING_NEWLINE"
            )
        raise IntegrityError("MISSING_TRAILING_NEWLINE line=1")
    first_str = first_line.decode("utf-8").strip()
    if not first_str:
        if require_checkpoint:
            raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: EMPTY_CHECKPOINT_LINE")
        raise IntegrityError("EMPTY_LINE_FORBIDDEN line=1")
    try:
        first_obj = strict_json_loads(first_str)
    except IntegrityError as exc:
        if require_checkpoint:
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: INVALID_CHECKPOINT_JSON ({exc})"
            ) from exc
        raise IntegrityError(f"INVALID_JSON_ON_REPLAY line=1 ({exc})") from exc

    if not _is_checkpoint_header_candidate(first_obj):
        if require_checkpoint:
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: MISSING_SEGMENT_CHECKPOINT_HEADER"
            )
        proj, full_raw = replay_v0616(path, trust_store)
        return proj, full_raw, None

    cp, proj = _parse_and_verify_segment_checkpoint(
        first_obj,
        trust_store,
        expected_ledger_id=expected_ledger_id,
        allow_reanchored_segment_0=allow_reanchored_segment_0,
    )
    expected_prev = cp.prev_segment_head_digest
    for offset, raw_line in enumerate(lines[1:], start=1):
        lineno = offset + 1
        if not raw_line.endswith(b"\n"):
            raise IntegrityError(f"MISSING_TRAILING_NEWLINE line={lineno}")
        s = raw_line.decode("utf-8").strip()
        if not s:
            raise IntegrityError(f"EMPTY_LINE_FORBIDDEN line={lineno}")
        try:
            ev = strict_json_loads(s)
        except IntegrityError as exc:
            raise IntegrityError(f"INVALID_JSON_ON_REPLAY line={lineno} ({exc})") from exc
        expected_prev = apply_event_semantic(
            proj, ev, expected_prev, trust_store, anchor_seq=cp.base_sequence + offset
        )
    return proj, raw_bytes, cp


def _read_segment_checkpoint_header_only(
    path: str,
    trust_store: AuthorityTrustStore,
    expected_ledger_id: str | None = None,
    *,
    allow_reanchored_segment_0: bool = False,
) -> SegmentCheckpoint | None:
    """Lê e verifica apenas a primeira linha de checkpoint de um segmento arquivado em O(1)."""
    with open(path, "rb") as f:
        first_line = f.readline()
    if not first_line:
        return None
    if not first_line.endswith(b"\n"):
        raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_MISSING_TRAILING_NEWLINE")
    first_obj = strict_json_loads(first_line.decode("utf-8").strip())
    if not _is_checkpoint_header_candidate(first_obj):
        return None
    cp, _ = _parse_and_verify_segment_checkpoint(
        first_obj,
        trust_store,
        expected_ledger_id=expected_ledger_id,
        allow_reanchored_segment_0=allow_reanchored_segment_0,
    )
    return cp


def pending_marker_path(p: str) -> str:
    return p + ".pending_recovery"


def manifest_sidecar_path(p: str) -> str:
    return p + ".recovery_manifest.json"


def approval_record_path(p: str) -> str:
    return p + ".recovery_approved.json"


def recovery_op_journal_path(p: str) -> str:
    return p + ".recovery_op.json"


def approval_op_journal_path(p: str) -> str:
    return p + ".approval_op.json"


def tx_intent_journal_path(p: str) -> str:
    return p + ".tx_intent.json"


def rotation_intent_journal_path(p: str) -> str:
    return p + ".rotation_intent.json"


def all_sidecar_paths(p: str) -> tuple[str, ...]:
    return (
        pending_marker_path(p),
        manifest_sidecar_path(p),
        approval_record_path(p),
        recovery_op_journal_path(p),
        approval_op_journal_path(p),
        tx_intent_journal_path(p),
        rotation_intent_journal_path(p),
    )


def _maybe_fault(fault_at: str | None, point: str) -> None:
    if fault_at == point:
        raise FaultInjectedError(f"FAULT_INJECTED_AT:{point}")


# ---------------------------------------------------------------------------
# Closed Schema Validators: Anchor Entries, Manifests, Approvals
# ---------------------------------------------------------------------------


def _validate_head_vs_count(head: object, count: object, label: str) -> None:
    if not is_nonneg_int(count):
        raise IntegrityError(f"INVALID_COUNT_INT ({label})")
    if count == 0:
        if head != "GENESIS":
            raise IntegrityError(f"ZERO_COUNT_REQUIRES_GENESIS ({label})")
    else:
        if not is_hex64(head):
            raise IntegrityError(f"NONZERO_COUNT_REQUIRES_HEX64_HEAD ({label})")


def validate_anchor_entry_v0616(entry: object, ledger_key: str = "<entry>") -> None:
    """H-165 & H-166: strict closed-schema validation of an individual anchor entry."""
    if not isinstance(entry, dict) or set(entry.keys()) != ANCHOR_ENTRY_KEYS:
        raise IntegrityError(f"H-166: MALFORMED_ANCHOR_ENTRY_KEYS ({ledger_key})")
    validate_identifier(entry["ledger_id"], "ledger_id")
    st = entry["status"]
    if st not in ANCHOR_STATUSES:
        raise IntegrityError(f"H-166: UNKNOWN_ANCHOR_STATUS ({ledger_key}: {st})")
    if not is_pos_int(entry["entry_epoch"]):
        raise IntegrityError(f"H-166: INVALID_ENTRY_EPOCH ({ledger_key})")

    _validate_head_vs_count(
        entry["current_head_digest"], entry["current_event_count"], f"{ledger_key}.current"
    )

    null_recovery_fields = QUARANTINED_SUPERSEDED_RECOVERY_FIELDS

    if st == "RESERVED":
        if entry["current_event_count"] != 0 or entry["current_file_sha256"] is not None:
            raise IntegrityError("H-166: RESERVED_MUST_HAVE_ZERO_COUNT_AND_NULL_FILE_SHA")
        for nf in (*null_recovery_fields, "approval_digest"):
            if entry[nf] is not None:
                raise IntegrityError(f"H-165: FORBIDDEN_FIELD_ON_RESERVED ({nf})")
        return

    if not is_hex64(entry["current_file_sha256"]):
        raise IntegrityError(f"H-166: INVALID_CURRENT_FILE_SHA256 ({ledger_key})")

    if st == "REGISTERED_CLEAN":
        for nf in (*null_recovery_fields, "approval_digest"):
            if entry[nf] is not None:
                raise IntegrityError(f"H-165: FORBIDDEN_FIELD_ON_REGISTERED_CLEAN ({nf})")
        return

    if st == "QUARANTINED_SUPERSEDED":
        # P1-05: Closed variants only (REGISTERED_CLEAN_ORIGIN vs RECOVERED_ORIGIN)
        classify_quarantined_superseded_variant_v0617(entry, ledger_key)
        return

    # States: CLEAN_VERIFIED, PENDING, APPROVED
    validate_identifier(entry["recovery_op_id"], "recovery_op_id")
    if not is_hex64(entry["manifest_sha256"]) or not is_hex64(entry["snapshot_recovered_sha256"]):
        raise IntegrityError(f"H-166: INVALID_RECOVERY_HASHES ({ledger_key})")
    _validate_head_vs_count(
        entry["snapshot_head_digest"], entry["snapshot_event_count"], f"{ledger_key}.snapshot"
    )
    if entry["current_event_count"] < entry["snapshot_event_count"]:
        raise IntegrityError("H-167: CURRENT_COUNT_BELOW_SNAPSHOT")
    for pk in ("expected_original_path", "expected_quarantine_path"):
        pv = entry[pk]
        if not isinstance(pv, str) or not os.path.isabs(pv) or "\x00" in pv:
            raise IntegrityError(f"H-166: INVALID_EXPECTED_PATH ({pk})")

    if st == "PENDING":
        if (
            entry["current_event_count"] != entry["snapshot_event_count"]
            or entry["current_head_digest"] != entry["snapshot_head_digest"]
            or entry["current_file_sha256"] != entry["snapshot_recovered_sha256"]
        ):
            raise IntegrityError("H-166: PENDING_ENTRY_MUST_MATCH_SNAPSHOT")
        if entry["approval_digest"] is not None:
            raise IntegrityError("H-165: FORBIDDEN_APPROVAL_DIGEST_ON_PENDING")
    elif st == "CLEAN_VERIFIED":
        if entry["approval_digest"] is not None:
            raise IntegrityError("H-165: FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_VERIFIED")
    elif st == "APPROVED":
        if not is_hex64(entry["approval_digest"]):
            raise IntegrityError("H-165: APPROVED_ANCHOR_MISSING_OR_INVALID_APPROVAL_DIGEST")


def validate_manifest_v0616(
    mf: object,
    expected_recovered_path: str,
    allowed_root: str | None = None,
) -> str:
    """H-169: Closed-schema manifest & path provenance validator."""
    if not isinstance(mf, dict) or set(mf.keys()) != MANIFEST_KEYS:
        raise IntegrityError("H-169: INVALID_MANIFEST_KEYS")
    if mf["schema"] != MANIFEST_SCHEMA or mf["policy_version"] != POLICY_VERSION:
        raise IntegrityError("H-169: INVALID_MANIFEST_SCHEMA_OR_POLICY")
    validate_identifier(mf["recovery_op_id"], "recovery_op_id")
    validate_identifier(mf["source_ledger_id"], "source_ledger_id")
    validate_identifier(mf["recovered_ledger_id"], "recovered_ledger_id")

    for hk in ("original_sha256", "quarantine_sha256", "recovered_sha256"):
        if not is_hex64(mf[hk]):
            raise IntegrityError(f"H-169: INVALID_SHA256_FORMAT ({hk})")
    if mf["original_sha256"] != mf["quarantine_sha256"]:
        raise IntegrityError("H-169: ORIGINAL_QUARANTINE_SHA_MISMATCH")

    _validate_head_vs_count(mf["last_valid_event_digest"], mf["valid_events_recovered"], "manifest")
    if not is_nonneg_int(mf["corrupt_tail_bytes_len"]):
        raise IntegrityError("H-169: INVALID_CORRUPT_TAIL_LEN")

    pol = mf["original_retention_policy"]
    if pol not in RETENTION_ENUM:
        raise IntegrityError("H-169: INVALID_RETENTION_POLICY")
    waiver = mf["retention_waiver_reason"]
    if pol == "REQUIRED" and waiver is not None:
        raise IntegrityError("H-169: WAIVER_FORBIDDEN_WHEN_RETENTION_REQUIRED")
    if pol == "NOT_RETAINED" and (not isinstance(waiver, str) or not waiver.strip()):
        raise IntegrityError("H-169: WAIVER_REQUIRED_WHEN_NOT_RETAINED")

    if (
        mf["original_unchanged_during_recovery_verified"] is not True
        or mf["verified_by_recovery_procedure"] is not True
    ):
        raise IntegrityError("H-169: MANIFEST_VERIFICATION_FLAGS_MUST_BE_TRUE")
    if not isinstance(mf["tail_integrity_failed"], bool):
        raise IntegrityError("H-169: TAIL_FLAG_MUST_BE_BOOL")

    tail_failed = mf["tail_integrity_failed"]
    exp_status = "RECOVERY_PENDING_ADJUDICATION" if tail_failed else "RECOVERY_VERIFIED"
    if mf["recovery_status"] != exp_status:
        raise IntegrityError("H-169: INCONSISTENT_RECOVERY_STATUS")
    if tail_failed:
        if not isinstance(mf["stop_reason"], str) or not mf["stop_reason"].strip():
            raise IntegrityError("H-169: MISSING_STOP_REASON_ON_TAIL_FAILURE")
        if mf["corrupt_tail_bytes_len"] <= 0:
            raise IntegrityError("H-169: TAIL_FAILURE_MUST_HAVE_POSITIVE_TAIL_BYTES")
    else:
        if mf["stop_reason"] is not None or mf["corrupt_tail_bytes_len"] != 0:
            raise IntegrityError("H-169: CLEAN_RECOVERY_MUST_HAVE_NULL_REASON_AND_ZERO_TAIL")

    orig_p = assert_safe_path_no_symlinks(mf["original_path"], allowed_root, "original_path")
    quar_p = assert_safe_path_no_symlinks(mf["quarantine_path"], allowed_root, "quarantine_path")
    rec_p = assert_safe_path_no_symlinks(mf["recovered_path"], allowed_root, "recovered_path")
    exp_rec_p = assert_safe_path_no_symlinks(
        os.path.abspath(expected_recovered_path), allowed_root, "expected_recovered_path"
    )
    if os.path.normcase(rec_p) != os.path.normcase(exp_rec_p):
        raise IntegrityError("H-169: MANIFEST_RECOVERED_PATH_MISMATCH")
    assert_distinct_paths(
        [
            ("original_path", orig_p),
            ("quarantine_path", quar_p),
            ("recovered_path", rec_p),
        ]
    )
    return sha256_json(mf)


def validate_approval_v0616(
    ap: object,
    mf: dict,
    mf_digest: str,
    trust_store: AuthorityTrustStore,
    *,
    historical_anchor_seq: int | None = None,
) -> str:
    """H-165: Closed-schema Ed25519-authenticated recovery approval validator."""
    if not isinstance(ap, dict) or set(ap.keys()) != APPROVAL_KEYS:
        raise IntegrityError("H-165: INVALID_APPROVAL_KEYS")
    if ap["schema"] != APPROVAL_SCHEMA or ap["policy_version"] != POLICY_VERSION:
        raise IntegrityError("H-165: INVALID_APPROVAL_SCHEMA_OR_POLICY")
    if historical_anchor_seq is None:
        valid_ts_digests = {trust_store.trust_store_digest()}
    else:
        valid_ts_digests = {
            trust_store.trust_store_digest(),
            trust_store.trust_store_digest_at_epoch(historical_anchor_seq),
        }
    if ap["authority_scope"] != AUTHORITY_SCOPE or ap["trust_store_digest"] not in valid_ts_digests:
        raise IntegrityError("H-165: APPROVAL_TRUST_STORE_MISMATCH")
    if ap["approved"] is not True:
        raise IntegrityError("H-165: APPROVAL_NOT_TRUE")
    if (
        ap["recovery_op_id"] != mf["recovery_op_id"]
        or ap["source_ledger_id"] != mf["source_ledger_id"]
        or ap["recovered_ledger_id"] != mf["recovered_ledger_id"]
        or ap["manifest_sha256"] != mf_digest
        or ap["original_sha256"] != mf["original_sha256"]
        or ap["quarantine_sha256"] != mf["quarantine_sha256"]
        or ap["snapshot_recovered_sha256"] != mf["recovered_sha256"]
        or ap["snapshot_head_digest"] != mf["last_valid_event_digest"]
        or ap["snapshot_event_count"] != mf["valid_events_recovered"]
    ):
        raise IntegrityError("H-165: APPROVAL_LINEAGE_MISMATCH")

    dig = ap["approval_digest"]
    sig = ap["signature_ed25519"]
    if not is_hex64(dig):
        raise IntegrityError("H-165: INVALID_APPROVAL_DIGEST_FORMAT")
    body = {k: v for k, v in ap.items() if k not in {"approval_digest", "signature_ed25519"}}
    if sha256_json(body) != dig:
        raise IntegrityError("H-165: APPROVAL_DIGEST_MISMATCH")
    signed_payload = {**body, "approval_digest": dig}
    if historical_anchor_seq is None:
        trust_store.verify_action_signature(
            operation="APPROVE_RECOVERY",
            principal_id=ap["approver_principal_id"],
            claimed_role=ap["approver_role"],
            domain_tag=APPROVAL_SIGN_DOMAIN,
            signed_payload=signed_payload,
            signature_hex=sig,
        )
    else:
        trust_store.verify_action_signature_at_epoch(
            operation="APPROVE_RECOVERY",
            principal_id=ap["approver_principal_id"],
            claimed_role=ap["approver_role"],
            domain_tag=APPROVAL_SIGN_DOMAIN,
            signed_payload=signed_payload,
            signature_hex=sig,
            anchor_seq=historical_anchor_seq,
        )
    return dig


# ---------------------------------------------------------------------------
# Signed Anchor Authority Registry Service (H-165, H-166, H-167)
# ---------------------------------------------------------------------------


class AnchorAuthorityService:
    """
    Manages the Ed25519-signed Anchor Registry file.
    - Every load verifies top-level schema, digest, Ed25519 authority signature,
      AND every single ledger entry in `entries` (H-166).
    - Enforces monotonic transitions, lineage preservation, and head advancement.
    """

    def __init__(
        self,
        registry_path: str,
        trust_store: AuthorityTrustStore,
        authority_signer: PrincipalSigner | None = None,
        allowed_root: str | None = None,
        lock_timeout_sec: float = 5.0,
        monotonic_witness: MonotonicEpochWitnessProtocol | None = None,
        anti_rollback_policy: AntiRollbackPolicy | None = None,
        deployment_profile: str | None = None,
    ):
        if anti_rollback_policy is not None and not isinstance(
            anti_rollback_policy, AntiRollbackPolicy
        ):
            raise IntegrityError(f"INVALID_ANTI_ROLLBACK_POLICY ({anti_rollback_policy!r})")
        if monotonic_witness is not None and not isinstance(
            monotonic_witness, MonotonicEpochWitnessProtocol
        ):
            raise IntegrityError("INVALID_MONOTONIC_WITNESS")
        if deployment_profile == NCA_001_CONTROLLED_PROFILE:
            if monotonic_witness is None:
                raise IntegrityError("ANCHOR_EXTERNAL_WITNESS_REQUIRED_FOR_NCA_001_CONTROLLED")
            if anti_rollback_policy == AntiRollbackPolicy.LOCAL_DEV_ONLY_RESTRICTED:
                raise IntegrityError("LOCAL_DEV_ONLY_POLICY_FORBIDDEN_IN_NCA_001_CONTROLLED")
        if (
            anti_rollback_policy == AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED
            and monotonic_witness is None
        ):
            raise IntegrityError("ANCHOR_EXTERNAL_WITNESS_REQUIRED")

        self.registry_path = assert_safe_path_no_symlinks(
            os.path.abspath(registry_path), allowed_root, "anchor_registry_path"
        )
        self.lock_path = self.registry_path + ".lock"
        self.trust_store = trust_store
        self.authority_signer = authority_signer
        self.allowed_root = allowed_root
        self.lock_timeout_sec = lock_timeout_sec
        self.monotonic_witness = monotonic_witness
        self.deployment_profile = deployment_profile
        if monotonic_witness is not None:
            self.anti_rollback_policy = (
                anti_rollback_policy or AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED
            )
            self.deployment_scope = ANCHOR_DEPLOYMENT_SCOPE
        else:
            self.anti_rollback_policy = AntiRollbackPolicy.LOCAL_DEV_ONLY_RESTRICTED
            self.deployment_scope = ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY

    def _canon_key(self, ledger_path: str) -> str:
        norm = assert_safe_path_no_symlinks(
            os.path.abspath(ledger_path), self.allowed_root, "ledger_path"
        )
        return os.path.normcase(norm) if os.name == "nt" else norm

    def initialize_empty_registry(self) -> dict:
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if os.path.exists(self.registry_path):
                raise IntegrityError("ANCHOR_REGISTRY_ALREADY_EXISTS")
            if self.monotonic_witness is not None:
                min_epoch = self.monotonic_witness.read_min_epoch()
                if not is_nonneg_int(min_epoch):
                    raise IntegrityError("INVALID_WITNESS_MIN_EPOCH")
                if min_epoch >= 1:
                    raise IntegrityError(
                        f"ANCHOR_ROLLBACK_DETECTED (init_epoch=1 <= witness_min_epoch={min_epoch})"
                    )
            doc = self._sign_registry_doc(registry_epoch=1, entries={})
            if self.monotonic_witness is not None:
                self.monotonic_witness.advance_epoch(1, doc["entries_digest"])
            write_atomic_exclusive_link(self.registry_path, canonical_bytes(doc))
            if hasattr(self.trust_store, "seal"):
                self.trust_store.seal()
            return doc

    def _sign_registry_doc(self, registry_epoch: int, entries: dict[str, dict]) -> dict:
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        core = {
            "schema": ANCHOR_SCHEMA,
            "policy_version": POLICY_VERSION,
            "trust_store_digest": self.trust_store.trust_store_digest(),
            "deployment_scope": self.deployment_scope,
            "registry_epoch": registry_epoch,
            "entries": entries,
        }
        entries_dig = sha256_json(core)
        signed_body = {
            **core,
            "entries_digest": entries_dig,
            "authority_principal_id": self.authority_signer.principal_id,
            "authority_role": self.authority_signer.role,
        }
        sig = self.authority_signer.sign_obj(ANCHOR_SIGN_DOMAIN, signed_body)
        # Verify our own signature against trust_store before persisting
        self.trust_store.verify_action_signature(
            operation="SIGN_ANCHOR_REGISTRY",
            principal_id=self.authority_signer.principal_id,
            claimed_role=self.authority_signer.role,
            domain_tag=ANCHOR_SIGN_DOMAIN,
            signed_payload=signed_body,
            signature_hex=sig,
        )
        return {**signed_body, "authority_signature_ed25519": sig}

    def load_verified_unlocked(self) -> dict:
        """H-166 & P0-02: Validates root schema, Ed25519 signature, EVERY entry, and monotonic witness."""
        if not os.path.exists(self.registry_path):
            raise IntegrityError("ANCHOR_UNAVAILABLE_FAIL_CLOSED")
        assert_safe_path_no_symlinks(self.registry_path, self.allowed_root, "anchor_registry_path")
        try:
            with open(self.registry_path, encoding="utf-8") as f:
                doc = strict_json_loads(f.read())
        except IntegrityError as exc:
            raise IntegrityError(f"H-166: ANCHOR_CORRUPT_JSON ({exc})") from exc

        if not isinstance(doc, dict) or set(doc.keys()) != ANCHOR_ROOT_KEYS:
            raise IntegrityError("H-166: ANCHOR_ROOT_SCHEMA_INVALID")
        if doc["schema"] != ANCHOR_SCHEMA or doc["policy_version"] != POLICY_VERSION:
            raise IntegrityError("H-166: ANCHOR_SCHEMA_OR_POLICY_MISMATCH")
        if doc["deployment_scope"] != self.deployment_scope:
            raise IntegrityError("H-166: ANCHOR_DEPLOYMENT_SCOPE_MISMATCH")
        if not is_pos_int(doc["registry_epoch"]):
            raise IntegrityError("H-166: INVALID_REGISTRY_EPOCH")
        entries = doc["entries"]
        if not isinstance(entries, dict):
            raise IntegrityError("H-166: ANCHOR_ENTRIES_MUST_BE_DICT")

        doc_event_seq = max(
            (
                ent["current_event_count"]
                for ent in entries.values()
                if isinstance(ent, dict) and is_nonneg_int(ent.get("current_event_count"))
            ),
            default=0,
        )
        valid_ts_digests = {
            self.trust_store.trust_store_digest(),
            self.trust_store.trust_store_digest_at_epoch(doc_event_seq),
            self.trust_store.trust_store_digest_at_epoch(doc["registry_epoch"]),
        }
        if doc["trust_store_digest"] not in valid_ts_digests:
            raise IntegrityError("H-166: ANCHOR_TRUST_STORE_DIGEST_MISMATCH")

        core = {
            "schema": doc["schema"],
            "policy_version": doc["policy_version"],
            "trust_store_digest": doc["trust_store_digest"],
            "deployment_scope": doc["deployment_scope"],
            "registry_epoch": doc["registry_epoch"],
            "entries": entries,
        }
        if sha256_json(core) != doc["entries_digest"]:
            raise IntegrityError("H-166: ANCHOR_ENTRIES_DIGEST_MISMATCH")

        signed_body = {k: v for k, v in doc.items() if k != "authority_signature_ed25519"}
        self.trust_store.verify_action_signature_at_epoch(
            operation="SIGN_ANCHOR_REGISTRY",
            principal_id=doc["authority_principal_id"],
            claimed_role=doc["authority_role"],
            domain_tag=ANCHOR_SIGN_DOMAIN,
            signed_payload=signed_body,
            signature_hex=doc["authority_signature_ed25519"],
            anchor_seq=doc["registry_epoch"],
        )

        # H-166: Validate EVERY entry in the registry (not only the requested ledger!)
        for lkey, entry in entries.items():
            if not isinstance(lkey, str) or not lkey or "\x00" in lkey or not os.path.isabs(lkey):
                raise IntegrityError(f"H-166: INVALID_ANCHOR_ENTRY_PATH_KEY ({lkey!r})")
            validate_anchor_entry_v0616(entry, lkey)

        if self.monotonic_witness is not None:
            min_epoch = self.monotonic_witness.read_min_epoch()
            if not is_nonneg_int(min_epoch):
                raise IntegrityError("INVALID_WITNESS_MIN_EPOCH")
            if doc["registry_epoch"] < min_epoch:
                raise IntegrityError(
                    "ANCHOR_ROLLBACK_DETECTED "
                    f"(registry_epoch={doc['registry_epoch']} < witness_min_epoch={min_epoch})"
                )

        if hasattr(self.trust_store, "seal"):
            self.trust_store.seal()
        return doc

    def get_entry(self, ledger_path: str) -> dict | None:
        key = self._canon_key(ledger_path)
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            doc = self.load_verified_unlocked()
            ent = doc["entries"].get(key)
            return copy.deepcopy(ent) if ent is not None else None

    def _mutate_under_lock(self, mutator_fn) -> dict:
        if self.authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            if not os.path.exists(self.registry_path):
                raise IntegrityError("ANCHOR_UNAVAILABLE_FAIL_CLOSED")
            doc = self.load_verified_unlocked()
            next_epoch = doc["registry_epoch"] + 1
            entries = copy.deepcopy(doc["entries"])
            res = mutator_fn(entries)
            for lkey, ent in entries.items():
                validate_anchor_entry_v0616(ent, lkey)
            new_doc = self._sign_registry_doc(next_epoch, entries)
            if self.monotonic_witness is not None:
                self.monotonic_witness.advance_epoch(next_epoch, new_doc["entries_digest"])
            write_atomic_replace(self.registry_path, canonical_bytes(new_doc))
            return res

    def reserve_ledger(self, ledger_path: str, ledger_id: str | None = None) -> dict:
        key = self._canon_key(ledger_path)
        lid = validate_identifier(ledger_id or f"led-{uuid.uuid4().hex[:12]}", "ledger_id")

        def mutate(entries: dict[str, dict]) -> dict:
            if key in entries:
                raise IntegrityError(f"LEDGER_ALREADY_IN_ANCHOR ({ledger_path})")
            ent = {
                "ledger_id": lid,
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
            entries[key] = ent
            return copy.deepcopy(ent)

        return self._mutate_under_lock(mutate)

    def activate_reserved_ledger(self, ledger_path: str, empty_file_sha256: str) -> dict:
        key = self._canon_key(ledger_path)

        def mutate(entries: dict[str, dict]) -> dict:
            cur = entries.get(key)
            if cur is None or cur["status"] != "RESERVED":
                raise IntegrityError("ACTIVATE_REQUIRES_RESERVED_ANCHOR_STATE")
            if (cur["status"], "REGISTERED_CLEAN") not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError("NON_MONOTONIC_ANCHOR_TRANSITION")
            nxt = copy.deepcopy(cur)
            nxt["status"] = "REGISTERED_CLEAN"
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["current_file_sha256"] = empty_file_sha256
            entries[key] = nxt
            return copy.deepcopy(nxt)

        return self._mutate_under_lock(mutate)

    def commit_recovery_outcome(
        self,
        corrupt_path: str,
        recovered_path: str,
        manifest: dict,
        manifest_sha256: str,
    ) -> dict:
        src_key = self._canon_key(corrupt_path)
        rec_key = self._canon_key(recovered_path)
        # P1-04: Validate manifest closed schema and digest inside Anchor Authority
        computed_mf_sha = validate_manifest_v0616(manifest, rec_key, self.allowed_root)
        if not is_hex64(manifest_sha256) or computed_mf_sha != manifest_sha256:
            raise IntegrityError("P1-04: MANIFEST_SHA256_MISMATCH_IN_AUTHORITY")
        if self._canon_key(manifest["original_path"]) != src_key:
            raise IntegrityError("P1-04: MANIFEST_ORIGINAL_PATH_MISMATCH")
        target_status = "PENDING" if manifest["tail_integrity_failed"] else "CLEAN_VERIFIED"

        def mutate(entries: dict[str, dict]) -> dict:
            src_ent = entries.get(src_key)
            if src_ent is None:
                raise IntegrityError("H-161: SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR")
            if src_ent["ledger_id"] != manifest["source_ledger_id"]:
                raise IntegrityError("SOURCE_LEDGER_ID_MISMATCH")

            existing_rec = entries.get(rec_key)
            if existing_rec is not None:
                # P1-04: Idempotent re-entry requires FULL binding + QUARANTINED_SUPERSEDED source
                if (
                    existing_rec.get("recovery_op_id") == manifest["recovery_op_id"]
                    and existing_rec.get("manifest_sha256") == manifest_sha256
                    and existing_rec.get("status") == target_status
                ):
                    if (
                        src_ent["status"] != "QUARANTINED_SUPERSEDED"
                        or existing_rec.get("ledger_id") != manifest["recovered_ledger_id"]
                        or existing_rec.get("snapshot_recovered_sha256")
                        != manifest["recovered_sha256"]
                        or existing_rec.get("snapshot_head_digest")
                        != manifest["last_valid_event_digest"]
                        or existing_rec.get("snapshot_event_count")
                        != manifest["valid_events_recovered"]
                        or existing_rec.get("current_file_sha256") != manifest["recovered_sha256"]
                        or existing_rec.get("current_head_digest")
                        != manifest["last_valid_event_digest"]
                        or existing_rec.get("current_event_count")
                        != manifest["valid_events_recovered"]
                        or existing_rec.get("expected_original_path") != manifest["original_path"]
                        or existing_rec.get("expected_quarantine_path")
                        != manifest["quarantine_path"]
                        or existing_rec.get("approval_digest") is not None
                    ):
                        raise IntegrityError("P1-04: IDEMPOTENT_RECOVERY_BINDING_MISMATCH")
                    return copy.deepcopy(existing_rec)
                if existing_rec["status"] != "RESERVED":
                    raise IntegrityError("RECOVERED_PATH_ALREADY_COMMITTED_TO_DIFFERENT_OP")

            cur_rec_st = existing_rec["status"] if existing_rec else None
            if (cur_rec_st, target_status) not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(
                    f"NON_MONOTONIC_ANCHOR_TRANSITION ({cur_rec_st}->{target_status})"
                )

            # Transition source ledger to QUARANTINED_SUPERSEDED (forbids fork-recovery from already superseded source)
            if (src_ent["status"], "QUARANTINED_SUPERSEDED") not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(f"SOURCE_CANNOT_BE_QUARANTINED_FROM ({src_ent['status']})")
            q_src = copy.deepcopy(src_ent)
            q_src["status"] = "QUARANTINED_SUPERSEDED"
            q_src["entry_epoch"] = src_ent["entry_epoch"] + 1
            entries[src_key] = q_src

            rec_ent = {
                "ledger_id": manifest["recovered_ledger_id"],
                "status": target_status,
                "entry_epoch": (existing_rec["entry_epoch"] + 1) if existing_rec else 1,
                "current_head_digest": manifest["last_valid_event_digest"],
                "current_event_count": manifest["valid_events_recovered"],
                "current_file_sha256": manifest["recovered_sha256"],
                "recovery_op_id": manifest["recovery_op_id"],
                "manifest_sha256": manifest_sha256,
                "snapshot_recovered_sha256": manifest["recovered_sha256"],
                "snapshot_head_digest": manifest["last_valid_event_digest"],
                "snapshot_event_count": manifest["valid_events_recovered"],
                "expected_original_path": manifest["original_path"],
                "expected_quarantine_path": manifest["quarantine_path"],
                "approval_digest": None,
            }
            entries[rec_key] = rec_ent
            return copy.deepcopy(rec_ent)

        return self._mutate_under_lock(mutate)

    def commit_recovery_approval(
        self,
        recovered_path: str,
        manifest_sha256: str,
        recovered_sha256: str,
        recovery_op_id: str,
        approval_digest: str,
    ) -> dict:
        key = self._canon_key(recovered_path)
        if not is_hex64(approval_digest):
            raise IntegrityError("H-165: INVALID_APPROVAL_DIGEST")

        def mutate(entries: dict[str, dict]) -> dict:
            cur = entries.get(key)
            if cur is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            cur_st = cur["status"]
            if (cur_st, "APPROVED") not in ALLOWED_ANCHOR_TRANSITIONS:
                raise IntegrityError(f"NON_MONOTONIC_ANCHOR_TRANSITION ({cur_st}->APPROVED)")
            if (
                cur["manifest_sha256"] != manifest_sha256
                or cur["snapshot_recovered_sha256"] != recovered_sha256
                or cur["recovery_op_id"] != recovery_op_id
            ):
                raise IntegrityError("H-149: ANCHOR_LINEAGE_MISMATCH_ON_APPROVAL")
            if cur_st == "APPROVED":
                if cur["approval_digest"] != approval_digest:
                    raise IntegrityError("H-165: CONFLICTING_APPROVED_ANCHOR_DIGEST")
                return copy.deepcopy(cur)
            nxt = copy.deepcopy(cur)
            nxt["status"] = "APPROVED"
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["approval_digest"] = approval_digest
            entries[key] = nxt
            return copy.deepcopy(nxt)

        return self._mutate_under_lock(mutate)

    def _validate_event_for_head_advance(self, new_event: object, expected_prev_head: str) -> str:
        """P0-03 (H-175): Verificação independente de estrutura, digest e assinatura Ed25519 do evento."""
        if not isinstance(new_event, dict):
            raise IntegrityError("H-175: EVENT_MUST_BE_DICT")
        validate_identifier(new_event.get("event_id"), "event_id")
        if new_event.get("policy_version") != POLICY_VERSION:
            raise IntegrityError(
                f"H-175: POLICY_VERSION_MISMATCH ({new_event.get('policy_version')})"
            )
        if new_event.get("previous_event_digest") != expected_prev_head:
            raise IntegrityError("H-167: EVENT_DOES_NOT_EXTEND_AUTHORIZED_HEAD")

        ek = new_event.get("event_kind")
        if ek not in KNOWN_EVENT_KINDS:
            raise IntegrityError(f"H-175: UNHANDLED_EVENT_KIND ({ek})")

        event_copy = copy.deepcopy(new_event)
        claimed_digest = event_copy.pop("event_digest", None)
        if not is_hex64(claimed_digest) or sha256_json(event_copy) != claimed_digest:
            raise IntegrityError("H-175: BAD_EVENT_DIGEST")

        allowed_keys = EVENT_ALLOWED_KEYS_BY_KIND[ek]
        ev_keys = set(new_event.keys())
        extra_keys = ev_keys - allowed_keys
        if extra_keys:
            raise IntegrityError(f"H-175: UNEXPECTED_EVENT_KEYS ({ek}: {sorted(extra_keys)})")
        missing_keys = allowed_keys - ev_keys
        if missing_keys:
            raise IntegrityError(f"H-175: MISSING_EVENT_KEYS ({ek}: {sorted(missing_keys)})")

        sig_hex = event_copy.pop("actor_signature_ed25519", None)
        self.trust_store.verify_action_signature(
            operation=EVENT_KIND_TO_OP[ek],
            principal_id=new_event.get("actor_principal_id"),
            claimed_role=new_event.get("actor_role"),
            domain_tag=EVENT_SIGN_DOMAIN,
            signed_payload=event_copy,
            signature_hex=sig_hex,
        )

        # Validação estrutural/semântica mínima por tipo de evento
        if ek == "EVIDENCE_REGISTERED":
            ev_id = validate_identifier(new_event.get("evidence_id"), "evidence_id")
            h_id = validate_identifier(new_event.get("hypothesis_id"), "hypothesis_id")
            rec = new_event.get("evidence_record")
            if not isinstance(rec, dict):
                raise IntegrityError("H-175: EVIDENCE_RECORD_MUST_BE_DICT")
            if rec.get("evidence_namespace") not in NAMESPACE_ENUM:
                raise AdjudicationError("H-175: UNAUTHORIZED_NAMESPACE")
            if (
                rec.get("evidence_id") != ev_id
                or rec.get("target_hypothesis_id") != h_id
                or rec.get("polarity") not in POLARITY_ENUM
            ):
                raise IntegrityError("H-175: EVIDENCE_ENVELOPE_MISMATCH")
            if not is_hex64(new_event.get("state_digest")) or rec.get(
                "state_digest"
            ) != new_event.get("state_digest"):
                raise IntegrityError("H-175: EVIDENCE_DIGEST_MISMATCH")
        elif ek == "EVIDENCE_ADJUDICATED":
            validate_identifier(new_event.get("evidence_id"), "evidence_id")
            validate_identifier(new_event.get("hypothesis_id"), "hypothesis_id")
            if (
                new_event.get("qualification_status") not in QUAL_ENUM
                or new_event.get("adjudication_status") not in ADJ_ENUM
            ):
                raise AdjudicationError("H-175: INVALID_EVIDENCE_ENUM")
            if not is_hex64(new_event.get("previous_state_digest")) or not is_hex64(
                new_event.get("new_state_digest")
            ):
                raise IntegrityError("H-175: INVALID_ADJUDICATION_STATE_DIGEST")
        elif ek == "M4_RECEIPT_RECORDED":
            rid = validate_identifier(new_event.get("receipt_id"), "receipt_id")
            h_id = validate_identifier(new_event.get("hypothesis_id"), "hypothesis_id")
            rc = new_event.get("receipt")
            if not isinstance(rc, dict) or not isinstance(rc.get("all_pass"), bool):
                raise IntegrityError("H-175: MALFORMED_RECEIPT_OR_NON_BOOL_ALL_PASS")
            if (
                rc.get("receipt_id") != rid
                or rc.get("hypothesis_id") != h_id
                or rc.get("policy_version") != new_event.get("policy_version")
                or rc.get("actor_principal_id") != new_event.get("actor_principal_id")
                or rc.get("actor_role") != new_event.get("actor_role")
            ):
                raise IntegrityError("H-175: RECEIPT_ENVELOPE_MISMATCH")
            if not is_hex64(new_event.get("receipt_digest")) or rc.get(
                "receipt_digest"
            ) != new_event.get("receipt_digest"):
                raise IntegrityError("H-175: RECEIPT_DIGEST_MISMATCH")
        elif ek == "DEPENDENCY_REGISTERED":
            dep_on = validate_identifier(new_event.get("depends_on"), "depends_on")
            dep_by = validate_identifier(new_event.get("dependent"), "dependent")
            if dep_on == dep_by:
                raise IntegrityError("H-175: DEPENDENCY_CYCLE_REJECTED")
        elif ek == "DEPENDENCY_CLOSED":
            validate_identifier(new_event.get("depends_on"), "depends_on")
            validate_identifier(new_event.get("dependent"), "dependent")
            if new_event.get("reason_code") not in REASON_CODES:
                raise IntegrityError("H-175: INVALID_REASON_CODE")
        elif ek == "MANDATORY_INVESTIGATION_OPENED":
            validate_identifier(new_event.get("investigation_id"), "investigation_id")
            validate_identifier(new_event.get("hypothesis_id"), "hypothesis_id")
        elif ek == "MANDATORY_INVESTIGATION_CLOSED":
            validate_identifier(new_event.get("investigation_id"), "investigation_id")
            validate_identifier(new_event.get("hypothesis_id"), "hypothesis_id")
            if new_event.get("reason_code") not in REASON_CODES:
                raise IntegrityError("H-175: INVALID_REASON_CODE")
        elif ek == "HYPOTHESIS_TRANSITION":
            hid = validate_identifier(new_event.get("hypothesis_id"), "hypothesis_id")
            fv = new_event.get("from_state_version")
            tv = new_event.get("to_state_version")
            if new_event.get("reason_code") not in REASON_CODES:
                raise IntegrityError("H-175: INVALID_REASON_CODE")
            if not is_nonneg_int(fv) or not is_nonneg_int(tv) or tv != fv + 1:
                raise IntegrityError("H-175: INVALID_STATE_VERSION_CONTINUITY")
            sv = new_event.get("state_version_record")
            if not isinstance(sv, dict):
                raise IntegrityError("H-175: STATE_VERSION_RECORD_MUST_BE_DICT")
            ev_ids = new_event.get("evidence_ids")
            if not isinstance(ev_ids, list) or any(not isinstance(x, str) for x in ev_ids):
                raise IntegrityError("H-175: INVALID_TRANSITION_EVIDENCE_IDS")
            if (
                sv.get("hypothesis_id") != hid
                or sv.get("state_version") != tv
                or sv.get("episode_id") != new_event.get("episode_id")
                or sv.get("policy_version") != new_event.get("policy_version")
                or sv.get("evidence_ids") != ev_ids
            ):
                raise IntegrityError("H-175: EVENT_STATE_RECORD_MISMATCH")
            if not is_hex64(new_event.get("to_state_digest")) or sv.get(
                "state_digest"
            ) != new_event.get("to_state_digest"):
                raise IntegrityError("H-175: STATE_DIGEST_MISMATCH")

        return claimed_digest

    def commit_head_advance(
        self,
        ledger_path: str,
        expected_prev_head: str,
        expected_prev_count: int,
        expected_prev_file_sha: str,
        new_event: dict,
        new_file_sha256: str,
    ) -> dict:
        """
        H-167 (I-3) & P0-03 (H-175): Monotonically advances (current_head_digest,
        current_event_count, current_file_sha256) by exactly 1 independently verified
        Ed25519-signed event extending expected_prev_head, while preserving all
        immutable snapshot & approval lineage fields untouched.
        """
        key = self._canon_key(ledger_path)
        if not is_hex64(new_file_sha256):
            raise IntegrityError("H-175: INVALID_NEW_FILE_SHA256")
        if not is_hex64(expected_prev_file_sha):
            raise IntegrityError("H-175: INVALID_EXPECTED_PREV_FILE_SHA256")
        _validate_head_vs_count(expected_prev_head, expected_prev_count, "expected_prev")
        verified_event_digest = self._validate_event_for_head_advance(new_event, expected_prev_head)

        def mutate(entries: dict[str, dict]) -> dict:
            cur = entries.get(key)
            if cur is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            if cur["status"] not in {"REGISTERED_CLEAN", "CLEAN_VERIFIED", "APPROVED"}:
                raise IntegrityError(f"ANCHOR_STATE_NOT_WRITABLE ({cur['status']})")
            # Idempotent check for tx crash reconciliation
            if (
                cur["current_head_digest"] == verified_event_digest
                and cur["current_event_count"] == expected_prev_count + 1
                and cur["current_file_sha256"] == new_file_sha256
            ):
                return copy.deepcopy(cur)
            if (
                cur["current_head_digest"] != expected_prev_head
                or cur["current_event_count"] != expected_prev_count
                or cur["current_file_sha256"] != expected_prev_file_sha
            ):
                raise IntegrityError("H-167: ANCHOR_HEAD_PRECONDITION_MISMATCH")
            nxt = copy.deepcopy(cur)
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["current_head_digest"] = verified_event_digest
            nxt["current_event_count"] = expected_prev_count + 1
            nxt["current_file_sha256"] = new_file_sha256
            entries[key] = nxt
            return copy.deepcopy(nxt)

        return self._mutate_under_lock(mutate)

    def get_registry_epoch(self) -> int:
        """Retorna o `registry_epoch` verificado atual do registro de âncoras."""
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            doc = self.load_verified_unlocked()
            return int(doc["registry_epoch"])

    def commit_segment_rotation(
        self,
        ledger_path: str,
        expected_prev_head: str,
        expected_prev_count: int,
        expected_prev_file_sha: str,
        checkpoint: SegmentCheckpoint,
        new_file_sha256: str,
    ) -> dict:
        """Registra na âncora a rotação atômica de segmento com `SegmentCheckpoint` assinado."""
        key = self._canon_key(ledger_path)
        if not isinstance(checkpoint, SegmentCheckpoint):
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_MUST_BE_SEGMENT_CHECKPOINT"
            )
        if not is_hex64(new_file_sha256) or not is_hex64(expected_prev_file_sha):
            raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: INVALID_ROTATION_FILE_SHA256")
        _validate_head_vs_count(expected_prev_head, expected_prev_count, "expected_prev")
        if (
            checkpoint.prev_segment_head_digest != expected_prev_head
            or checkpoint.base_sequence != expected_prev_count
            or checkpoint.prev_segment_file_sha256 != expected_prev_file_sha
        ):
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_PRECONDITION_MISMATCH"
            )
        try:
            self.trust_store.verify_action_signature_at_epoch(
                operation="SIGN_ANCHOR_REGISTRY",
                principal_id=checkpoint.authority_principal_id,
                claimed_role=checkpoint.authority_role,
                domain_tag=SEGMENT_CHECKPOINT_SIGN_DOMAIN,
                signed_payload=checkpoint.to_signable_dict(),
                signature_hex=checkpoint.signature_ed25519,
                anchor_seq=checkpoint.anchor_epoch,
            )
        except (IntegrityError, AdjudicationError) as exc:
            raise IntegrityError(
                f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_SIGNATURE_INVALID ({exc})"
            ) from exc

        def mutate(entries: dict[str, dict]) -> dict:
            cur = entries.get(key)
            if cur is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            if cur["status"] not in {"REGISTERED_CLEAN", "CLEAN_VERIFIED", "APPROVED"}:
                raise IntegrityError(f"ANCHOR_STATE_NOT_WRITABLE ({cur['status']})")
            if cur["ledger_id"] != checkpoint.ledger_id:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH"
                )
            # Verificação idempotente para reconciliação pós-crash de rotação
            if (
                cur["current_head_digest"] == expected_prev_head
                and cur["current_event_count"] == expected_prev_count
                and cur["current_file_sha256"] == new_file_sha256
            ):
                return copy.deepcopy(cur)
            if (
                cur["current_head_digest"] != expected_prev_head
                or cur["current_event_count"] != expected_prev_count
                or cur["current_file_sha256"] != expected_prev_file_sha
            ):
                raise IntegrityError("H-167: ANCHOR_HEAD_PRECONDITION_MISMATCH")
            nxt = copy.deepcopy(cur)
            nxt["entry_epoch"] = cur["entry_epoch"] + 1
            nxt["current_file_sha256"] = new_file_sha256
            entries[key] = nxt
            return copy.deepcopy(nxt)

        return self._mutate_under_lock(mutate)


# ---------------------------------------------------------------------------
# Ledger Lifecycle Initialization Helpers
# ---------------------------------------------------------------------------


def reserve_new_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
    ledger_id: str | None = None,
) -> dict:
    norm = assert_safe_path_no_symlinks(
        os.path.abspath(ledger_path), anchor_service.allowed_root, "ledger_path"
    )
    for p in (norm, *all_sidecar_paths(norm)):
        if os.path.lexists(p):
            raise IntegrityError(f"LEDGER_PATH_NOT_CLEAN ({p})")
    return anchor_service.reserve_ledger(norm, ledger_id=ledger_id)


def activate_reserved_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
) -> dict:
    norm = assert_safe_path_no_symlinks(
        os.path.abspath(ledger_path), anchor_service.allowed_root, "ledger_path"
    )
    with KernelFileLock(norm + ".lock", anchor_service.lock_timeout_sec):
        for sp in all_sidecar_paths(norm):
            if os.path.lexists(sp):
                raise IntegrityError(f"SIDECAR_PRESENT_ON_ACTIVATION ({sp})")
        if not os.path.exists(norm):
            write_atomic_exclusive_link(norm, b"")
        elif os.path.getsize(norm) != 0:
            raise IntegrityError("NON_EMPTY_FILE_ON_ACTIVATION")
        empty_sha = sha256_file(norm)
        return anchor_service.activate_reserved_ledger(norm, empty_sha)


def register_new_ledger(
    ledger_path: str,
    anchor_service: AnchorAuthorityService,
    ledger_id: str | None = None,
) -> dict:
    """Atomic two-phase initialization: None -> RESERVED -> REGISTERED_CLEAN (0-byte file created)."""
    reserve_new_ledger(ledger_path, anchor_service, ledger_id=ledger_id)
    return activate_reserved_ledger(ledger_path, anchor_service)


# ---------------------------------------------------------------------------
# Phased Resumable Quarantine & Prefix Recovery (H-156, H-168, H-169)
# ---------------------------------------------------------------------------


def _validate_source_recovery_preconditions(
    src_entry: dict,
    orig_bytes: bytes,
    orig_sha: str,
    trust_store: AuthorityTrustStore,
    *,
    resumed_after_anchor_commit: bool = False,
) -> tuple[SourceRecoveryPreconditionResult, list[bytes], bytes, str | None]:
    """
    P0-01: Validates the closed source precondition matrix against `src_entry["current_*"]`
    BEFORE creating any recovery journal or quarantine artifact on disk.
    """
    src_status = src_entry["status"]
    anchored_sha = src_entry["current_file_sha256"]
    anchored_head = src_entry["current_head_digest"]
    anchored_count = src_entry["current_event_count"]

    if not isinstance(anchored_sha, str) or not is_hex64(anchored_sha):
        raise IntegrityError(
            f"{SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR}: INVALID_ANCHORED_SHA256"
        )

    # Semantic prefix extraction (rejecting blank lines, supporting SegmentCheckpoint header & normalizing final '\n')
    proj = ProjectionV0616()
    checkpoint: SegmentCheckpoint | None = None
    expected_prev = "GENESIS"
    valid_lines: list[bytes] = []
    corrupt_tail_bytes = b""
    stop_reason: str | None = None
    expected_cp_ledger_id = src_entry["ledger_id"] if src_status == "REGISTERED_CLEAN" else None
    lines = orig_bytes.splitlines(keepends=True)
    for idx, raw_line in enumerate(lines):
        try:
            s = raw_line.decode("utf-8").strip()
            if not s:
                raise IntegrityError(f"EMPTY_LINE_IN_SOURCE line={idx + 1}")
            ev = strict_json_loads(s)
            if idx == 0 and _is_checkpoint_header_candidate(ev):
                checkpoint, proj = _parse_and_verify_segment_checkpoint(
                    ev,
                    trust_store,
                    expected_ledger_id=expected_cp_ledger_id,
                    allow_reanchored_segment_0=(src_status in {"CLEAN_VERIFIED", "APPROVED"}),
                )
                expected_prev = checkpoint.prev_segment_head_digest
                norm_line = raw_line if raw_line.endswith(b"\n") else (raw_line + b"\n")
                valid_lines.append(norm_line)
                continue
            base_seq = checkpoint.base_sequence if checkpoint is not None else 0
            cand = copy.deepcopy(proj)
            expected_prev = apply_event_semantic(
                cand, ev, expected_prev, trust_store, anchor_seq=base_seq + len(proj.events) + 1
            )
            proj = cand
            norm_line = raw_line if raw_line.endswith(b"\n") else (raw_line + b"\n")
            valid_lines.append(norm_line)
        except Exception as exc:
            stop_reason = f"{type(exc).__name__}: {exc}"
            tail_slice = b"".join(lines[idx:])
            corrupt_tail_bytes = tail_slice if tail_slice else b"<empty>"
            break

    tail_failed = stop_reason is not None
    valid_count = _segment_total_event_count(proj, checkpoint)

    if orig_sha == anchored_sha:
        if tail_failed or valid_count != anchored_count or expected_prev != anchored_head:
            raise IntegrityError(
                f"{SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR}: "
                "CLEAN_REPLAY_COMMITMENT_MISMATCH"
            )
        precond = SourceRecoveryPreconditionResult(
            source_status=src_status,
            actual_file_sha256=orig_sha,
            anchored_file_sha256=anchored_sha,
            anchored_head_digest=anchored_head,
            anchored_event_count=anchored_count,
            valid_prefix_event_count=valid_count,
            valid_prefix_head_digest=expected_prev,
            tail_integrity_failed=False,
            recovery_mode="CLEAN_VERIFIED",
            resumed_after_anchor_commit=resumed_after_anchor_commit,
        )
        return precond, valid_lines, corrupt_tail_bytes, stop_reason

    # orig_sha != anchored_sha: only allowed when corrupt tail follows intact anchored prefix
    if not tail_failed:
        raise IntegrityError(
            f"{SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR}: "
            "UNANCHORED_SOURCE_MUTATION_WITHOUT_CORRUPT_TAIL"
        )
    if valid_count < anchored_count:
        raise IntegrityError(
            f"{SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR}: "
            f"VALID_PREFIX_BELOW_ANCHOR ({valid_count} < {anchored_count})"
        )
    if checkpoint is not None:
        anchored_in_segment = anchored_count - checkpoint.base_sequence
        if anchored_in_segment < 0:
            raise IntegrityError(
                f"{SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR}: "
                f"CHECKPOINT_BASE_SEQUENCE_EXCEEDS_ANCHOR ({checkpoint.base_sequence} > {anchored_count})"
            )
        anchored_prefix_bytes = b"".join(lines[: 1 + anchored_in_segment])
        head_at_anchor = (
            checkpoint.prev_segment_head_digest
            if anchored_in_segment == 0
            else proj.events[anchored_in_segment - 1]["event_digest"]
        )
    else:
        anchored_prefix_bytes = b"".join(lines[:anchored_count])
        head_at_anchor = (
            "GENESIS" if anchored_count == 0 else proj.events[anchored_count - 1]["event_digest"]
        )
    if sha256_bytes(anchored_prefix_bytes) != anchored_sha:
        raise IntegrityError(
            f"{SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR}: ANCHORED_PREFIX_SHA256_MISMATCH"
        )
    if head_at_anchor != anchored_head:
        raise IntegrityError(
            f"{SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR}: ANCHORED_HEAD_DIGEST_MISMATCH"
        )
    precond = SourceRecoveryPreconditionResult(
        source_status=src_status,
        actual_file_sha256=orig_sha,
        anchored_file_sha256=anchored_sha,
        anchored_head_digest=anchored_head,
        anchored_event_count=anchored_count,
        valid_prefix_event_count=valid_count,
        valid_prefix_head_digest=expected_prev,
        tail_integrity_failed=True,
        recovery_mode="CORRUPT_TAIL_PREFIX_PRESERVED",
        resumed_after_anchor_commit=resumed_after_anchor_commit,
    )
    return precond, valid_lines, corrupt_tail_bytes, stop_reason


def _reanchor_recovered_checkpoint_line(
    raw_header_line: bytes,
    recovered_ledger_id: str,
    anchor_service: AnchorAuthorityService,
) -> bytes:
    """Re-ancora o `SegmentCheckpoint` inicial de um segmento recuperado para `segment_id = 0`.

    Preserva integralmente `prev_segment_head_digest`, `prev_segment_file_sha256`,
    `base_sequence`, `state_digest`, `anchor_epoch` e `projection_state`, re-assinando
    sob `recovered_ledger_id` para que rotações futuras mantenham a sequência contígua `0..M-1`.
    """
    authority_signer = anchor_service.authority_signer
    if authority_signer is None:
        raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
    raw_obj = strict_json_loads(raw_header_line.decode("utf-8").strip())
    unsigned_cp = SegmentCheckpoint(
        segment_id=0,
        prev_segment_head_digest=raw_obj["prev_segment_head_digest"],
        base_sequence=raw_obj["base_sequence"],
        state_digest=raw_obj["state_digest"],
        anchor_epoch=raw_obj["anchor_epoch"],
        ledger_id=recovered_ledger_id,
        prev_segment_file_sha256=raw_obj["prev_segment_file_sha256"],
        authority_principal_id=authority_signer.principal_id,
        authority_role=authority_signer.role,
        signature_ed25519="",
    )
    sig_hex = authority_signer.sign_obj(
        SEGMENT_CHECKPOINT_SIGN_DOMAIN, unsigned_cp.to_signable_dict()
    )
    reanchored_cp = SegmentCheckpoint(
        segment_id=0,
        prev_segment_head_digest=unsigned_cp.prev_segment_head_digest,
        base_sequence=unsigned_cp.base_sequence,
        state_digest=unsigned_cp.state_digest,
        anchor_epoch=unsigned_cp.anchor_epoch,
        ledger_id=recovered_ledger_id,
        prev_segment_file_sha256=unsigned_cp.prev_segment_file_sha256,
        authority_principal_id=authority_signer.principal_id,
        authority_role=authority_signer.role,
        signature_ed25519=sig_hex,
    )
    anchor_service.trust_store.verify_action_signature_at_epoch(
        operation="SIGN_ANCHOR_REGISTRY",
        principal_id=reanchored_cp.authority_principal_id,
        claimed_role=reanchored_cp.authority_role,
        domain_tag=SEGMENT_CHECKPOINT_SIGN_DOMAIN,
        signed_payload=reanchored_cp.to_signable_dict(),
        signature_hex=reanchored_cp.signature_ed25519,
        anchor_seq=reanchored_cp.anchor_epoch,
    )
    record = _checkpoint_to_record(reanchored_cp, raw_obj["projection_state"])
    return (canonical_json(record) + "\n").encode("utf-8")


def quarantine_and_recover_segment(
    corrupt_path: str,
    quarantine_path: str,
    recovered_path: str,
    anchor_service: AnchorAuthorityService,
    original_retention_policy: str = "REQUIRED",
    retention_waiver_reason: str | None = None,
    recovered_ledger_id: str | None = None,
    fault_at: str | None = None,
) -> dict:
    """
    H-156 & H-168: Phased, crash-resumable forensic quarantine and semantic recovery.
    Phases recorded in `<recovered_path>.recovery_op.json`:
      STARTED -> QUARANTINE_PUBLISHED -> RECOVERED_PUBLISHED -> MANIFEST_PUBLISHED
      -> PENDING_PUBLISHED (if tail_failed) -> ANCHOR_COMMITTED -> journal cleared.
    """
    if original_retention_policy not in RETENTION_ENUM:
        raise IntegrityError("H-169: INVALID_RETENTION_POLICY")
    if original_retention_policy == "REQUIRED" and retention_waiver_reason is not None:
        raise IntegrityError("WAIVER_FORBIDDEN_WHEN_REQUIRED")
    if original_retention_policy == "NOT_RETAINED" and (
        not isinstance(retention_waiver_reason, str) or not retention_waiver_reason.strip()
    ):
        raise IntegrityError("WAIVER_REQUIRED_WHEN_NOT_RETAINED")

    allowed = anchor_service.allowed_root
    src_abs = assert_safe_path_no_symlinks(os.path.abspath(corrupt_path), allowed, "corrupt_path")
    quar_abs = assert_safe_path_no_symlinks(
        os.path.abspath(quarantine_path), allowed, "quarantine_path"
    )
    rec_abs = assert_safe_path_no_symlinks(
        os.path.abspath(recovered_path), allowed, "recovered_path"
    )
    assert_distinct_paths(
        [
            ("original_path", src_abs),
            ("quarantine_path", quar_abs),
            ("recovered_path", rec_abs),
        ]
    )

    # Hierarchical deterministic lock ordering across source, quarantine, and destination (P1-08)
    multi_lock = MultiKernelFileLock(
        [src_abs + ".lock", quar_abs + ".lock", rec_abs + ".lock"],
        anchor_service.lock_timeout_sec,
    )

    with multi_lock:
        src_entry = anchor_service.get_entry(src_abs)
        if src_entry is None:
            raise IntegrityError("H-161: SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR")

        op_journal_p = recovery_op_journal_path(rec_abs)
        mf_p = manifest_sidecar_path(rec_abs)
        mk_p = pending_marker_path(rec_abs)
        ap_p = approval_record_path(rec_abs)

        for lbl, sp in (
            ("recovery_op_journal", op_journal_p),
            ("manifest_sidecar", mf_p),
            ("pending_marker", mk_p),
            ("approval_record", ap_p),
        ):
            assert_safe_path_no_symlinks(sp, allowed, lbl)

        resuming = os.path.lexists(op_journal_p)
        if resuming:
            try:
                with open(op_journal_p, encoding="utf-8") as jf:
                    raw_jdoc = strict_json_loads(jf.read())
            except (IntegrityError, UnicodeDecodeError, OSError) as exc:
                raise IntegrityError(f"RECOVERY_OP_CORRUPT_FAIL_CLOSED ({exc})") from exc
            jdoc = validate_recovery_op_v0617(raw_jdoc)
            if not os.path.exists(src_abs):
                raise IntegrityError("SOURCE_LEDGER_FILE_MISSING")
            with open(src_abs, "rb") as f:
                orig_bytes = f.read()
            orig_sha = sha256_bytes(orig_bytes)
            if (
                jdoc["source_ledger_id"] != src_entry["ledger_id"]
                or jdoc["original_path"] != src_abs
                or jdoc["quarantine_path"] != quar_abs
                or jdoc["recovered_path"] != rec_abs
                or jdoc["original_sha256"] != orig_sha
                or jdoc["original_retention_policy"] != original_retention_policy
                or (
                    recovered_ledger_id is not None
                    and jdoc["recovered_ledger_id"] != recovered_ledger_id
                )
            ):
                raise IntegrityError("H-168: CONFLICTING_RECOVERY_OPERATION_IN_PROGRESS")
            op_id = jdoc["recovery_op_id"]
            rec_lid = jdoc["recovered_ledger_id"]
            start_phase = jdoc["phase"]
            src_status = src_entry["status"]
            resumed_after_anchor_commit = False
            if src_status == "QUARANTINED_SUPERSEDED":
                existing_rec_ent = anchor_service.get_entry(rec_abs)
                if (
                    start_phase in {"MANIFEST_PUBLISHED", "PENDING_PUBLISHED", "ANCHOR_COMMITTED"}
                    and existing_rec_ent is not None
                    and existing_rec_ent.get("recovery_op_id") == op_id
                ):
                    resumed_after_anchor_commit = True
                else:
                    raise IntegrityError("SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED")
            elif (
                src_status in QUARANTINE_BLOCKED_SOURCE_STATUSES
                or src_status not in QUARANTINE_ALLOWED_SOURCE_STATUSES
            ):
                raise IntegrityError(f"SOURCE_LEDGER_STATUS_BLOCKED_FOR_QUARANTINE ({src_status})")
            precond, valid_lines, corrupt_tail_bytes, stop_reason = (
                _validate_source_recovery_preconditions(
                    src_entry,
                    orig_bytes,
                    orig_sha,
                    anchor_service.trust_store,
                    resumed_after_anchor_commit=resumed_after_anchor_commit,
                )
            )
        else:
            src_status = src_entry["status"]
            if src_status == "QUARANTINED_SUPERSEDED":
                raise IntegrityError("SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED")
            if (
                src_status in QUARANTINE_BLOCKED_SOURCE_STATUSES
                or src_status not in QUARANTINE_ALLOWED_SOURCE_STATUSES
            ):
                raise IntegrityError(f"SOURCE_LEDGER_STATUS_BLOCKED_FOR_QUARANTINE ({src_status})")
            if not os.path.exists(src_abs):
                raise IntegrityError("SOURCE_LEDGER_FILE_MISSING")
            with open(src_abs, "rb") as f:
                orig_bytes = f.read()
            orig_sha = sha256_bytes(orig_bytes)
            # P0-01: Validate full source precondition matrix BEFORE creating journal/quarantine
            precond, valid_lines, corrupt_tail_bytes, stop_reason = (
                _validate_source_recovery_preconditions(
                    src_entry,
                    orig_bytes,
                    orig_sha,
                    anchor_service.trust_store,
                    resumed_after_anchor_commit=False,
                )
            )
            # Fresh recovery op: no untracked artifacts may pre-exist!
            for artifact in (quar_abs, rec_abs, mf_p, mk_p, ap_p):
                if os.path.lexists(artifact):
                    raise IntegrityError(
                        f"H-168: PREEXISTING_UNTRACKED_RECOVERY_ARTIFACT ({artifact})"
                    )
            existing_rec_ent = anchor_service.get_entry(rec_abs)
            if existing_rec_ent is not None and existing_rec_ent["status"] != "RESERVED":
                raise IntegrityError("RECOVERED_PATH_ALREADY_REGISTERED_ACTIVE")
            op_id = f"recop-{uuid.uuid4().hex[:16]}"
            rec_lid = validate_identifier(
                recovered_ledger_id
                or (
                    existing_rec_ent["ledger_id"]
                    if existing_rec_ent
                    else f"led-{uuid.uuid4().hex[:12]}"
                ),
                "recovered_ledger_id",
            )
            jdoc = {
                "schema": RECOVERY_OP_SCHEMA,
                "recovery_op_id": op_id,
                "source_ledger_id": src_entry["ledger_id"],
                "recovered_ledger_id": rec_lid,
                "original_path": src_abs,
                "original_sha256": orig_sha,
                "quarantine_path": quar_abs,
                "recovered_path": rec_abs,
                "original_retention_policy": original_retention_policy,
                "phase": "STARTED",
            }
            validate_recovery_op_v0617(jdoc)
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
            start_phase = "STARTED"
            _maybe_fault(fault_at, "AFTER_STARTED")

        expected_prev = precond.valid_prefix_head_digest
        if valid_lines and _is_checkpoint_header_candidate(
            strict_json_loads(valid_lines[0].decode("utf-8").strip())
        ):
            valid_lines = [
                _reanchor_recovered_checkpoint_line(valid_lines[0], rec_lid, anchor_service),
                *valid_lines[1:],
            ]
        rec_bytes = b"".join(valid_lines)
        rec_sha = sha256_bytes(rec_bytes)
        tail_failed = stop_reason is not None
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "policy_version": POLICY_VERSION,
            "recovery_op_id": op_id,
            "source_ledger_id": src_entry["ledger_id"],
            "recovered_ledger_id": rec_lid,
            "original_path": src_abs,
            "original_sha256": orig_sha,
            "original_retention_policy": original_retention_policy,
            "retention_waiver_reason": retention_waiver_reason,
            "original_unchanged_during_recovery_verified": True,
            "quarantine_path": quar_abs,
            "quarantine_sha256": orig_sha,
            "recovered_path": rec_abs,
            "recovered_sha256": rec_sha,
            "last_valid_event_digest": expected_prev,
            "valid_events_recovered": precond.valid_prefix_event_count,
            "corrupt_tail_bytes_len": len(corrupt_tail_bytes) if tail_failed else 0,
            "verified_by_recovery_procedure": True,
            "tail_integrity_failed": tail_failed,
            "recovery_status": "RECOVERY_PENDING_ADJUDICATION"
            if tail_failed
            else "RECOVERY_VERIFIED",
            "stop_reason": stop_reason,
        }
        mf_digest = validate_manifest_v0616(manifest, rec_abs, allowed)
        mf_bytes = canonical_bytes(manifest)
        mk_bytes = mf_digest.encode("utf-8")
        target_status = "PENDING" if tail_failed else "CLEAN_VERIFIED"

        # P1-03: On resume, enforce joint (phase, quar_abs, rec_abs, mf_p, mk_p, anchor_entry) matrix
        if resuming:
            if os.path.lexists(ap_p):
                raise IntegrityError(
                    "P1-03: IMPOSSIBLE_PHASE_ARTIFACT_MATRIX (UNEXPECTED_APPROVAL_SIDECAR)"
                )
            quar_ex = os.path.lexists(quar_abs)
            rec_ex = os.path.lexists(rec_abs)
            mf_ex = os.path.lexists(mf_p)
            mk_ex = os.path.lexists(mk_p)
            rec_ent = anchor_service.get_entry(rec_abs)

            if rec_ent is None or (
                rec_ent["status"] == "RESERVED" and rec_ent["ledger_id"] == rec_lid
            ):
                rec_committed = False
            elif (
                rec_ent["status"] == target_status
                and rec_ent["recovery_op_id"] == op_id
                and rec_ent["manifest_sha256"] == mf_digest
                and rec_ent["ledger_id"] == rec_lid
                and rec_ent["snapshot_recovered_sha256"] == rec_sha
                and rec_ent["snapshot_head_digest"] == expected_prev
                and rec_ent["snapshot_event_count"] == precond.valid_prefix_event_count
                and rec_ent["current_file_sha256"] == rec_sha
                and rec_ent["current_head_digest"] == expected_prev
                and rec_ent["current_event_count"] == precond.valid_prefix_event_count
                and rec_ent["expected_original_path"] == src_abs
                and rec_ent["expected_quarantine_path"] == quar_abs
                and rec_ent["approval_digest"] is None
            ):
                rec_committed = True
            else:
                raise IntegrityError("P1-03: CONFLICTING_ANCHOR_STATE_ON_RECOVERY_RESUME")

            if rec_committed and src_entry["status"] != "QUARANTINED_SUPERSEDED":
                raise IntegrityError(
                    "P1-03: IMPOSSIBLE_PHASE_ARTIFACT_MATRIX (ANCHOR_COMMITTED_WITHOUT_QUARANTINED_SOURCE)"
                )
            if not rec_committed and src_entry["status"] == "QUARANTINED_SUPERSEDED":
                raise IntegrityError(
                    "P1-03: IMPOSSIBLE_PHASE_ARTIFACT_MATRIX (SOURCE_QUARANTINED_BEFORE_ANCHOR_COMMIT)"
                )

            matrix_valid = False
            if start_phase == "STARTED":
                matrix_valid = (not rec_ex) and (not mf_ex) and (not mk_ex) and (not rec_committed)
            elif start_phase == "QUARANTINE_PUBLISHED":
                matrix_valid = quar_ex and (not mf_ex) and (not mk_ex) and (not rec_committed)
            elif start_phase == "RECOVERED_PUBLISHED":
                matrix_valid = quar_ex and rec_ex and (not mk_ex) and (not rec_committed)
            elif start_phase == "MANIFEST_PUBLISHED":
                if tail_failed:
                    matrix_valid = quar_ex and rec_ex and mf_ex and (not rec_committed)
                else:
                    matrix_valid = quar_ex and rec_ex and mf_ex and (not mk_ex)
            elif start_phase == "PENDING_PUBLISHED":
                matrix_valid = tail_failed and quar_ex and rec_ex and mf_ex and mk_ex
            elif start_phase == "ANCHOR_COMMITTED":
                matrix_valid = (
                    quar_ex and rec_ex and mf_ex and (mk_ex == tail_failed) and rec_committed
                )

            if not matrix_valid:
                raise IntegrityError(
                    f"P1-03: IMPOSSIBLE_PHASE_ARTIFACT_MATRIX "
                    f"(phase={start_phase}, quar={quar_ex}, rec={rec_ex}, mf={mf_ex}, "
                    f"mk={mk_ex}, anchor_committed={rec_committed}, tail_failed={tail_failed})"
                )

            # Verify cryptographic integrity of every artifact already present on disk
            if quar_ex and sha256_file(quar_abs) != orig_sha:
                raise IntegrityError("H-168: CONFLICTING_PARTIAL_QUARANTINE_FILE")
            if rec_ex and sha256_file(rec_abs) != rec_sha:
                raise IntegrityError("H-168: CONFLICTING_PARTIAL_RECOVERED_FILE")
            if mf_ex and sha256_file(mf_p) != sha256_bytes(mf_bytes):
                raise IntegrityError("H-168: CONFLICTING_PARTIAL_MANIFEST_FILE")
            if mk_ex:
                with open(mk_p, "rb") as mkf:
                    if mkf.read() != mk_bytes:
                        raise IntegrityError("H-168: CONFLICTING_PARTIAL_MARKER_FILE")

        phase_idx = RECOVERY_OP_PHASE_ORDER.index(start_phase)

        # Phase 1: QUARANTINE_PUBLISHED
        if phase_idx < 1:
            if not os.path.exists(quar_abs):
                write_atomic_exclusive_link(quar_abs, orig_bytes)
                if sha256_file(quar_abs) != orig_sha:
                    raise IntegrityError("QUARANTINE_HASH_MISMATCH")
            jdoc["phase"] = "QUARANTINE_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
            _maybe_fault(fault_at, "AFTER_QUARANTINE_PUBLISHED")

        # Phase 2: RECOVERED_PUBLISHED
        if phase_idx < 2:
            if not os.path.exists(rec_abs):
                write_atomic_exclusive_link(rec_abs, rec_bytes)
                if sha256_file(rec_abs) != rec_sha:
                    raise IntegrityError("RECOVERED_WRITE_VERIFY_MISMATCH")
            jdoc["phase"] = "RECOVERED_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
            _maybe_fault(fault_at, "AFTER_RECOVERED_PUBLISHED")

        # Re-verify original unchanged during recovery under lock
        if sha256_file(src_abs) != orig_sha:
            raise IntegrityError("ORIGINAL_MODIFIED_DURING_RECOVERY")

        # Phase 3: MANIFEST_PUBLISHED
        if phase_idx < 3:
            if not os.path.exists(mf_p):
                write_atomic_exclusive_link(mf_p, mf_bytes)
            jdoc["phase"] = "MANIFEST_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
            _maybe_fault(fault_at, "AFTER_MANIFEST_PUBLISHED")

        # Phase 4: PENDING_PUBLISHED (only when tail_failed)
        if tail_failed and phase_idx < 4:
            if not os.path.exists(mk_p):
                write_atomic_exclusive_link(mk_p, mk_bytes)
            jdoc["phase"] = "PENDING_PUBLISHED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
            _maybe_fault(fault_at, "AFTER_PENDING_PUBLISHED")

        # Phase 5: ANCHOR_COMMITTED
        if phase_idx < 5:
            anchor_service.commit_recovery_outcome(src_abs, rec_abs, manifest, mf_digest)
            jdoc["phase"] = "ANCHOR_COMMITTED"
            write_atomic_replace(op_journal_p, canonical_bytes(jdoc))
            _maybe_fault(fault_at, "AFTER_ANCHOR_COMMITTED")

        # Finalize: remove recovery operation journal
        unlink_and_sync(op_journal_p)
        return manifest


class _NullContext:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return None


# ---------------------------------------------------------------------------
# LedgerV0616 — Main Operational Class
# ---------------------------------------------------------------------------


class LedgerV0616:
    def __init__(
        self,
        persist_path: str,
        anchor_service: AnchorAuthorityService,
        lock_timeout_sec: float = 5.0,
        max_events_per_segment: int = MAX_EVENTS_PER_SEGMENT,
        auto_rotate_segments: bool = False,
    ):
        if not is_pos_int(max_events_per_segment):
            raise IntegrityError(f"INVALID_MAX_EVENTS_PER_SEGMENT ({max_events_per_segment!r})")
        if not isinstance(auto_rotate_segments, bool):
            raise IntegrityError(f"INVALID_AUTO_ROTATE_SEGMENTS ({auto_rotate_segments!r})")
        self.anchor_service = anchor_service
        self.trust_store = anchor_service.trust_store
        self.allowed_root = anchor_service.allowed_root
        self.persist_path = assert_safe_path_no_symlinks(
            os.path.abspath(persist_path), self.allowed_root, "persist_path"
        )
        self.lock_path = self.persist_path + ".lock"
        self.lock_timeout_sec = lock_timeout_sec
        self.max_events_per_segment = max_events_per_segment
        self.auto_rotate_segments = auto_rotate_segments
        self._active_segment_event_index: dict[str, dict] = {}
        self._cached_projection: ProjectionV0616 | None = None
        self._cached_checkpoint: SegmentCheckpoint | None = None
        self._cached_file_sha256: str | None = None
        self._cached_head_digest: str | None = None
        self._cached_event_count: int | None = None
        self._cached_archived_count: int | None = None
        self._cached_trust_store_digest: str | None = None

    def _invalidate_active_segment_cache(self) -> None:
        """Invalida o cache em memória do segmento ativo (fail-closed)."""
        self._cached_projection = None
        self._cached_checkpoint = None
        self._cached_file_sha256 = None
        self._cached_head_digest = None
        self._cached_event_count = None
        self._cached_archived_count = None
        self._cached_trust_store_digest = None
        self._active_segment_event_index.clear()

    def _update_active_segment_cache(
        self,
        proj: ProjectionV0616,
        checkpoint: SegmentCheckpoint | None,
        file_sha256: str,
        head_digest: str,
        event_count: int,
        archived_count: int,
    ) -> None:
        """Atualiza o cache em memória do segmento ativo e o índice `dict` por `event_id`."""
        self._cached_projection = proj
        self._cached_checkpoint = checkpoint
        self._cached_file_sha256 = file_sha256
        self._cached_head_digest = head_digest
        self._cached_event_count = event_count
        self._cached_archived_count = archived_count
        self._cached_trust_store_digest = self.trust_store.trust_store_digest()
        self._active_segment_event_index = dict(proj.event_by_id)

    # -----------------------------------------------------------------------
    # Gate & Lineage Continuity Verification (I-1, I-2, I-3 / H-165, H-166, H-167)
    # -----------------------------------------------------------------------

    def _verify_writable_and_replay_unlocked(
        self,
        *,
        allow_cache: bool = True,
    ) -> tuple[dict, ProjectionV0616, bytes, SegmentCheckpoint | None]:
        """
        Executa sob `KernelFileLock(self.lock_path)`.
        Enforces:
          1. Zero incomplete operation journals (`.recovery_op.json`, `.approval_op.json`, `.tx_intent.json`).
          2. Signed Anchor Registry integrity across ALL entries (H-166) and mandatory entry for this ledger.
          3. Exhaustive state <-> sidecars coherence matrix (I-1 / H-157).
          4. Exact `anchor.approval_digest == sidecar.approval_digest` + Ed25519 signature check (I-2 / H-165).
          5. Replay do segmento ativo (com verificação de `SegmentCheckpoint` e anti-rollback) ou
             reaproveitamento do cache em memória validado por SHA-256 do arquivo ativo e compromisso da âncora.
        """
        assert_safe_path_no_symlinks(self.persist_path, self.allowed_root, "persist_path")

        if os.path.lexists(recovery_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_RECOVERY_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(approval_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_APPROVAL_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(tx_intent_journal_path(self.persist_path)):
            raise IntegrityError("H-168: UNCOMMITTED_TX_INTENT_NEEDS_RECONCILE")
        if os.path.lexists(rotation_intent_journal_path(self.persist_path)):
            raise IntegrityError("H-168: UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE")

        anchor_entry = self.anchor_service.get_entry(self.persist_path)
        if anchor_entry is None:
            raise IntegrityError("H-145: ANCHOR_ENTRY_MISSING_FOR_LEDGER")
        st = anchor_entry["status"]

        mk_p = pending_marker_path(self.persist_path)
        mf_p = manifest_sidecar_path(self.persist_path)
        ap_p = approval_record_path(self.persist_path)
        mk_ex, mf_ex, ap_ex = os.path.lexists(mk_p), os.path.lexists(mf_p), os.path.lexists(ap_p)

        if st == "RESERVED":
            raise IntegrityError("I-1: ANCHOR_RESERVED_NOT_INITIALIZED")
        if st == "QUARANTINED_SUPERSEDED":
            raise IntegrityError("I-1: LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE")
        if st == "PENDING":
            raise IntegrityError("I-1: ANCHOR_PENDING_NOT_WRITABLE")

        mf: dict | None = None
        if st == "REGISTERED_CLEAN":
            if mk_ex or mf_ex or ap_ex:
                raise IntegrityError("H-157: UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN")
        elif st == "CLEAN_VERIFIED":
            if not mf_ex or mk_ex or ap_ex:
                raise IntegrityError("H-157: CLEAN_VERIFIED_SIDECAR_INCONSISTENT")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if mf["tail_integrity_failed"]:
                raise IntegrityError("H-157: CLEAN_VERIFIED_CANNOT_HAVE_TAIL_FAILURE")
        elif st == "APPROVED":
            if not mf_ex or mk_ex or not ap_ex:
                raise IntegrityError("H-157: APPROVED_SIDECAR_INCONSISTENT")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-157: APPROVED_REQUIRES_TAIL_FAILURE_MANIFEST")
            with open(ap_p, encoding="utf-8") as af:
                ap = strict_json_loads(af.read())
            ap_dig = validate_approval_v0616(
                ap,
                mf,
                mf_digest,
                self.trust_store,
                historical_anchor_seq=mf["valid_events_recovered"],
            )
            # H-165 / I-2: Anchor's approval_digest MUST match sidecar's approval_digest!
            if anchor_entry["approval_digest"] != ap_dig:
                raise IntegrityError("H-165: ANCHOR_APPROVAL_DIGEST_MISMATCH")
        else:
            raise IntegrityError(f"I-1: UNKNOWN_ANCHOR_STATE ({st})")

        if not os.path.isfile(self.persist_path):
            raise IntegrityError("LEDGER_FILE_MISSING")

        base_segment_id, archived = self._resolve_base_segment_and_archived_unlocked(
            anchor_entry, mf
        )
        expected_active_seg_id = base_segment_id + len(archived)
        is_first_segment_active = len(archived) == 0

        if allow_cache and self._cached_projection is not None:
            with open(self.persist_path, "rb") as f:
                disk_bytes = f.read()
            disk_sha = sha256_bytes(disk_bytes)
            if (
                disk_sha == self._cached_file_sha256
                and disk_sha == anchor_entry["current_file_sha256"]
                and self._cached_head_digest == anchor_entry["current_head_digest"]
                and self._cached_event_count == anchor_entry["current_event_count"]
                and self._cached_archived_count == expected_active_seg_id
                and self._cached_trust_store_digest == self.trust_store.trust_store_digest()
            ):
                return anchor_entry, self._cached_projection, disk_bytes, self._cached_checkpoint

        allow_reanchored_0 = st in {"CLEAN_VERIFIED", "APPROVED"} and is_first_segment_active
        expected_cp_ledger_id = None if allow_reanchored_0 else anchor_entry["ledger_id"]
        proj, raw_bytes, checkpoint = _replay_segment_file(
            self.persist_path,
            self.trust_store,
            expected_ledger_id=expected_cp_ledger_id,
            require_checkpoint=(not is_first_segment_active or base_segment_id > 0),
            allow_reanchored_segment_0=allow_reanchored_0,
        )
        if is_first_segment_active and checkpoint is not None:
            if st not in {"CLEAN_VERIFIED", "APPROVED"} or mf is None:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: UNEXPECTED_CHECKPOINT_WITHOUT_ARCHIVED_SEGMENTS"
                )
            if checkpoint.segment_id == 0:
                if checkpoint.ledger_id != anchor_entry["ledger_id"]:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
                        f"({checkpoint.ledger_id} != {anchor_entry['ledger_id']})"
                    )
            elif checkpoint.ledger_id not in {anchor_entry["ledger_id"], mf["source_ledger_id"]}:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
                    f"({checkpoint.ledger_id} != {anchor_entry['ledger_id']})"
                )
            if checkpoint.segment_id != base_segment_id:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: SEGMENT_ID_MISMATCH "
                    f"(checkpoint={checkpoint.segment_id} != expected={base_segment_id})"
                )
            current_registry_epoch = self.anchor_service.get_registry_epoch()
            if checkpoint.anchor_epoch > current_registry_epoch:
                raise IntegrityError(
                    f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_ANCHOR_EPOCH_AHEAD_OF_REGISTRY "
                    f"({checkpoint.anchor_epoch} > {current_registry_epoch})"
                )
        elif checkpoint is not None:
            if checkpoint.segment_id < expected_active_seg_id:
                raise IntegrityError(
                    f"{V0617_SEGMENT_ROLLBACK}: SEGMENT_ID_ROLLBACK "
                    f"(checkpoint={checkpoint.segment_id} < expected={expected_active_seg_id})"
                )
            if checkpoint.segment_id != expected_active_seg_id:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: SEGMENT_ID_MISMATCH "
                    f"(checkpoint={checkpoint.segment_id} != expected={expected_active_seg_id})"
                )
            current_registry_epoch = self.anchor_service.get_registry_epoch()
            if checkpoint.anchor_epoch > current_registry_epoch:
                raise IntegrityError(
                    f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_ANCHOR_EPOCH_AHEAD_OF_REGISTRY "
                    f"({checkpoint.anchor_epoch} > {current_registry_epoch})"
                )
            prev_seg_id, prev_seg_path = archived[-1]
            if sha256_file(prev_seg_path) != checkpoint.prev_segment_file_sha256:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: PREV_SEGMENT_FILE_SHA256_MISMATCH"
                )
            if prev_seg_id >= 1:
                prev_is_inherited_base = (
                    prev_seg_id == base_segment_id and base_segment_id > 0 and mf is not None
                )
                prev_cp = _read_segment_checkpoint_header_only(
                    prev_seg_path,
                    self.trust_store,
                    expected_ledger_id=None
                    if prev_is_inherited_base
                    else anchor_entry["ledger_id"],
                )
                if prev_cp is None:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: PREV_ARCHIVED_SEGMENT_MISSING_CHECKPOINT"
                    )
                if prev_is_inherited_base and prev_cp.ledger_id not in {
                    anchor_entry["ledger_id"],
                    mf["source_ledger_id"],
                }:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
                        f"({prev_cp.ledger_id} != {anchor_entry['ledger_id']})"
                    )
                if checkpoint.anchor_epoch <= prev_cp.anchor_epoch:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_ANCHOR_EPOCH_ROLLBACK "
                        f"({checkpoint.anchor_epoch} <= {prev_cp.anchor_epoch})"
                    )
                if checkpoint.base_sequence <= prev_cp.base_sequence:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_BASE_SEQUENCE_ROLLBACK "
                        f"({checkpoint.base_sequence} <= {prev_cp.base_sequence})"
                    )

        actual_sha = sha256_bytes(raw_bytes)
        actual_head = _segment_head_digest(proj, checkpoint)
        actual_count = _segment_total_event_count(proj, checkpoint)

        # H-167 / I-3: Verify historical prefix derives byte-for-byte & head-for-head from approved snapshot!
        if st in {"CLEAN_VERIFIED", "APPROVED"}:
            snap_n = anchor_entry["snapshot_event_count"]
            if actual_count < snap_n:
                raise IntegrityError("H-167: LEDGER_TRUNCATED_BELOW_APPROVED_SNAPSHOT")
            if checkpoint is None:
                lines = raw_bytes.splitlines(keepends=True)
                prefix_bytes = b"".join(lines[:snap_n])
                if sha256_bytes(prefix_bytes) != anchor_entry["snapshot_recovered_sha256"]:
                    raise IntegrityError("H-167: SNAPSHOT_PREFIX_BYTES_DIVERGED")
                head_at_snap = "GENESIS" if snap_n == 0 else proj.events[snap_n - 1]["event_digest"]
                if head_at_snap != anchor_entry["snapshot_head_digest"]:
                    raise IntegrityError("H-167: SNAPSHOT_HEAD_DIGEST_DIVERGED")
            elif is_first_segment_active:
                snap_in_seg = snap_n - checkpoint.base_sequence
                if snap_in_seg < 0 or len(proj.events) < snap_in_seg:
                    raise IntegrityError("H-167: LEDGER_TRUNCATED_BELOW_APPROVED_SNAPSHOT")
                lines = raw_bytes.splitlines(keepends=True)
                prefix_bytes = b"".join(lines[: 1 + snap_in_seg])
                if sha256_bytes(prefix_bytes) != anchor_entry["snapshot_recovered_sha256"]:
                    raise IntegrityError("H-167: SNAPSHOT_PREFIX_BYTES_DIVERGED")
                head_at_snap = (
                    checkpoint.prev_segment_head_digest
                    if snap_in_seg == 0
                    else proj.events[snap_in_seg - 1]["event_digest"]
                )
                if head_at_snap != anchor_entry["snapshot_head_digest"]:
                    raise IntegrityError("H-167: SNAPSHOT_HEAD_DIGEST_DIVERGED")

        # H-167 / I-3: Verify current ledger matches Anchor Authority's monotonic head commitment!
        if checkpoint is not None and actual_count < anchor_entry["current_event_count"]:
            raise IntegrityError(
                f"{V0617_SEGMENT_ROLLBACK}: ACTIVE_SEGMENT_COUNT_BELOW_ANCHOR "
                f"({actual_count} < {anchor_entry['current_event_count']})"
            )
        if (
            actual_sha != anchor_entry["current_file_sha256"]
            or actual_head != anchor_entry["current_head_digest"]
            or actual_count != anchor_entry["current_event_count"]
        ):
            if checkpoint is not None:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: ACTIVE_SEGMENT_ANCHOR_COMMITMENT_MISMATCH"
                )
            raise IntegrityError("H-167: UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK")

        self._update_active_segment_cache(
            proj=proj,
            checkpoint=checkpoint,
            file_sha256=actual_sha,
            head_digest=actual_head,
            event_count=actual_count,
            archived_count=expected_active_seg_id,
        )
        return anchor_entry, proj, raw_bytes, checkpoint

    def _resolve_base_segment_and_archived_unlocked(
        self, anchor_entry: dict, mf: dict | None
    ) -> tuple[int, list[tuple[int, str]]]:
        """Resolve `base_segment_id` e valida segmentos arquivados contíguos em varredura única O(D)+O(M log M)."""
        candidates = _scan_archived_segment_candidates(self.persist_path)
        if mf is None or anchor_entry["status"] not in {"CLEAN_VERIFIED", "APPROVED", "PENDING"}:
            archived = _validate_archived_segments_contiguous(
                candidates, self.allowed_root, expected_start_id=0
            )
            return 0, archived

        first_seg_path = candidates[0][1] if candidates else self.persist_path
        assert_safe_path_no_symlinks(
            first_seg_path,
            self.allowed_root,
            "archived_segment_path" if candidates else "persist_path",
        )
        first_cp = _read_segment_checkpoint_header_only(
            first_seg_path,
            self.trust_store,
            expected_ledger_id=None,
            allow_reanchored_segment_0=True,
        )
        if first_cp is None:
            base_segment_id = 0
        else:
            if first_cp.segment_id == 0:
                if first_cp.ledger_id != anchor_entry["ledger_id"]:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
                        f"({first_cp.ledger_id} != {anchor_entry['ledger_id']})"
                    )
            else:
                if first_cp.ledger_id not in {anchor_entry["ledger_id"], mf["source_ledger_id"]}:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
                        f"({first_cp.ledger_id} != {anchor_entry['ledger_id']})"
                    )
                if (
                    mf["source_ledger_id"] != anchor_entry["ledger_id"]
                    and first_cp.ledger_id != mf["source_ledger_id"]
                ):
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: ARCHIVED_SEGMENT_SEQUENCE_GAP "
                        f"(expected_source_ledger_id={mf['source_ledger_id']}, got={first_cp.ledger_id})"
                    )
            if first_cp.base_sequence > anchor_entry["snapshot_event_count"]:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: ARCHIVED_SEGMENT_SEQUENCE_GAP "
                    f"(snapshot_event_count={anchor_entry['snapshot_event_count']} < "
                    f"first_segment_base_sequence={first_cp.base_sequence})"
                )
            base_segment_id = first_cp.segment_id

        archived = _validate_archived_segments_contiguous(
            candidates, self.allowed_root, expected_start_id=base_segment_id
        )
        return base_segment_id, archived

    def _load_and_check_manifest_against_anchor(
        self, mf_path: str, anchor_entry: dict
    ) -> tuple[dict, str]:
        assert_safe_path_no_symlinks(mf_path, self.allowed_root, "manifest_sidecar")
        with open(mf_path, encoding="utf-8") as f:
            mf = strict_json_loads(f.read())
        mf_digest = validate_manifest_v0616(mf, self.persist_path, self.allowed_root)
        if (
            anchor_entry["manifest_sha256"] != mf_digest
            or anchor_entry["recovery_op_id"] != mf["recovery_op_id"]
            or anchor_entry["ledger_id"] != mf["recovered_ledger_id"]
            or anchor_entry["snapshot_recovered_sha256"] != mf["recovered_sha256"]
            or anchor_entry["snapshot_head_digest"] != mf["last_valid_event_digest"]
            or anchor_entry["snapshot_event_count"] != mf["valid_events_recovered"]
            or anchor_entry["expected_original_path"] != mf["original_path"]
            or anchor_entry["expected_quarantine_path"] != mf["quarantine_path"]
        ):
            raise IntegrityError("H-138: ANCHOR_MANIFEST_BINDING_MISMATCH")
        return mf, mf_digest

    def _verify_integrity_read_only_unlocked(self) -> dict:
        """
        P1-06: Auditoria somente-leitura para todos os 6 estados válidos de âncora
        (`REGISTERED_CLEAN`, `CLEAN_VERIFIED`, `APPROVED`, `PENDING`, `RESERVED`,
        `QUARANTINED_SUPERSEDED`) sem exigir prontidão de escrita.
        """
        assert_safe_path_no_symlinks(self.persist_path, self.allowed_root, "persist_path")

        if os.path.lexists(recovery_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_RECOVERY_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(approval_op_journal_path(self.persist_path)):
            raise IntegrityError("H-168: INCOMPLETE_APPROVAL_OP_JOURNAL_FAIL_CLOSED")
        if os.path.lexists(tx_intent_journal_path(self.persist_path)):
            raise IntegrityError("H-168: UNCOMMITTED_TX_INTENT_NEEDS_RECONCILE")
        if os.path.lexists(rotation_intent_journal_path(self.persist_path)):
            raise IntegrityError("H-168: UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE")

        anchor_entry = self.anchor_service.get_entry(self.persist_path)
        if anchor_entry is None:
            raise IntegrityError("H-145: ANCHOR_ENTRY_MISSING_FOR_LEDGER")
        st = anchor_entry["status"]

        if st in {"REGISTERED_CLEAN", "CLEAN_VERIFIED", "APPROVED"}:
            ent, proj, raw_bytes, checkpoint = self._verify_writable_and_replay_unlocked(
                allow_cache=False
            )
            return {
                "verified": True,
                "ledger_id": ent["ledger_id"],
                "anchor_status": ent["status"],
                "writable": True,
                "event_count": _segment_total_event_count(proj, checkpoint),
                "head_digest": _segment_head_digest(proj, checkpoint),
                "file_sha256": sha256_bytes(raw_bytes),
            }

        mk_p = pending_marker_path(self.persist_path)
        mf_p = manifest_sidecar_path(self.persist_path)
        ap_p = approval_record_path(self.persist_path)
        mk_ex, mf_ex, ap_ex = os.path.lexists(mk_p), os.path.lexists(mf_p), os.path.lexists(ap_p)

        if st == "RESERVED":
            if mk_ex or mf_ex or ap_ex:
                raise IntegrityError("H-157: UNEXPECTED_SIDECAR_ON_RESERVED")
            if os.path.lexists(self.persist_path) and os.path.getsize(self.persist_path) > 0:
                raise IntegrityError("I-1: RESERVED_LEDGER_FILE_NON_EMPTY")
            return {
                "verified": True,
                "ledger_id": anchor_entry["ledger_id"],
                "anchor_status": "RESERVED",
                "writable": False,
                "event_count": 0,
                "head_digest": "GENESIS",
                "file_sha256": None,
            }

        if st == "QUARANTINED_SUPERSEDED":
            return {
                "verified": True,
                "ledger_id": anchor_entry["ledger_id"],
                "anchor_status": "QUARANTINED_SUPERSEDED",
                "writable": False,
                "event_count": anchor_entry["current_event_count"],
                "head_digest": anchor_entry["current_head_digest"],
                "file_sha256": anchor_entry["current_file_sha256"],
            }

        if st == "PENDING":
            if not mk_ex or not mf_ex or ap_ex:
                raise IntegrityError("H-157: PENDING_SIDECAR_INCONSISTENT")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-157: PENDING_REQUIRES_TAIL_FAILURE_MANIFEST")
            assert_safe_path_no_symlinks(mk_p, self.allowed_root, "pending_marker")
            with open(mk_p, "rb") as mkf:
                if mkf.read().decode("utf-8", errors="strict").strip() != mf_digest:
                    raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH")
            if not os.path.isfile(self.persist_path):
                raise IntegrityError("LEDGER_FILE_MISSING")
            proj, raw_bytes, checkpoint = _replay_segment_file(
                self.persist_path,
                self.trust_store,
                expected_ledger_id=None,
                allow_reanchored_segment_0=True,
            )
            if checkpoint is not None and checkpoint.ledger_id not in {
                anchor_entry["ledger_id"],
                mf["source_ledger_id"],
            }:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH"
                )
            actual_sha = sha256_bytes(raw_bytes)
            actual_head = _segment_head_digest(proj, checkpoint)
            actual_count = _segment_total_event_count(proj, checkpoint)
            if (
                actual_sha != anchor_entry["current_file_sha256"]
                or actual_head != anchor_entry["current_head_digest"]
                or actual_count != anchor_entry["current_event_count"]
            ):
                raise IntegrityError("H-167: UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK")
            return {
                "verified": True,
                "ledger_id": anchor_entry["ledger_id"],
                "anchor_status": "PENDING",
                "writable": False,
                "event_count": actual_count,
                "head_digest": actual_head,
                "file_sha256": actual_sha,
            }

        raise IntegrityError(f"I-1: UNKNOWN_ANCHOR_STATE ({st})")

    def verify_integrity_read_only(self) -> dict:
        """P1-06: Auditoria somente-leitura para todos os estados válidos sem exigir escrita."""
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            return self._verify_integrity_read_only_unlocked()

    def verify_writable_state(self) -> dict:
        """P1-06: Verificação estrita de prontidão de escrita (isolada para caminho de mutação)."""
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            ent, proj, raw_bytes, checkpoint = self._verify_writable_and_replay_unlocked(
                allow_cache=False
            )
            return {
                "verified": True,
                "ledger_id": ent["ledger_id"],
                "anchor_status": ent["status"],
                "writable": True,
                "event_count": _segment_total_event_count(proj, checkpoint),
                "head_digest": _segment_head_digest(proj, checkpoint),
                "file_sha256": sha256_bytes(raw_bytes),
            }

    def verify_ledger_integrity(self) -> dict:
        """Fachada compatível delegando para `verify_writable_state()`."""
        return self.verify_writable_state()

    def _rotate_segment_unlocked(
        self,
        anchor_entry: dict,
        proj: ProjectionV0616,
        raw_bytes: bytes,
        current_checkpoint: SegmentCheckpoint | None,
        *,
        fault_at: str | None = None,
    ) -> tuple[SegmentCheckpoint, dict, ProjectionV0616, bytes]:
        """Executa rotação determinística do segmento ativo sob `KernelFileLock(self.lock_path)`."""
        authority_signer = self.anchor_service.authority_signer
        if authority_signer is None:
            raise AdjudicationError("ANCHOR_SIGNER_REQUIRED_FOR_MUTATION")
        if len(proj.events) == 0:
            raise IntegrityError(f"{V0617_SEGMENT_CHAIN_MISMATCH}: CANNOT_ROTATE_EMPTY_SEGMENT")

        prev_segment_id = 0 if current_checkpoint is None else current_checkpoint.segment_id
        if prev_segment_id > 0:
            archived = _discover_archived_segments(self.persist_path, self.allowed_root)
            if len(archived) != prev_segment_id:
                raise IntegrityError(
                    f"{V0617_ROTATION_REQUIRES_RESEGMENTATION}: "
                    f"RECOVERED_SEGMENT_WITHOUT_BASE_0 "
                    f"(checkpoint_segment_id={prev_segment_id}, archived_count={len(archived)})"
                )
        next_segment_id = prev_segment_id + 1
        prev_head = _segment_head_digest(proj, current_checkpoint)
        base_sequence = _segment_total_event_count(proj, current_checkpoint)
        prev_file_sha = sha256_bytes(raw_bytes)
        anchor_epoch = self.anchor_service.get_registry_epoch()

        if current_checkpoint is not None and anchor_epoch <= current_checkpoint.anchor_epoch:
            raise IntegrityError(
                f"{V0617_SEGMENT_ROLLBACK}: NON_MONOTONIC_ANCHOR_EPOCH_ON_ROTATION "
                f"({anchor_epoch} <= {current_checkpoint.anchor_epoch})"
            )

        projection_state = _serialize_projection_state(proj)
        state_digest = sha256_json(projection_state)

        unsigned_cp = SegmentCheckpoint(
            segment_id=next_segment_id,
            prev_segment_head_digest=prev_head,
            base_sequence=base_sequence,
            state_digest=state_digest,
            anchor_epoch=anchor_epoch,
            ledger_id=anchor_entry["ledger_id"],
            prev_segment_file_sha256=prev_file_sha,
            authority_principal_id=authority_signer.principal_id,
            authority_role=authority_signer.role,
            signature_ed25519="",
        )
        sig_hex = authority_signer.sign_obj(
            SEGMENT_CHECKPOINT_SIGN_DOMAIN, unsigned_cp.to_signable_dict()
        )
        checkpoint = SegmentCheckpoint(
            segment_id=next_segment_id,
            prev_segment_head_digest=prev_head,
            base_sequence=base_sequence,
            state_digest=state_digest,
            anchor_epoch=anchor_epoch,
            ledger_id=anchor_entry["ledger_id"],
            prev_segment_file_sha256=prev_file_sha,
            authority_principal_id=authority_signer.principal_id,
            authority_role=authority_signer.role,
            signature_ed25519=sig_hex,
        )
        self.trust_store.verify_action_signature(
            operation="SIGN_ANCHOR_REGISTRY",
            principal_id=checkpoint.authority_principal_id,
            claimed_role=checkpoint.authority_role,
            domain_tag=SEGMENT_CHECKPOINT_SIGN_DOMAIN,
            signed_payload=checkpoint.to_signable_dict(),
            signature_hex=checkpoint.signature_ed25519,
        )

        checkpoint_record = _checkpoint_to_record(checkpoint, projection_state)
        checkpoint_line_bytes = (canonical_json(checkpoint_record) + "\n").encode("utf-8")
        new_file_sha = sha256_bytes(checkpoint_line_bytes)

        archive_path = assert_safe_path_no_symlinks(
            archived_segment_path(self.persist_path, prev_segment_id),
            self.allowed_root,
            "archived_segment_path",
        )
        rot_p = assert_safe_path_no_symlinks(
            rotation_intent_journal_path(self.persist_path),
            self.allowed_root,
            "rotation_intent_journal",
        )
        rot_intent = {
            "schema": ROTATION_INTENT_SCHEMA,
            "ledger_id": anchor_entry["ledger_id"],
            "prev_segment_id": prev_segment_id,
            "next_segment_id": next_segment_id,
            "prev_head_digest": prev_head,
            "prev_event_count": base_sequence,
            "prev_file_sha256": prev_file_sha,
            "archive_path": archive_path,
            "new_file_sha256": new_file_sha,
            "checkpoint": checkpoint.to_dict(),
        }
        validate_rotation_intent_v0617(rot_intent)

        try:
            # Fase 1: grava journal de intenção de rotação fail-closed
            write_atomic_exclusive_link(rot_p, canonical_bytes(rot_intent))
            _maybe_fault(fault_at, "AFTER_ROTATION_INTENT")

            # Fase 2: arquivamento exclusivo (temp -> fsync -> os.link -> sync_parent_dir)
            try:
                write_atomic_exclusive_link(archive_path, raw_bytes)
            except FileExistsError as exc:
                raise IntegrityError(
                    f"{V0617_SEGMENT_ROLLBACK}: ARCHIVED_SEGMENT_ALREADY_EXISTS ({archive_path})"
                ) from exc
            _maybe_fault(fault_at, "AFTER_ARCHIVE_WRITTEN")

            # Fase 3: substituição atômica do segmento ativo pelo cabeçalho assinado
            write_atomic_replace(self.persist_path, checkpoint_line_bytes)
            _maybe_fault(fault_at, "AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR")

            # Fase 4: confirmação na âncora e remoção do journal somente após commit
            new_anchor_entry = self.anchor_service.commit_segment_rotation(
                ledger_path=self.persist_path,
                expected_prev_head=prev_head,
                expected_prev_count=base_sequence,
                expected_prev_file_sha=prev_file_sha,
                checkpoint=checkpoint,
                new_file_sha256=new_file_sha,
            )
            unlink_and_sync(rot_p)
        except Exception:
            self._invalidate_active_segment_cache()
            raise

        proj.events.clear()
        proj.event_by_id.clear()
        self._update_active_segment_cache(
            proj=proj,
            checkpoint=checkpoint,
            file_sha256=new_file_sha,
            head_digest=prev_head,
            event_count=base_sequence,
            archived_count=next_segment_id,
        )
        return checkpoint, new_anchor_entry, proj, checkpoint_line_bytes

    def rotate_segment(self, fault_at: str | None = None) -> SegmentCheckpoint:
        """Executa rotação determinística do segmento ativo emitindo `SegmentCheckpoint` assinado."""
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            anchor_entry, proj, raw_bytes, current_checkpoint = (
                self._verify_writable_and_replay_unlocked(allow_cache=True)
            )
            checkpoint, _, _, _ = self._rotate_segment_unlocked(
                anchor_entry, proj, raw_bytes, current_checkpoint, fault_at=fault_at
            )
            return checkpoint

    def verify_chain(self) -> dict:
        """Valida toda a cadeia de segmentos arquivados, checkpoints assinados e segmento ativo.

        Contrato fail-closed da matriz estado <-> sidecars (`I-1`, `H-130`, `H-157`, `H-165`):
          - `RESERVED`: rejeita com `I-1: ANCHOR_RESERVED_NOT_INITIALIZED`.
          - `QUARANTINED_SUPERSEDED`: rejeita com `I-1: LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE`.
          - `REGISTERED_CLEAN`: exige ausência de `pending_marker`, `manifest_sidecar` e `approval_record` (`H-157`).
          - `CLEAN_VERIFIED`: exige `manifest_sidecar` válido contra a âncora com `tail_integrity_failed=False` e ausência de `pending_marker`/`approval_record` (`H-157`).
          - `APPROVED`: exige `manifest_sidecar` com `tail_integrity_failed=True`, ausência de `pending_marker`, e `approval_record` sem symlinks, assinado via Ed25519 e vinculado ao `approval_digest` da âncora (`H-157`, `H-165`).
          - `PENDING`: exige `manifest_sidecar` com `tail_integrity_failed=True`, ausência de `approval_record` e `pending_marker` sem symlinks cujo digest coincide com o manifesto (`H-130`, `H-157`).
          - Estados desconhecidos: rejeita com `I-1: UNKNOWN_ANCHOR_STATE`.
        """
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            self._invalidate_active_segment_cache()
            assert_safe_path_no_symlinks(self.persist_path, self.allowed_root, "persist_path")
            if os.path.lexists(recovery_op_journal_path(self.persist_path)):
                raise IntegrityError("H-168: INCOMPLETE_RECOVERY_OP_JOURNAL_FAIL_CLOSED")
            if os.path.lexists(approval_op_journal_path(self.persist_path)):
                raise IntegrityError("H-168: INCOMPLETE_APPROVAL_OP_JOURNAL_FAIL_CLOSED")
            if os.path.lexists(tx_intent_journal_path(self.persist_path)):
                raise IntegrityError("H-168: UNCOMMITTED_TX_INTENT_NEEDS_RECONCILE")
            if os.path.lexists(rotation_intent_journal_path(self.persist_path)):
                raise IntegrityError("H-168: UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE")

            anchor_entry = self.anchor_service.get_entry(self.persist_path)
            if anchor_entry is None:
                raise IntegrityError("H-145: ANCHOR_ENTRY_MISSING_FOR_LEDGER")

            st = anchor_entry["status"]
            mk_p = pending_marker_path(self.persist_path)
            mf_p = manifest_sidecar_path(self.persist_path)
            ap_p = approval_record_path(self.persist_path)
            mk_ex, mf_ex, ap_ex = (
                os.path.lexists(mk_p),
                os.path.lexists(mf_p),
                os.path.lexists(ap_p),
            )

            if st == "RESERVED":
                raise IntegrityError("I-1: ANCHOR_RESERVED_NOT_INITIALIZED")
            if st == "QUARANTINED_SUPERSEDED":
                raise IntegrityError("I-1: LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE")

            is_recovered_ledger = st in {"CLEAN_VERIFIED", "APPROVED", "PENDING"}
            mf: dict | None = None
            if st == "REGISTERED_CLEAN":
                if mk_ex or mf_ex or ap_ex:
                    raise IntegrityError("H-157: UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN")
            elif st == "CLEAN_VERIFIED":
                if not mf_ex or mk_ex or ap_ex or not os.path.isfile(mf_p):
                    raise IntegrityError("H-157: CLEAN_VERIFIED_SIDECAR_INCONSISTENT")
                mf, _ = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
                if mf["tail_integrity_failed"]:
                    raise IntegrityError("H-157: CLEAN_VERIFIED_CANNOT_HAVE_TAIL_FAILURE")
            elif st == "APPROVED":
                if (
                    not mf_ex
                    or mk_ex
                    or not ap_ex
                    or not os.path.isfile(mf_p)
                    or not os.path.isfile(ap_p)
                ):
                    raise IntegrityError("H-157: APPROVED_SIDECAR_INCONSISTENT")
                mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
                if not mf["tail_integrity_failed"]:
                    raise IntegrityError("H-157: APPROVED_REQUIRES_TAIL_FAILURE_MANIFEST")
                assert_safe_path_no_symlinks(ap_p, self.allowed_root, "approval_record")
                with open(ap_p, encoding="utf-8") as af:
                    ap = strict_json_loads(af.read())
                ap_dig = validate_approval_v0616(
                    ap,
                    mf,
                    mf_digest,
                    self.trust_store,
                    historical_anchor_seq=mf["valid_events_recovered"],
                )
                if anchor_entry["approval_digest"] != ap_dig:
                    raise IntegrityError("H-165: ANCHOR_APPROVAL_DIGEST_MISMATCH")
            elif st == "PENDING":
                if (
                    not mk_ex
                    or not mf_ex
                    or ap_ex
                    or not os.path.isfile(mf_p)
                    or not os.path.isfile(mk_p)
                ):
                    raise IntegrityError("H-157: PENDING_SIDECAR_INCONSISTENT")
                mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
                if not mf["tail_integrity_failed"]:
                    raise IntegrityError("H-157: PENDING_REQUIRES_TAIL_FAILURE_MANIFEST")
                assert_safe_path_no_symlinks(mk_p, self.allowed_root, "pending_marker")
                with open(mk_p, "rb") as mkf:
                    try:
                        marker_digest = mkf.read().decode("utf-8", errors="strict").strip()
                    except UnicodeDecodeError as exc:
                        raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH") from exc
                if marker_digest != mf_digest:
                    raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH")
            else:
                raise IntegrityError(f"I-1: UNKNOWN_ANCHOR_STATE ({st})")

            if not os.path.isfile(self.persist_path):
                raise IntegrityError("LEDGER_FILE_MISSING")

            current_registry_epoch = self.anchor_service.get_registry_epoch()

            base_segment_id, archived = self._resolve_base_segment_and_archived_unlocked(
                anchor_entry, mf
            )
            segment_paths = [seg_path for _, seg_path in archived] + [self.persist_path]

            seen_event_ids: set[str] = set()
            verified_checkpoints: list[SegmentCheckpoint] = []
            prev_head = "GENESIS"
            prev_count = 0
            prev_file_sha: str | None = None
            prev_state_digest: str | None = None
            prev_anchor_epoch = 0

            last_proj = ProjectionV0616()
            last_raw_bytes = b""
            last_cp: SegmentCheckpoint | None = None

            for seg_idx, seg_path in enumerate(segment_paths):
                expected_seg_id = base_segment_id + seg_idx
                allow_seg0_cp = seg_idx == 0 and is_recovered_ledger and mf is not None
                proj, raw_bytes, cp = _replay_segment_file(
                    seg_path,
                    self.trust_store,
                    expected_ledger_id=None if allow_seg0_cp else anchor_entry["ledger_id"],
                    require_checkpoint=(seg_idx > 0 or base_segment_id > 0),
                    allow_reanchored_segment_0=allow_seg0_cp,
                )
                if seg_idx == 0:
                    if cp is not None:
                        if not is_recovered_ledger or mf is None:
                            raise IntegrityError(
                                f"{V0617_SEGMENT_CHAIN_MISMATCH}: SEGMENT_0_MUST_NOT_HAVE_CHECKPOINT"
                            )
                        if cp.segment_id == 0:
                            if cp.ledger_id != anchor_entry["ledger_id"]:
                                raise IntegrityError(
                                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
                                    f"({cp.ledger_id} != {anchor_entry['ledger_id']})"
                                )
                        elif cp.ledger_id not in {
                            anchor_entry["ledger_id"],
                            mf["source_ledger_id"],
                        }:
                            raise IntegrityError(
                                f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH "
                                f"({cp.ledger_id} != {anchor_entry['ledger_id']})"
                            )
                        if cp.segment_id < expected_seg_id:
                            raise IntegrityError(
                                f"{V0617_SEGMENT_ROLLBACK}: SEGMENT_ID_ROLLBACK "
                                f"(checkpoint={cp.segment_id} < expected={expected_seg_id})"
                            )
                        if cp.segment_id != expected_seg_id:
                            raise IntegrityError(
                                f"{V0617_SEGMENT_CHAIN_MISMATCH}: SEGMENT_ID_MISMATCH "
                                f"(checkpoint={cp.segment_id} != expected={expected_seg_id})"
                            )
                        if cp.anchor_epoch > current_registry_epoch:
                            raise IntegrityError(
                                f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_ANCHOR_EPOCH_AHEAD_OF_REGISTRY "
                                f"({cp.anchor_epoch} > {current_registry_epoch})"
                            )
                        verified_checkpoints.append(cp)
                        prev_anchor_epoch = cp.anchor_epoch
                    elif base_segment_id > 0:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: MISSING_SEGMENT_CHECKPOINT ({expected_seg_id})"
                        )
                    if is_recovered_ledger:
                        snap_n = anchor_entry["snapshot_event_count"]
                        seg0_total = _segment_total_event_count(proj, cp)
                        if seg0_total < snap_n:
                            raise IntegrityError("H-167: LEDGER_TRUNCATED_BELOW_APPROVED_SNAPSHOT")
                        lines = raw_bytes.splitlines(keepends=True)
                        if cp is not None:
                            snap_in_seg = snap_n - cp.base_sequence
                            if snap_in_seg < 0 or len(proj.events) < snap_in_seg:
                                raise IntegrityError(
                                    "H-167: LEDGER_TRUNCATED_BELOW_APPROVED_SNAPSHOT"
                                )
                            prefix_bytes = b"".join(lines[: 1 + snap_in_seg])
                            head_at_snap = (
                                cp.prev_segment_head_digest
                                if snap_in_seg == 0
                                else proj.events[snap_in_seg - 1]["event_digest"]
                            )
                        else:
                            prefix_bytes = b"".join(lines[:snap_n])
                            head_at_snap = (
                                "GENESIS"
                                if snap_n == 0
                                else proj.events[snap_n - 1]["event_digest"]
                            )
                        if sha256_bytes(prefix_bytes) != anchor_entry["snapshot_recovered_sha256"]:
                            raise IntegrityError("H-167: SNAPSHOT_PREFIX_BYTES_DIVERGED")
                        if head_at_snap != anchor_entry["snapshot_head_digest"]:
                            raise IntegrityError("H-167: SNAPSHOT_HEAD_DIGEST_DIVERGED")
                else:
                    if cp is None:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: MISSING_SEGMENT_CHECKPOINT ({expected_seg_id})"
                        )
                    if cp.segment_id < expected_seg_id:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_ROLLBACK}: SEGMENT_ID_ROLLBACK "
                            f"(checkpoint={cp.segment_id} < expected={expected_seg_id})"
                        )
                    if cp.segment_id != expected_seg_id:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: SEGMENT_ID_MISMATCH "
                            f"(checkpoint={cp.segment_id} != expected={expected_seg_id})"
                        )
                    if cp.anchor_epoch <= prev_anchor_epoch:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_ANCHOR_EPOCH_ROLLBACK "
                            f"({cp.anchor_epoch} <= {prev_anchor_epoch})"
                        )
                    if cp.anchor_epoch > current_registry_epoch:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_ANCHOR_EPOCH_AHEAD_OF_REGISTRY "
                            f"({cp.anchor_epoch} > {current_registry_epoch})"
                        )
                    if cp.base_sequence < prev_count:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_ROLLBACK}: CHECKPOINT_BASE_SEQUENCE_ROLLBACK "
                            f"({cp.base_sequence} < {prev_count})"
                        )
                    if cp.base_sequence != prev_count:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_BASE_SEQUENCE_MISMATCH "
                            f"({cp.base_sequence} != {prev_count})"
                        )
                    if cp.prev_segment_head_digest != prev_head:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: PREV_SEGMENT_HEAD_DIGEST_MISMATCH"
                        )
                    if cp.prev_segment_file_sha256 != prev_file_sha:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: PREV_SEGMENT_FILE_SHA256_MISMATCH"
                        )
                    if cp.state_digest != prev_state_digest:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_STATE_DIGEST_CHAIN_MISMATCH"
                        )
                    verified_checkpoints.append(cp)
                    prev_anchor_epoch = cp.anchor_epoch

                for ev in proj.events:
                    eid = ev["event_id"]
                    if eid in seen_event_ids:
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: DUPLICATE_EVENT_ID_ACROSS_SEGMENTS ({eid})"
                        )
                    seen_event_ids.add(eid)

                prev_head = _segment_head_digest(proj, cp)
                prev_count = _segment_total_event_count(proj, cp)
                prev_file_sha = sha256_bytes(raw_bytes)
                prev_state_digest = sha256_json(_serialize_projection_state(proj))
                last_proj = proj
                last_raw_bytes = raw_bytes
                last_cp = cp

            actual_sha = sha256_bytes(last_raw_bytes)
            if last_cp is not None and prev_count < anchor_entry["current_event_count"]:
                raise IntegrityError(
                    f"{V0617_SEGMENT_ROLLBACK}: ACTIVE_SEGMENT_COUNT_BELOW_ANCHOR "
                    f"({prev_count} < {anchor_entry['current_event_count']})"
                )
            if (
                actual_sha != anchor_entry["current_file_sha256"]
                or prev_head != anchor_entry["current_head_digest"]
                or prev_count != anchor_entry["current_event_count"]
            ):
                if last_cp is not None:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: ACTIVE_SEGMENT_ANCHOR_COMMITMENT_MISMATCH"
                    )
                raise IntegrityError("H-167: UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK")

            active_seg_id = base_segment_id + len(archived)
            self._update_active_segment_cache(
                proj=last_proj,
                checkpoint=last_cp,
                file_sha256=actual_sha,
                head_digest=prev_head,
                event_count=prev_count,
                archived_count=active_seg_id,
            )
            return {
                "verified": True,
                "ledger_id": anchor_entry["ledger_id"],
                "segment_count": len(segment_paths),
                "active_segment_id": active_seg_id,
                "active_segment_event_count": len(last_proj.events),
                "total_event_count": prev_count,
                "head_digest": prev_head,
                "active_file_sha256": actual_sha,
                "checkpoints": [cp.to_dict() for cp in verified_checkpoints],
            }

    # -----------------------------------------------------------------------
    # Phased Resumable Recovery Approval (P1-03, H-165, H-168)
    # -----------------------------------------------------------------------

    def resume_from_recovery(
        self,
        approver_signer: PrincipalSigner,
        approved: bool,
        fault_at: str | None = None,
    ) -> dict:
        """
        H-168 & P1-03: Phased, crash-resumable Ed25519-authenticated recovery approval.
        Phases recorded in `<persist_path>.approval_op.json`:
          JOURNAL_RECORDED -> APPROVAL_PUBLISHED -> ANCHOR_APPROVED -> MARKER_REMOVED -> complete.
        """
        if approved is not True:
            raise IntegrityError("RECOVERY_NOT_APPROVED")
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            self._invalidate_active_segment_cache()
            if os.path.lexists(recovery_op_journal_path(self.persist_path)):
                raise IntegrityError("CANNOT_APPROVE_INCOMPLETE_RECOVERY_OP")

            anchor_entry = self.anchor_service.get_entry(self.persist_path)
            if anchor_entry is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
            st = anchor_entry["status"]
            if st not in {"PENDING", "APPROVED"}:
                raise IntegrityError(f"H-161: ANCHOR_NOT_PENDING_FOR_APPROVAL ({st})")

            mf_p = manifest_sidecar_path(self.persist_path)
            if not os.path.exists(mf_p):
                raise IntegrityError("MANIFEST_MISSING_FOR_APPROVAL")
            mf, mf_digest = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)
            if not mf["tail_integrity_failed"]:
                raise IntegrityError("H-154: NO_PENDING_RECOVERY_TO_APPROVE")

            # Verify quarantine and original lineage files
            if (
                not os.path.isfile(mf["quarantine_path"])
                or sha256_file(mf["quarantine_path"]) != mf["quarantine_sha256"]
            ):
                raise IntegrityError("QUARANTINE_FILE_SHA256_MISMATCH")
            if mf["original_retention_policy"] == "REQUIRED":
                if not os.path.isfile(mf["original_path"]):
                    raise IntegrityError("H-152: ORIGINAL_FILE_MISSING_REQUIRED")
                if sha256_file(mf["original_path"]) != mf["original_sha256"]:
                    raise IntegrityError("ORIGINAL_FILE_SHA256_MISMATCH")
            elif os.path.exists(mf["original_path"]):
                if sha256_file(mf["original_path"]) != mf["original_sha256"]:
                    raise IntegrityError("ORIGINAL_FILE_SHA256_MISMATCH")

            mk_p = pending_marker_path(self.persist_path)
            ap_p = approval_record_path(self.persist_path)
            ap_op_p = approval_op_journal_path(self.persist_path)

            # H-130: Whenever `.pending_recovery` is present, ALWAYS verify its content!
            if os.path.lexists(mk_p):
                assert_safe_path_no_symlinks(mk_p, self.allowed_root, "pending_marker")
                with open(mk_p, "rb") as mkf:
                    if mkf.read().decode("utf-8", errors="strict").strip() != mf_digest:
                        raise IntegrityError("H-130: MARKER_MANIFEST_HASH_MISMATCH")

            # P1-03 / P0-04 / P1-07 Branch A: Anchor is ALREADY `APPROVED` -> NEVER publish a new approval sidecar!
            if st == "APPROVED":
                if not os.path.isfile(ap_p):
                    raise IntegrityError("P1-03: APPROVED_ANCHOR_MISSING_APPROVAL_SIDECAR")
                with open(ap_p, encoding="utf-8") as af:
                    existing = strict_json_loads(af.read())
                ap_dig = validate_approval_v0616(
                    existing,
                    mf,
                    mf_digest,
                    self.trust_store,
                    historical_anchor_seq=mf["valid_events_recovered"],
                )
                if ap_dig != anchor_entry["approval_digest"]:
                    raise IntegrityError("H-165: ANCHOR_APPROVAL_DIGEST_MISMATCH")
                # P0-04: Full replay & current anchor commitment + snapshot lineage validation
                if not os.path.isfile(self.persist_path):
                    raise IntegrityError(
                        f"{APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH}: LEDGER_FILE_MISSING"
                    )
                proj, raw_bytes, checkpoint = _replay_segment_file(
                    self.persist_path,
                    self.trust_store,
                    expected_ledger_id=None,
                    allow_reanchored_segment_0=True,
                )
                if checkpoint is not None and checkpoint.ledger_id not in {
                    anchor_entry["ledger_id"],
                    mf["source_ledger_id"],
                }:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH"
                    )
                actual_file_sha256 = sha256_bytes(raw_bytes)
                actual_head = _segment_head_digest(proj, checkpoint)
                actual_event_count = _segment_total_event_count(proj, checkpoint)
                snap_n = anchor_entry["snapshot_event_count"]
                raw_lines = raw_bytes.splitlines(keepends=True)
                if checkpoint is not None:
                    snap_in_seg = snap_n - checkpoint.base_sequence
                    if snap_in_seg < 0 or actual_event_count < snap_n:
                        raise IntegrityError(APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH)
                    prefix_bytes = b"".join(raw_lines[: 1 + snap_in_seg])
                    head_at_snap = (
                        checkpoint.prev_segment_head_digest
                        if snap_in_seg == 0
                        else proj.events[snap_in_seg - 1]["event_digest"]
                    )
                else:
                    prefix_bytes = b"".join(raw_lines[:snap_n])
                    head_at_snap = (
                        ("GENESIS" if snap_n == 0 else proj.events[snap_n - 1]["event_digest"])
                        if actual_event_count >= snap_n
                        else None
                    )
                if (
                    actual_event_count < snap_n
                    or sha256_bytes(prefix_bytes) != mf["recovered_sha256"]
                    or sha256_bytes(prefix_bytes) != anchor_entry["snapshot_recovered_sha256"]
                    or head_at_snap != anchor_entry["snapshot_head_digest"]
                    or head_at_snap != mf["last_valid_event_digest"]
                    or actual_file_sha256 != anchor_entry["current_file_sha256"]
                    or actual_head != anchor_entry["current_head_digest"]
                    or actual_event_count != anchor_entry["current_event_count"]
                ):
                    raise IntegrityError(APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH)
                # P1-07: Validate residual `.approval_op.json` BEFORE unlinking anything
                if os.path.lexists(ap_op_p):
                    assert_safe_path_no_symlinks(ap_op_p, self.allowed_root, "approval_op_journal")
                    try:
                        with open(ap_op_p, encoding="utf-8") as jf:
                            raw_ap_op = strict_json_loads(jf.read())
                    except (IntegrityError, UnicodeDecodeError, OSError) as exc:
                        raise IntegrityError(
                            f"P1-07: APPROVAL_OP_CORRUPT_FAIL_CLOSED ({exc})"
                        ) from exc
                    ap_op_doc = validate_approval_op_v0617(raw_ap_op)
                    if (
                        ap_op_doc["approval_digest"] != ap_dig
                        or ap_op_doc["manifest_sha256"] != mf_digest
                    ):
                        raise IntegrityError("P1-07: RESIDUAL_APPROVAL_OP_BINDING_MISMATCH")
                if os.path.lexists(mk_p):
                    unlink_and_sync(mk_p)
                _maybe_fault(fault_at, "AFTER_MARKER_REMOVED")
                if os.path.lexists(ap_op_p):
                    unlink_and_sync(ap_op_p)
                return {"status": "IDEMPOTENT_RESUME_COMPLETED", "approval_digest": ap_dig}

            # Branch B: Anchor is `PENDING` -> marker MUST exist and recovered file MUST match snapshot
            if not os.path.isfile(mk_p):
                raise IntegrityError("H-157: PENDING_STATE_MISSING_MARKER_SIDECAR")
            if (
                not os.path.isfile(self.persist_path)
                or sha256_file(self.persist_path) != mf["recovered_sha256"]
            ):
                raise IntegrityError("RECOVERED_FILE_SHA256_MISMATCH")
            proj, _, checkpoint = _replay_segment_file(
                self.persist_path,
                self.trust_store,
                expected_ledger_id=None,
                allow_reanchored_segment_0=True,
            )
            if checkpoint is not None and checkpoint.ledger_id not in {
                anchor_entry["ledger_id"],
                mf["source_ledger_id"],
            }:
                raise IntegrityError(
                    f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH"
                )
            if (
                _segment_head_digest(proj, checkpoint) != mf["last_valid_event_digest"]
                or _segment_total_event_count(proj, checkpoint) != mf["valid_events_recovered"]
            ):
                raise IntegrityError("REPLAY_LINEAGE_COUNT_OR_HEAD_MISMATCH")

            # Check if `.recovery_approved.json` was already written before a crash
            if os.path.isfile(ap_p):
                if not os.path.lexists(ap_op_p):
                    raise IntegrityError("H-157: PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL")
                assert_safe_path_no_symlinks(ap_op_p, self.allowed_root, "approval_op_journal")
                with open(ap_p, encoding="utf-8") as af:
                    approval = strict_json_loads(af.read())
                ap_dig = validate_approval_v0616(approval, mf, mf_digest, self.trust_store)
                try:
                    with open(ap_op_p, encoding="utf-8") as jf:
                        raw_jdoc = strict_json_loads(jf.read())
                except (IntegrityError, UnicodeDecodeError, OSError) as exc:
                    raise IntegrityError(f"P1-07: APPROVAL_OP_CORRUPT_FAIL_CLOSED ({exc})") from exc
                jdoc = validate_approval_op_v0617(raw_jdoc)
                if (
                    jdoc["phase"] not in BRANCH_B_RESUMABLE_APPROVAL_PHASES
                    or jdoc["approval_digest"] != ap_dig
                    or jdoc["manifest_sha256"] != mf_digest
                ):
                    raise IntegrityError("H-168: APPROVAL_JOURNAL_DIGEST_CONFLICT")
            else:
                if os.path.lexists(ap_op_p):
                    assert_safe_path_no_symlinks(ap_op_p, self.allowed_root, "approval_op_journal")
                    try:
                        with open(ap_op_p, encoding="utf-8") as jf:
                            raw_jdoc = strict_json_loads(jf.read())
                    except (IntegrityError, UnicodeDecodeError, OSError) as exc:
                        raise IntegrityError(
                            f"P1-07: APPROVAL_OP_CORRUPT_FAIL_CLOSED ({exc})"
                        ) from exc
                    jdoc = validate_approval_op_v0617(raw_jdoc)
                    if jdoc["phase"] != "JOURNAL_RECORDED" or jdoc["manifest_sha256"] != mf_digest:
                        raise IntegrityError("H-168: INVALID_PRE_PUBLISH_APPROVAL_JOURNAL")
                body = {
                    "schema": APPROVAL_SCHEMA,
                    "policy_version": POLICY_VERSION,
                    "authority_scope": AUTHORITY_SCOPE,
                    "trust_store_digest": self.trust_store.trust_store_digest(),
                    "approver_principal_id": approver_signer.principal_id,
                    "approver_role": approver_signer.role,
                    "approved": True,
                    "recovery_op_id": mf["recovery_op_id"],
                    "source_ledger_id": mf["source_ledger_id"],
                    "recovered_ledger_id": mf["recovered_ledger_id"],
                    "manifest_sha256": mf_digest,
                    "original_sha256": mf["original_sha256"],
                    "quarantine_sha256": mf["quarantine_sha256"],
                    "snapshot_recovered_sha256": mf["recovered_sha256"],
                    "snapshot_head_digest": mf["last_valid_event_digest"],
                    "snapshot_event_count": mf["valid_events_recovered"],
                }
                ap_dig = sha256_json(body)
                signed_payload = {**body, "approval_digest": ap_dig}
                sig_hex = approver_signer.sign_obj(APPROVAL_SIGN_DOMAIN, signed_payload)
                approval = {**signed_payload, "signature_ed25519": sig_hex}
                # Self-verify against trust store BEFORE touching disk!
                validate_approval_v0616(approval, mf, mf_digest, self.trust_store)

                # Phase 1: JOURNAL_RECORDED
                write_atomic_replace(
                    ap_op_p,
                    canonical_bytes(
                        {
                            "schema": APPROVAL_OP_SCHEMA,
                            "manifest_sha256": mf_digest,
                            "approval_digest": ap_dig,
                            "phase": "JOURNAL_RECORDED",
                        }
                    ),
                )
                _maybe_fault(fault_at, "AFTER_APPROVAL_JOURNAL")

                # Phase 2: APPROVAL_PUBLISHED
                write_atomic_exclusive_link(ap_p, canonical_bytes(approval))
                write_atomic_replace(
                    ap_op_p,
                    canonical_bytes(
                        {
                            "schema": APPROVAL_OP_SCHEMA,
                            "manifest_sha256": mf_digest,
                            "approval_digest": ap_dig,
                            "phase": "APPROVAL_PUBLISHED",
                        }
                    ),
                )
                _maybe_fault(fault_at, "AFTER_APPROVAL_PUBLISHED")

            # Phase 3: ANCHOR_APPROVED (before unlinking marker so intermediate state stays FailClosed!)
            self.anchor_service.commit_recovery_approval(
                recovered_path=self.persist_path,
                manifest_sha256=mf_digest,
                recovered_sha256=mf["recovered_sha256"],
                recovery_op_id=mf["recovery_op_id"],
                approval_digest=ap_dig,
            )
            write_atomic_replace(
                ap_op_p,
                canonical_bytes(
                    {
                        "schema": APPROVAL_OP_SCHEMA,
                        "manifest_sha256": mf_digest,
                        "approval_digest": ap_dig,
                        "phase": "ANCHOR_APPROVED",
                    }
                ),
            )
            _maybe_fault(fault_at, "AFTER_ANCHOR_APPROVED")

            # Phase 4: MARKER_REMOVED
            if os.path.lexists(mk_p):
                unlink_and_sync(mk_p)
            _maybe_fault(fault_at, "AFTER_MARKER_REMOVED")

            # Phase 5: Clear approval journal
            if os.path.lexists(ap_op_p):
                unlink_and_sync(ap_op_p)
            return approval

    # -----------------------------------------------------------------------
    # Phased Transaction Execution & Crash Reconciliation (H-167, H-168)
    # -----------------------------------------------------------------------

    def reconcile_in_flight_tx(self) -> dict:
        """
        H-168: Reconciles an interrupted `_rotate_segment_unlocked()` (`.rotation_intent.json`)
        or `_run_tx()` (`.tx_intent.json`):
          - If `.rotation_intent.json` exists: rolls back cleanly when `persist_path` is intact
            at pre-rotation state (removing orphan archive if identical), or idempotently commits
            `commit_segment_rotation()` when archive and active segment reflect the signed checkpoint.
          - If `.tx_intent.json` exists: rolls back unappended intent, or advances anchor to new_*.
          - If disk has partial/corrupt bytes matching neither: fails closed for quarantine recovery!
        """
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            self._invalidate_active_segment_cache()
            rot_p = rotation_intent_journal_path(self.persist_path)
            tx_p = tx_intent_journal_path(self.persist_path)
            rot_exists = os.path.lexists(rot_p)
            tx_exists = os.path.lexists(tx_p)

            if rot_exists and tx_exists:
                raise IntegrityError("CONFLICTING_ROTATION_AND_TX_INTENT_JOURNALS")

            if rot_exists:
                assert_safe_path_no_symlinks(rot_p, self.allowed_root, "rotation_intent_journal")
                try:
                    with open(rot_p, encoding="utf-8") as rf:
                        raw_rot = strict_json_loads(rf.read())
                except (IntegrityError, UnicodeDecodeError, OSError) as exc:
                    raise IntegrityError(
                        f"ROTATION_INTENT_CORRUPT_FAIL_CLOSED (CORRUPT_ROTATION_INTENT_JOURNAL): {exc}"
                    ) from exc
                rot_intent = validate_rotation_intent_v0617(raw_rot)

                anchor_entry = self.anchor_service.get_entry(self.persist_path)
                if anchor_entry is None:
                    raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")
                if rot_intent["ledger_id"] != anchor_entry["ledger_id"]:
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: ROTATION_INTENT_LEDGER_ID_MISMATCH"
                    )

                expected_archive_p = assert_safe_path_no_symlinks(
                    archived_segment_path(self.persist_path, rot_intent["prev_segment_id"]),
                    self.allowed_root,
                    "archived_segment_path",
                )
                if os.path.normcase(rot_intent["archive_path"]) != os.path.normcase(
                    expected_archive_p
                ):
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: ROTATION_INTENT_ARCHIVE_PATH_MISMATCH"
                    )

                rot_mf: dict | None = None
                if anchor_entry["status"] in {"CLEAN_VERIFIED", "APPROVED"}:
                    mf_p = manifest_sidecar_path(self.persist_path)
                    if os.path.lexists(mf_p):
                        rot_mf, _ = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)

                try:
                    proj, raw_bytes, checkpoint = _replay_segment_file(
                        self.persist_path,
                        self.trust_store,
                        expected_ledger_id=None
                        if rot_mf is not None
                        else anchor_entry["ledger_id"],
                        allow_reanchored_segment_0=(
                            anchor_entry["status"] in {"CLEAN_VERIFIED", "APPROVED"}
                        ),
                    )
                    if (
                        rot_mf is not None
                        and checkpoint is not None
                        and checkpoint.ledger_id
                        not in {anchor_entry["ledger_id"], rot_mf["source_ledger_id"]}
                    ):
                        raise IntegrityError(
                            f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH"
                        )
                except IntegrityError as exc:
                    raise IntegrityError(
                        f"ROTATION_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY ({exc})"
                    ) from exc

                disk_sha = sha256_bytes(raw_bytes)
                disk_head = _segment_head_digest(proj, checkpoint)
                disk_cnt = _segment_total_event_count(proj, checkpoint)

                # Caso 1: Rollback limpo — segmento ativo e âncora intactos no estado pré-rotação
                if (
                    disk_sha == rot_intent["prev_file_sha256"]
                    and disk_head == rot_intent["prev_head_digest"]
                    and disk_cnt == rot_intent["prev_event_count"]
                    and anchor_entry["current_file_sha256"] == rot_intent["prev_file_sha256"]
                    and anchor_entry["current_head_digest"] == rot_intent["prev_head_digest"]
                    and anchor_entry["current_event_count"] == rot_intent["prev_event_count"]
                ):
                    if os.path.lexists(expected_archive_p):
                        if (
                            not os.path.isfile(expected_archive_p)
                            or sha256_file(expected_archive_p) != rot_intent["prev_file_sha256"]
                        ):
                            raise IntegrityError("ROTATION_ARCHIVE_SHA256_MISMATCH_ON_ROLLBACK")
                        unlink_and_sync(expected_archive_p)
                    unlink_and_sync(rot_p)
                    return {
                        "status": "ROLLED_BACK_ROTATION_INTENT",
                        "head_digest": disk_head,
                        "segment_id": rot_intent["prev_segment_id"],
                    }

                # Caso 2: Commit idempotente — arquivo arquivado e segmento ativo refletem checkpoint assinado
                if (
                    disk_sha == rot_intent["new_file_sha256"]
                    and disk_head == rot_intent["prev_head_digest"]
                    and disk_cnt == rot_intent["prev_event_count"]
                    and checkpoint is not None
                    and checkpoint.to_dict() == rot_intent["checkpoint"]
                    and os.path.isfile(expected_archive_p)
                    and sha256_file(expected_archive_p) == rot_intent["prev_file_sha256"]
                ):
                    self.anchor_service.commit_segment_rotation(
                        ledger_path=self.persist_path,
                        expected_prev_head=rot_intent["prev_head_digest"],
                        expected_prev_count=rot_intent["prev_event_count"],
                        expected_prev_file_sha=rot_intent["prev_file_sha256"],
                        checkpoint=checkpoint,
                        new_file_sha256=disk_sha,
                    )
                    unlink_and_sync(rot_p)
                    return {
                        "status": "COMMITTED_ROTATION_INTENT",
                        "head_digest": disk_head,
                        "segment_id": checkpoint.segment_id,
                    }

                raise IntegrityError("ROTATION_DIVERGENT_STATE_REQUIRES_QUARANTINE_RECOVERY")

            if not tx_exists:
                return {"status": "NO_IN_FLIGHT_TX"}
            assert_safe_path_no_symlinks(tx_p, self.allowed_root, "tx_intent_journal")
            try:
                with open(tx_p, encoding="utf-8") as tf:
                    raw_intent = strict_json_loads(tf.read())
            except (IntegrityError, UnicodeDecodeError, OSError) as exc:
                raise IntegrityError(
                    f"TX_INTENT_CORRUPT_FAIL_CLOSED (CORRUPT_TX_INTENT_JOURNAL): {exc}"
                ) from exc
            intent = validate_tx_intent_v0617(raw_intent)

            anchor_entry = self.anchor_service.get_entry(self.persist_path)
            if anchor_entry is None:
                raise IntegrityError("ANCHOR_ENTRY_MISSING_FOR_LEDGER")

            tx_mf: dict | None = None
            if anchor_entry["status"] in {"CLEAN_VERIFIED", "APPROVED"}:
                mf_p = manifest_sidecar_path(self.persist_path)
                if os.path.lexists(mf_p):
                    tx_mf, _ = self._load_and_check_manifest_against_anchor(mf_p, anchor_entry)

            try:
                proj, raw_bytes, checkpoint = _replay_segment_file(
                    self.persist_path,
                    self.trust_store,
                    expected_ledger_id=None if tx_mf is not None else anchor_entry["ledger_id"],
                    allow_reanchored_segment_0=(
                        anchor_entry["status"] in {"CLEAN_VERIFIED", "APPROVED"}
                    ),
                )
                if (
                    tx_mf is not None
                    and checkpoint is not None
                    and checkpoint.ledger_id
                    not in {anchor_entry["ledger_id"], tx_mf["source_ledger_id"]}
                ):
                    raise IntegrityError(
                        f"{V0617_SEGMENT_CHAIN_MISMATCH}: CHECKPOINT_LEDGER_ID_MISMATCH"
                    )
            except IntegrityError as exc:
                raise IntegrityError(
                    f"TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY ({exc})"
                ) from exc

            disk_sha = sha256_bytes(raw_bytes)
            disk_head = _segment_head_digest(proj, checkpoint)
            disk_cnt = _segment_total_event_count(proj, checkpoint)

            # Case 1 (P1-01): Crash happened BEFORE any bytes were appended to disk — full triple required
            if (
                disk_sha == intent["prev_file_sha256"]
                and disk_head == intent["prev_head_digest"]
                and disk_cnt == intent["prev_event_count"]
                and anchor_entry["current_head_digest"] == intent["prev_head_digest"]
                and anchor_entry["current_event_count"] == intent["prev_event_count"]
                and anchor_entry["current_file_sha256"] == intent["prev_file_sha256"]
            ):
                unlink_and_sync(tx_p)
                return {"status": "ROLLED_BACK_UNAPPENDED_INTENT", "head_digest": disk_head}

            # Case 2 & 3: Exact intended event WAS appended cleanly
            if (
                disk_sha == intent["new_file_sha256"]
                and disk_head == intent["new_head_digest"]
                and disk_cnt == intent["new_event_count"]
            ):
                ev = intent["signed_event"]
                if proj.events[-1]["event_digest"] != ev["event_digest"]:
                    raise IntegrityError("TX_INTENT_EVENT_MISMATCH")
                self.anchor_service.commit_head_advance(
                    ledger_path=self.persist_path,
                    expected_prev_head=intent["prev_head_digest"],
                    expected_prev_count=intent["prev_event_count"],
                    expected_prev_file_sha=intent["prev_file_sha256"],
                    new_event=ev,
                    new_file_sha256=disk_sha,
                )
                unlink_and_sync(tx_p)
                return {"status": "COMMITTED_APPENDED_INTENT", "head_digest": disk_head}

            raise IntegrityError("TX_DIVERGENT_STATE_REQUIRES_QUARANTINE_RECOVERY")

    def _run_tx(
        self,
        build_fn,
        signer: PrincipalSigner,
        fault_at: str | None = None,
    ) -> dict:
        with KernelFileLock(self.lock_path, self.lock_timeout_sec):
            anchor_entry, proj, raw_bytes, current_checkpoint = (
                self._verify_writable_and_replay_unlocked(allow_cache=True)
            )
            active_count = len(proj.events)
            # Teto operacional K1–K24: impõe rotação de segmento antes de exceder
            # `max_events_per_segment`, eliminando replay O(N) / custo acumulado O(N²).
            if active_count >= self.max_events_per_segment:
                if not self.auto_rotate_segments:
                    raise IntegrityError(
                        f"{SEGMENT_EVENT_LIMIT_EXCEEDED} "
                        f"(event_count={active_count} >= max_events_per_segment={self.max_events_per_segment}; "
                        "rotacao_de_segmento_ou_checkpoint_obrigatoria)"
                    )
                current_checkpoint, anchor_entry, proj, raw_bytes = self._rotate_segment_unlocked(
                    anchor_entry, proj, raw_bytes, current_checkpoint, fault_at=fault_at
                )

            prev_head = _segment_head_digest(proj, current_checkpoint)
            prev_count = _segment_total_event_count(proj, current_checkpoint)
            prev_sha = sha256_bytes(raw_bytes)

            ev_core = build_fn(proj)
            ev = sign_and_finalize_event(ev_core, prev_head, signer)

            # Validação semântica antes de gravar qualquer byte em disco; em caso de
            # rejeição, invalida o cache em memória para manter isolamento fail-closed.
            try:
                apply_event_semantic(proj, ev, prev_head, self.trust_store)
            except Exception:
                self._invalidate_active_segment_cache()
                raise

            line_bytes = (canonical_json(ev) + "\n").encode("utf-8")
            new_raw_bytes = raw_bytes + line_bytes
            new_file_sha = sha256_bytes(new_raw_bytes)

            # Phase 1: Record TX intent
            tx_p = tx_intent_journal_path(self.persist_path)
            intent = {
                "schema": TX_INTENT_SCHEMA,
                "prev_head_digest": prev_head,
                "prev_event_count": prev_count,
                "prev_file_sha256": prev_sha,
                "new_head_digest": ev["event_digest"],
                "new_event_count": prev_count + 1,
                "new_file_sha256": new_file_sha,
                "signed_event": ev,
            }
            try:
                write_atomic_exclusive_link(tx_p, canonical_bytes(intent))
                _maybe_fault(fault_at, "AFTER_TX_INTENT")

                # Phase 2: Append to JSONL ledger
                write_append_fsync(
                    self.persist_path,
                    line_bytes,
                    inject_partial_write=(fault_at == "DURING_APPEND_PARTIAL_WRITE"),
                    inject_fsync_error=(fault_at == "DURING_APPEND_FSYNC_ERROR"),
                    allowed_root=self.allowed_root,
                )
                _maybe_fault(fault_at, "AFTER_EVENT_APPENDED")

                # Phase 3: Advance monotonic head commitment in Anchor Authority
                self.anchor_service.commit_head_advance(
                    ledger_path=self.persist_path,
                    expected_prev_head=prev_head,
                    expected_prev_count=prev_count,
                    expected_prev_file_sha=prev_sha,
                    new_event=ev,
                    new_file_sha256=new_file_sha,
                )
                _maybe_fault(fault_at, "AFTER_ANCHOR_HEAD_UPDATED")

                # Phase 4: Clear TX intent
                unlink_and_sync(tx_p)
            except Exception:
                self._invalidate_active_segment_cache()
                raise

            archived_count = 0 if current_checkpoint is None else current_checkpoint.segment_id
            self._update_active_segment_cache(
                proj=proj,
                checkpoint=current_checkpoint,
                file_sha256=new_file_sha,
                head_digest=ev["event_digest"],
                event_count=prev_count + 1,
                archived_count=archived_count,
            )
            return ev

    # -----------------------------------------------------------------------
    # Complete Public Operational API (H-172)
    # -----------------------------------------------------------------------

    def register_evidence(
        self,
        eid: str,
        h_id: str,
        polarity: str,
        raw_content: str,
        signer: PrincipalSigner,
        evidence_namespace: str = "EMPIRICAL_UNVERIFIED",
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(eid, "evidence_id")
        validate_identifier(h_id, "hypothesis_id")
        if not isinstance(raw_content, str):
            raise IntegrityError("RAW_CONTENT_MUST_BE_STR")
        if polarity not in POLARITY_ENUM:
            raise IntegrityError(f"INVALID_POLARITY ({polarity})")
        if evidence_namespace not in NAMESPACE_ENUM:
            raise AdjudicationError(f"UNAUTHORIZED_NAMESPACE ({evidence_namespace})")

        def build(p: ProjectionV0616) -> dict:
            rec = {
                "evidence_id": eid,
                "target_hypothesis_id": h_id,
                "polarity": polarity,
                "content_integrity": "DIGEST_MATCH",
                "qualification_status": "UNQUALIFIED",
                "adjudication_status": "PENDING",
                "superseded_by_evidence_id": None,
                "evidence_namespace": evidence_namespace,
                "content_digest": sha256_bytes(raw_content.encode("utf-8")),
                "raw_content": raw_content,
            }
            rec["state_digest"] = sha256_json(rec)
            return {
                "event_id": event_id or f"evreg-{eid}",
                "event_kind": "EVIDENCE_REGISTERED",
                "evidence_id": eid,
                "hypothesis_id": h_id,
                "evidence_record": rec,
                "state_digest": rec["state_digest"],
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)

    def adjudicate_evidence(
        self,
        event_id: str,
        eid: str,
        qualification_status: str,
        adjudication_status: str,
        signer: PrincipalSigner,
        superseded_by_evidence_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(event_id, "event_id")
        validate_identifier(eid, "evidence_id")

        def build(p: ProjectionV0616) -> dict:
            if eid not in p.evidence:
                raise IntegrityError(f"MISSING_EVIDENCE_REFERENCE ({eid})")
            rec = p.evidence[eid]
            updated = copy.deepcopy(rec)
            updated.pop("state_digest", None)
            updated["qualification_status"] = qualification_status
            updated["adjudication_status"] = adjudication_status
            updated["superseded_by_evidence_id"] = superseded_by_evidence_id
            return {
                "event_id": event_id,
                "event_kind": "EVIDENCE_ADJUDICATED",
                "evidence_id": eid,
                "hypothesis_id": rec["target_hypothesis_id"],
                "previous_state_digest": rec["state_digest"],
                "qualification_status": qualification_status,
                "adjudication_status": adjudication_status,
                "superseded_by_evidence_id": superseded_by_evidence_id,
                "new_state_digest": sha256_json(updated),
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)

    def issue_m4_receipt(
        self,
        receipt_id: str,
        h_id: str,
        signer: PrincipalSigner,
        event_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(receipt_id, "receipt_id")
        validate_identifier(h_id, "hypothesis_id")

        def build(p: ProjectionV0616) -> dict:
            snap = p.ev_snapshot(h_id)
            rc = {
                "receipt_id": receipt_id,
                "hypothesis_id": h_id,
                "state_version_evaluated": p.latest_version.get(h_id, 0),
                "evidence_set_version": snap["evidence_set_version"],
                "evidence_set_digest": snap["evidence_set_digest"],
                "evidence_ids": snap["evidence_ids"],
                "actor_principal_id": signer.principal_id,
                "actor_role": signer.role,
                "policy_version": POLICY_VERSION,
                "all_pass": compute_m4_pass(p.evidence, snap["evidence_ids"]),
            }
            rc["receipt_digest"] = sha256_json(rc)
            return {
                "event_id": event_id or f"m4-{receipt_id}",
                "event_kind": "M4_RECEIPT_RECORDED",
                "receipt_id": receipt_id,
                "hypothesis_id": h_id,
                "receipt": rc,
                "receipt_digest": rc["receipt_digest"],
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)["receipt"]

    def register_dependency(
        self,
        event_id: str,
        depends_on_h: str,
        dependent_h: str,
        signer: PrincipalSigner,
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "DEPENDENCY_REGISTERED",
                "depends_on": depends_on_h,
                "dependent": dependent_h,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def close_dependency(
        self,
        event_id: str,
        depends_on_h: str,
        dependent_h: str,
        signer: PrincipalSigner,
        reason_code: str = "RESOLVED",
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "DEPENDENCY_CLOSED",
                "depends_on": depends_on_h,
                "dependent": dependent_h,
                "reason_code": reason_code,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def open_mandatory_inv(
        self,
        event_id: str,
        investigation_id: str,
        h_id: str,
        signer: PrincipalSigner,
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "MANDATORY_INVESTIGATION_OPENED",
                "investigation_id": investigation_id,
                "hypothesis_id": h_id,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def close_mandatory_inv(
        self,
        event_id: str,
        investigation_id: str,
        h_id: str,
        signer: PrincipalSigner,
        reason_code: str = "CONCLUDED",
    ) -> dict:
        def build(p: ProjectionV0616) -> dict:
            return {
                "event_id": event_id,
                "event_kind": "MANDATORY_INVESTIGATION_CLOSED",
                "investigation_id": investigation_id,
                "hypothesis_id": h_id,
                "reason_code": reason_code,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer)

    def transition(
        self,
        event_id: str,
        h_id: str,
        ttype: str,
        reason_code: str,
        signer: PrincipalSigner,
        receipt_id: str | None = None,
        fault_at: str | None = None,
    ) -> dict:
        validate_identifier(event_id, "event_id")
        validate_identifier(h_id, "hypothesis_id")

        def build(p: ProjectionV0616) -> dict:
            cur_ver = p.latest_version.get(h_id, 0)
            cand_ep = p.ep_counter.get(h_id, 0) + (
                1 if ttype in {"CREATE", "REACTIVATE", "REOPEN"} else 0
            )
            ep_id = f"{h_id}-ep{cand_ep}"
            if ttype == "RESOLVE":
                if receipt_id not in p.receipts:
                    raise IntegrityError("INVALID_OR_STALE_RECEIPT")
                ev_ids = list(p.receipts[receipt_id]["evidence_ids"])
                rc_dig = p.receipts[receipt_id]["receipt_digest"]
            elif ttype == "UPDATE_EVIDENCE":
                ev_ids = p.ev_snapshot(h_id)["evidence_ids"]
                rc_dig = None
            else:
                ev_ids = []
                rc_dig = None
            cur_state = p.versions[(h_id, cur_ver)]["epistemic_status"] if cur_ver > 0 else None
            prev_sd = p.versions[(h_id, cur_ver)]["state_digest"] if cur_ver > 0 else None
            sv = {
                "hypothesis_id": h_id,
                "episode_id": ep_id,
                "state_version": cur_ver + 1,
                "previous_state_digest": prev_sd,
                "epistemic_status": ALLOWED_HYP_TRANSITIONS.get((cur_state, ttype)),
                "evidence_ids": ev_ids,
                "policy_version": POLICY_VERSION,
            }
            sv["state_digest"] = sha256_json(sv)
            return {
                "event_id": event_id,
                "event_kind": "HYPOTHESIS_TRANSITION",
                "hypothesis_id": h_id,
                "episode_id": ep_id,
                "from_state_version": cur_ver,
                "to_state_version": cur_ver + 1,
                "to_state_digest": sv["state_digest"],
                "state_version_record": sv,
                "transition_type": ttype,
                "reason_code": reason_code,
                "receipt_id": receipt_id,
                "receipt_digest": rc_dig,
                "evidence_ids": ev_ids,
                "policy_version": POLICY_VERSION,
            }

        return self._run_tx(build, signer=signer, fault_at=fault_at)

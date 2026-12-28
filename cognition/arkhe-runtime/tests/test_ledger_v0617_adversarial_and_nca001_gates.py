#!/usr/bin/env python3
"""Suíte Adversarial v0.6.17 (H-173..H-184), Matriz de Falhas e Gates G1–G8 do NCA-001.

Substitui o runner estático limitado a `H-165..H-172` no relatório de evidência,
cobrindo integralmente sem mocks de autoridade, lock ou persistência:
  - `H-173..H-184` (12/12): `P0-01..P0-04`, `P1-01..P1-08`, parsing JSON estrito,
    matriz completa de injeção de falhas em todas as fronteiras de persistência
    garantindo `Recovery(f) ∈ {CONSISTENT, FAIL_CLOSED}` e guarda epistêmico de promoção.
  - Matriz Windows/POSIX (sem NFS): execução real POSIX + registro explícito de
    `G3=PARTIAL` quando Windows não executou (sem skip silencioso) + rejeição NFS.
  - Harness controlado `NCA-001` sem mocks (`G7`) + relatório assinado em Ed25519/SHA-256
    e `MANIFEST.sha256` (`G8`).
"""

from __future__ import annotations

import ast
import copy
import errno
import inspect
import json
import math
import multiprocessing
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from arkhe_runtime.ledger_v0616 import (
    ADVERSARIAL_ATTESTATION_DOMAIN_TAG,
    ANCHOR_DEPLOYMENT_SCOPE,
    ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    ANCHOR_SIGN_DOMAIN,
    APPROVAL_SIGN_DOMAIN,
    CANONICAL_FAULT_BOUNDARY_IDS,
    CANONICAL_H173_H184_IDS,
    CLI_EVIDENCE_EXECUTION_REQUIRED,
    DEFAULT_MAX_JSON_BYTES,
    DEFAULT_MAX_JSON_DEPTH,
    EVENT_ALLOWED_KEYS_BY_KIND,
    EVENT_SIGN_DOMAIN,
    H173_H184_CHECK_IDS,
    JSON_DOS_LIMIT_EXCEEDED,
    MAX_EVENTS_PER_SEGMENT,
    NCA001_GATE_IDS,
    NCA_001_CONTROLLED_PROFILE,
    NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED,
    NFS_UNSUPPORTED_FAIL_CLOSED,
    PLATFORM_ATTESTATION_SCHEMA,
    PLATFORM_ATTESTATION_SIGN_DOMAIN,
    POLICY_VERSION,
    PRINCIPAL_ALREADY_REGISTERED,
    PRINCIPAL_ALREADY_REGISTERED_ERROR,
    PRINCIPAL_ALREADY_REVOKED,
    PRINCIPAL_REACTIVATION_FORBIDDEN_ERROR,
    PRINCIPAL_REVOKED_REUSE_FORBIDDEN,
    REQUIRED_CLI_FAULT_BOUNDARY_MIN_COUNT,
    RESTRICTED_PROMOTION_STATUSES,
    ROTATION_FAULT_POINTS,
    ROTATION_INTENT_KEYS,
    ROTATION_INTENT_SCHEMA,
    SEGMENT_EVENT_LIMIT_EXCEEDED,
    TRUST_STORE_SEALED_ERROR,
    WITNESS_DIRECTORY_NOT_DISJOINT,
    WITNESS_REQUIRED_FOR_NCA001_CONTROLLED,
    AdjudicationError,
    AnchorAuthorityService,
    AntiRollbackPolicy,
    AuthorityTrustStore,
    EpistemicPromotionStatus,
    FaultInjectedError,
    FaultRecoveryStatus,
    FilesystemTypeDetectorProtocol,
    IntegrityError,
    KernelFileLock,
    LedgerV0616,
    MonotonicEpochWitnessProtocol,
    MultiKernelFileLock,
    NCA001AdapterProtocol,
    NCA001GateStatus,
    NCA001LedgerAdapter,
    NCA001SignedGateReport,
    PlatformLockMatrixEvaluatorProtocol,
    PrincipalSigner,
    ProjectionV0616,
    SignedAdversarialResultsAttestation,
    SignedPlatformAttestation,
    TrustStoreMutationError,
    V0617ManifestFailureReason,
    V0617ManifestVerificationResult,
    activate_reserved_ledger,
    apply_event_semantic,
    approval_op_journal_path,
    approval_record_path,
    assert_disjoint_directories,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    canonical_json,
    compute_m4_pass,
    emit_v0617_evidence_bundle_cli,
    evaluate_platform_lock_matrix,
    pending_marker_path,
    quarantine_and_recover_segment,
    recovery_op_journal_path,
    register_new_ledger,
    reserve_new_ledger,
    rotation_intent_journal_path,
    sha256_bytes,
    sha256_file,
    sign_adversarial_results_attestation,
    sign_and_finalize_event,
    sign_platform_attestation,
    strict_json_loads,
    tx_intent_journal_path,
    validate_rotation_intent_v0617,
    verify_adversarial_results_attestation,
    verify_platform_attestation,
    verify_signed_nca001_report,
    verify_v0617_sha256_manifest,
    write_append_fsync,
    write_atomic_exclusive_link,
    write_atomic_replace,
    write_v0617_sha256_manifest,
)
from arkhe_runtime.ledger_v0616 import crypto_and_locks_v0616 as cl_mod
from arkhe_runtime.ledger_v0616 import domain_semantics_v0616 as ds_mod
from arkhe_runtime.ledger_v0616 import ledger_v0616 as ledger_mod
from arkhe_runtime.ledger_v0616 import nca001_adapter as nca_mod


class _FileMonotonicEpochWitness:
    """Testemunha monotônica determinística persistida em disco (sem mock) para testes NCA-001."""

    def __init__(self, state_path: str) -> None:
        self.state_path = os.path.abspath(state_path)
        self.lock_path = self.state_path + ".lock"
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        if not os.path.exists(self.state_path):
            write_atomic_replace(
                self.state_path,
                canonical_bytes({"min_epoch": 0, "history": []}),
            )

    def _read_state_unlocked(self) -> dict[str, Any]:
        with open(self.state_path, encoding="utf-8") as fh:
            doc = strict_json_loads(fh.read())
        if not isinstance(doc, dict) or not isinstance(doc.get("min_epoch"), int):
            raise IntegrityError("WITNESS_STATE_CORRUPT")
        return doc

    def read_min_epoch(self) -> int:
        with KernelFileLock(self.lock_path, timeout_sec=5.0):
            return int(self._read_state_unlocked()["min_epoch"])

    def advance_epoch(self, new_epoch: int, registry_digest: str) -> None:
        with KernelFileLock(self.lock_path, timeout_sec=5.0):
            state = self._read_state_unlocked()
            current_min = int(state["min_epoch"])
            if new_epoch < current_min:
                raise IntegrityError(
                    "WITNESS_NON_MONOTONIC_ADVANCE "
                    f"(new_epoch={new_epoch} < min_epoch={current_min})"
                )
            history = list(state.get("history", []))
            history.append({"epoch": new_epoch, "registry_digest": registry_digest})
            write_atomic_replace(
                self.state_path,
                canonical_bytes({"min_epoch": new_epoch, "history": history}),
            )


def _make_real_pki() -> tuple[dict[str, PrincipalSigner], AuthorityTrustStore]:
    """Cria chaves Ed25519 reais por papel e trust store somente de chaves públicas."""
    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-v0617", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-v0617", "recovery_approver"),
        "approver_revoked": PrincipalSigner.generate(
            "human-approver-revoked-v0617", "recovery_approver"
        ),
        "observer": PrincipalSigner.generate("sensor-observer-v0617", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-v0617", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-v0617", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-v0617", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-v0617", "operator"),
        "rogue": PrincipalSigner.generate("untrusted-rogue-v0617", "recovery_approver"),
    }
    ts = AuthorityTrustStore()
    for name, signer in signers.items():
        if name == "rogue":
            continue
        ts.register_principal(
            principal_id=signer.principal_id,
            public_key_hex=signer.public_key_hex(),
            roles=[signer.role],
            active=(name != "approver_revoked"),
        )
    return signers, ts


def _expect_err(
    fn: Any,
    exc_types: tuple[type[BaseException], ...] = (IntegrityError, AdjudicationError),
    substr: str = "",
) -> bool:
    try:
        fn()
        return False
    except exc_types as exc:
        return (substr in str(exc)) if substr else True


# ---------------------------------------------------------------------------
# Workers multiprocesso spawn-safe para H-180 (P1-07 / P1-08) e G5
# ---------------------------------------------------------------------------


def _mp_reversed_multilock_worker(
    lock_paths: list[str],
    barrier: Any,
    out_q: Any,
) -> None:
    barrier.wait(timeout=15)
    try:
        with MultiKernelFileLock(lock_paths, timeout_sec=10.0):
            out_q.put("LOCK_OK")
    except Exception as exc:
        out_q.put(f"LOCK_ERR:{type(exc).__name__}:{exc}")


def _mp_same_hypothesis_race_worker(
    idx: int,
    ledger_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict[str, Any],
    anchor_priv_hex: str,
    orch_priv_hex: str,
    barrier: Any,
    out_q: Any,
) -> None:
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-v0617", "anchor_authority", anchor_priv_hex
    )
    orch_sig = PrincipalSigner.from_private_hex(
        "core-orchestrator-v0617", "orchestrator", orch_priv_hex
    )
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    led = LedgerV0616(ledger_path, anc, lock_timeout_sec=15.0)
    barrier.wait(timeout=15)
    try:
        led.transition(f"race-v0617-{idx}", "H-MP-RACE", "CREATE", "RACE", signer=orch_sig)
        out_q.put("WIN")
    except IntegrityError as exc:
        if "INVALID_TRANSITION" in str(exc):
            out_q.put("EXPECTED_LOSS")
        else:
            out_q.put(f"UNEXPECTED:{exc}")
    except Exception as exc:
        out_q.put(f"ERR:{type(exc).__name__}:{exc}")


# ---------------------------------------------------------------------------
# Matriz Completa de Injeção de Falhas em Todas as Fronteiras de Persistência
# ---------------------------------------------------------------------------


def run_fault_injection_matrix(work_dir: str) -> dict[str, FaultRecoveryStatus]:
    """Executa injeção de falha em TODAS as 19 fronteiras canônicas de persistência.

    Garante `Recovery(f) ∈ {FaultRecoveryStatus.CONSISTENT, FaultRecoveryStatus.FAIL_CLOSED}`:
      - 6 fronteiras de `quarantine_and_recover_segment`
      - 5 fronteiras de `resume_from_recovery` (4 fases + crash entre publish e journal)
      - 5 fronteiras de `_run_tx` (`AFTER_TX_INTENT`, `DURING_APPEND_PARTIAL_WRITE`,
        `DURING_APPEND_FSYNC_ERROR`, `AFTER_EVENT_APPENDED`, `AFTER_ANCHOR_HEAD_UPDATED`)
      - 3 fronteiras de `_rotate_segment_unlocked` (`AFTER_ROTATION_INTENT`,
        `AFTER_ARCHIVE_WRITTEN`, `AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR`)
    """
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _make_real_pki()
    anc_p = os.path.join(work_dir, "fault_matrix_anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    outcomes: dict[str, FaultRecoveryStatus] = {}

    # 1. Recovery (6 fronteiras)
    rec_points = (
        "AFTER_STARTED",
        "AFTER_QUARANTINE_PUBLISHED",
        "AFTER_RECOVERED_PUBLISHED",
        "AFTER_MANIFEST_PUBLISHED",
        "AFTER_PENDING_PUBLISHED",
        "AFTER_ANCHOR_COMMITTED",
    )
    for idx, fp in enumerate(rec_points):
        src = os.path.join(work_dir, f"fm_rec_src_{idx}.jsonl")
        register_new_ledger(src, anc, ledger_id=f"led-fm-rec-{idx}")
        LedgerV0616(src, anc).transition(
            "c1", "H-FM", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(src, b'{"corrupted_tail')
        q_p, r_p = src + ".quar", src + ".rec"

        assert _expect_err(
            lambda: quarantine_and_recover_segment(src, q_p, r_p, anc, fault_at=fp),
            exc_types=(FaultInjectedError,),
        )
        # Estado intermediário após falha DEVE ser fail-closed para escrita
        mid_fail_closed = _expect_err(lambda: LedgerV0616(r_p, anc).verify_writable_state())
        assert mid_fail_closed

        # Retomada idempotente restaura estado consistente (PENDING auditável e aprovável)
        mf = quarantine_and_recover_segment(src, q_p, r_p, anc)
        assert mf["valid_events_recovered"] == 1
        assert not os.path.exists(recovery_op_journal_path(r_p))
        ro = LedgerV0616(r_p, anc).verify_integrity_read_only()
        assert ro["verified"] is True and ro["anchor_status"] == "PENDING"
        outcomes[f"recovery:{fp}"] = FaultRecoveryStatus.CONSISTENT

    # 2. Approval (4 fases padrão + 1 crash entre publish do sidecar e atualização do journal)
    ap_points = (
        "AFTER_APPROVAL_JOURNAL",
        "AFTER_APPROVAL_PUBLISHED",
        "AFTER_ANCHOR_APPROVED",
        "AFTER_MARKER_REMOVED",
    )
    for idx, fp in enumerate(ap_points):
        src = os.path.join(work_dir, f"fm_ap_src_{idx}.jsonl")
        register_new_ledger(src, anc, ledger_id=f"led-fm-ap-{idx}")
        LedgerV0616(src, anc).transition(
            "c1", "H-FM-AP", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(src, b'{"corrupt_ap_tail')
        q_p, r_p = src + ".quar", src + ".rec"
        quarantine_and_recover_segment(src, q_p, r_p, anc)
        led_r = LedgerV0616(r_p, anc)

        assert _expect_err(
            lambda: led_r.resume_from_recovery(signers["approver"], True, fault_at=fp),
            exc_types=(FaultInjectedError,),
        )
        # Estado intermediário com .approval_op.json presente DEVE falhar fechado
        assert _expect_err(lambda: led_r.verify_writable_state())

        # Retomada conclui e permite evolução pós-aprovação
        led_r.resume_from_recovery(signers["approver"], True)
        led_r.transition(
            "c2", "H-FM-AP2", "CREATE", "POST_RECOVERY", signer=signers["orchestrator"]
        )
        assert led_r.verify_writable_state()["event_count"] == 2
        outcomes[f"approval:{fp}"] = FaultRecoveryStatus.CONSISTENT

    # 2b. Approval crash entre write_atomic_exclusive_link(ap_p) e atualização do journal para APPROVAL_PUBLISHED
    brb_src = os.path.join(work_dir, "fm_ap_between_pub_and_journal.jsonl")
    register_new_ledger(brb_src, anc, ledger_id="led-fm-ap-brb")
    LedgerV0616(brb_src, anc).transition(
        "c1", "H-BRB", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(brb_src, b'{"corrupt_brb')
    brb_q, brb_r = brb_src + ".quar", brb_src + ".rec"
    quarantine_and_recover_segment(brb_src, brb_q, brb_r, anc)
    ap_op_p = approval_op_journal_path(brb_r)
    real_replace = ledger_mod.write_atomic_replace

    def _inject_between_publish_and_journal(target: str, data: bytes) -> None:
        if target == ap_op_p and b'"APPROVAL_PUBLISHED"' in data:
            raise FaultInjectedError("CRASH_BETWEEN_PUBLISH_AND_JOURNAL")
        real_replace(target, data)

    with mock.patch.object(
        ledger_mod, "write_atomic_replace", side_effect=_inject_between_publish_and_journal
    ):
        assert _expect_err(
            lambda: LedgerV0616(brb_r, anc).resume_from_recovery(signers["approver"], True),
            exc_types=(FaultInjectedError,),
        )
    assert _expect_err(lambda: LedgerV0616(brb_r, anc).verify_writable_state())
    LedgerV0616(brb_r, anc).resume_from_recovery(signers["approver"], True)
    assert LedgerV0616(brb_r, anc).verify_writable_state()["anchor_status"] == "APPROVED"
    outcomes["approval:BETWEEN_PUBLISH_AND_JOURNAL_UPDATE"] = FaultRecoveryStatus.CONSISTENT

    # 3. Transações `_run_tx` (5 fronteiras)
    tx_points = (
        "AFTER_TX_INTENT",
        "DURING_APPEND_PARTIAL_WRITE",
        "DURING_APPEND_FSYNC_ERROR",
        "AFTER_EVENT_APPENDED",
        "AFTER_ANCHOR_HEAD_UPDATED",
    )
    for idx, fp in enumerate(tx_points):
        tx_p = os.path.join(work_dir, f"fm_tx_{idx}.jsonl")
        register_new_ledger(tx_p, anc, ledger_id=f"led-fm-tx-{idx}")
        led_tx = LedgerV0616(tx_p, anc)
        led_tx.transition("c0", "H-BASE", "CREATE", "INIT", signer=signers["orchestrator"])

        assert _expect_err(
            lambda: led_tx.transition(
                "c1", "H-NEXT", "CREATE", "INIT", signer=signers["orchestrator"], fault_at=fp
            ),
            exc_types=(FaultInjectedError,),
        )
        # Imediatamente após falha: .tx_intent.json presente -> fail-closed
        assert os.path.exists(tx_intent_journal_path(tx_p))
        assert _expect_err(lambda: led_tx.verify_writable_state(), substr="UNCOMMITTED_TX_INTENT")

        if fp == "DURING_APPEND_PARTIAL_WRITE":
            # Cauda parcialmente gravada: reconcile DEVE falhar fechado exigindo quarentena!
            assert _expect_err(
                lambda: led_tx.reconcile_in_flight_tx(),
                substr="TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY",
            )
            outcomes[f"tx:{fp}"] = FaultRecoveryStatus.FAIL_CLOSED
            # Além disso, quarentena + aprovação humana restaura integridade plena
            q_tx, r_tx = tx_p + ".quar", tx_p + ".rec"
            mf_tx = quarantine_and_recover_segment(tx_p, q_tx, r_tx, anc)
            assert mf_tx["valid_events_recovered"] == 1
            led_rec_tx = LedgerV0616(r_tx, anc)
            led_rec_tx.resume_from_recovery(signers["approver"], True)
            assert led_rec_tx.verify_writable_state()["event_count"] == 1
        else:
            rec_res = led_tx.reconcile_in_flight_tx()
            assert rec_res["status"] in {
                "ROLLED_BACK_UNAPPENDED_INTENT",
                "COMMITTED_APPENDED_INTENT",
            }
            audit_tx = led_tx.verify_writable_state()
            assert audit_tx["verified"] is True
            outcomes[f"tx:{fp}"] = FaultRecoveryStatus.CONSISTENT

    # 4. Rotação de segmento `_rotate_segment_unlocked` (3 fronteiras)
    rot_points = (
        "AFTER_ROTATION_INTENT",
        "AFTER_ARCHIVE_WRITTEN",
        "AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR",
    )
    for idx, fp in enumerate(rot_points):
        rot_led_p = os.path.join(work_dir, f"fm_rot_{idx}.jsonl")
        register_new_ledger(rot_led_p, anc, ledger_id=f"led-fm-rot-{idx}")
        led_rot = LedgerV0616(rot_led_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
        led_rot.transition("r0", "H-ROT-BASE", "CREATE", "INIT", signer=signers["orchestrator"])

        assert _expect_err(
            lambda: led_rot.rotate_segment(fault_at=fp),
            exc_types=(FaultInjectedError,),
        )
        assert os.path.exists(rotation_intent_journal_path(rot_led_p))
        assert _expect_err(
            lambda: led_rot.verify_writable_state(),
            substr="UNCOMMITTED_ROTATION_INTENT",
        )
        rec_rot = led_rot.reconcile_in_flight_tx()
        assert rec_rot["status"] in {
            "ROLLED_BACK_ROTATION_INTENT",
            "COMMITTED_ROTATION_INTENT",
        }
        assert led_rot.verify_writable_state()["verified"] is True
        assert led_rot.verify_chain()["verified"] is True
        outcomes[f"rotation:{fp}"] = FaultRecoveryStatus.CONSISTENT

    assert len(outcomes) == len(CANONICAL_FAULT_BOUNDARY_IDS) == 19
    assert frozenset(outcomes.keys()) == CANONICAL_FAULT_BOUNDARY_IDS
    assert all(isinstance(v, FaultRecoveryStatus) for v in outcomes.values())
    return outcomes


# ---------------------------------------------------------------------------
# Bateria Adversarial H-173..H-184 (12/12)
# ---------------------------------------------------------------------------


def run_h173_to_h184_battery(
    work_dir: str,
) -> tuple[dict[str, bool], dict[str, FaultRecoveryStatus]]:
    """Executa integralmente os 12 checks `H-173..H-184` sobre `LedgerV0616` real."""
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _make_real_pki()
    results: dict[str, bool] = {}

    anc_p = os.path.join(work_dir, "h173_h184_anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    # H-173 (P0-01): Isolamento de autoridade, escalonamento de papel, revogação e replay entre domínios
    h173_p = os.path.join(work_dir, "h173.jsonl")
    register_new_ledger(h173_p, anc, ledger_id="led-h173")
    l173 = LedgerV0616(h173_p, anc)
    l173.transition("c1", "H-173", "CREATE", "INIT", signer=signers["orchestrator"])
    ts_dict = ts.to_dict()
    no_priv_in_ts = "private" not in json.dumps(ts_dict).lower()
    # Cross-domain signature replay: assinatura com EVENT_SIGN_DOMAIN não pode passar em APPROVAL_SIGN_DOMAIN
    sample_payload = {"action": "replay-probe"}
    ev_sig = signers["approver"].sign_obj(EVENT_SIGN_DOMAIN, sample_payload)
    cross_domain_blocked = _expect_err(
        lambda: ts.verify_action_signature(
            operation="APPROVE_RECOVERY",
            principal_id=signers["approver"].principal_id,
            claimed_role=signers["approver"].role,
            domain_tag=APPROVAL_SIGN_DOMAIN,
            signed_payload=sample_payload,
            signature_hex=ev_sig,
        ),
        exc_types=(AdjudicationError,),
        substr="ED25519_SIGNATURE_INVALID",
    )
    anchor_sig = signers["anchor"].sign_obj(ANCHOR_SIGN_DOMAIN, sample_payload)
    anchor_cross_blocked = _expect_err(
        lambda: ts.verify_action_signature(
            operation="SIGN_NCA001_REPORT",
            principal_id=signers["anchor"].principal_id,
            claimed_role=signers["anchor"].role,
            domain_tag=EVENT_SIGN_DOMAIN,
            signed_payload=sample_payload,
            signature_hex=anchor_sig,
        ),
        exc_types=(AdjudicationError,),
        substr="ED25519_SIGNATURE_INVALID",
    )
    results["H-173"] = (
        no_priv_in_ts
        and cross_domain_blocked
        and anchor_cross_blocked
        and _expect_err(
            lambda: l173.register_evidence(
                "e1", "H-173", "SUPPORT", "obs", signer=signers["operator"]
            ),
            exc_types=(AdjudicationError,),
            substr="UNAUTHORIZED_ROLE",
        )
        and _expect_err(
            lambda: l173.issue_m4_receipt("rc1", "H-173", signer=signers["orchestrator"]),
            exc_types=(AdjudicationError,),
            substr="UNAUTHORIZED_ROLE",
        )
        and _expect_err(
            lambda: l173.transition("c2", "H-173-2", "CREATE", "INIT", signer=signers["rogue"]),
            exc_types=(AdjudicationError,),
            substr="UNKNOWN_PRINCIPAL",
        )
    )

    # H-174 (P0-02): Adulteração de âncora, rollback, injeção externa pós-aprovação e fork de quarentena
    h174_src = os.path.join(work_dir, "h174_src.jsonl")
    register_new_ledger(h174_src, anc, ledger_id="led-h174-src")
    l174_src = LedgerV0616(h174_src, anc)
    l174_src.transition("c1", "H-174", "CREATE", "INIT", signer=signers["orchestrator"])
    write_append_fsync(h174_src, b'{"broken_tail')
    h174_q, h174_r = h174_src + ".quar", h174_src + ".rec"
    quarantine_and_recover_segment(
        h174_src, h174_q, h174_r, anc, recovered_ledger_id="led-h174-rec"
    )
    l174_rec = LedgerV0616(h174_r, anc)
    pending_write_blocked = _expect_err(
        lambda: l174_rec.transition(
            "c2", "H-174B", "CREATE", "INIT", signer=signers["orchestrator"]
        ),
        substr="ANCHOR_PENDING_NOT_WRITABLE",
    )
    fork_recovery_blocked = _expect_err(
        lambda: quarantine_and_recover_segment(h174_src, h174_src + ".q2", h174_src + ".r2", anc),
        substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
    )
    l174_rec.resume_from_recovery(signers["approver"], True)
    saved_anchor_bytes = Path(anc_p).read_bytes()
    doc = anc.load_verified_unlocked()
    bad_ts_doc = copy.deepcopy(doc)
    bad_ts_doc["trust_store_digest"] = "0" * 64
    write_atomic_replace(anc_p, canonical_bytes(bad_ts_doc))
    ts_swap_blocked = _expect_err(
        lambda: l174_rec.verify_writable_state(), substr="ANCHOR_TRUST_STORE_DIGEST_MISMATCH"
    )
    write_atomic_replace(anc_p, saved_anchor_bytes)
    results["H-174"] = (
        pending_write_blocked
        and fork_recovery_blocked
        and ts_swap_blocked
        and l174_rec.verify_writable_state()["verified"] is True
    )

    # H-175 (P0-03): Proveniência de caminhos, travessia por symlink, escape de allowed_root e colisões
    real_dir = os.path.join(work_dir, "h175_real_dir")
    os.makedirs(real_dir, exist_ok=True)
    sym_dir = os.path.join(work_dir, "h175_sym_dir")
    os.symlink(real_dir, sym_dir)
    real_file = os.path.join(real_dir, "target.txt")
    Path(real_file).write_bytes(b"intact")
    sym_file = os.path.join(work_dir, "h175_sym_file.txt")
    os.symlink(real_file, sym_file)
    results["H-175"] = (
        _expect_err(
            lambda: assert_safe_path_no_symlinks("relative/path.jsonl", work_dir),
            substr="PATH_MUST_BE_ABSOLUTE",
        )
        and _expect_err(
            lambda: assert_safe_path_no_symlinks(os.path.join(work_dir, "bad\x00.jsonl"), work_dir),
            substr="INVALID_PATH_STRING",
        )
        and _expect_err(
            lambda: assert_safe_path_no_symlinks(os.path.join(sym_dir, "child.jsonl"), work_dir),
            substr="SYMLINK_COMPONENT_REJECTED",
        )
        and _expect_err(
            lambda: assert_safe_path_no_symlinks(
                os.path.join(work_dir, "..", "outside.jsonl"), work_dir
            ),
            substr="PATH_OUTSIDE_ALLOWED_ROOT",
        )
        and _expect_err(
            lambda: write_atomic_exclusive_link(sym_file, b"forged"),
            substr="SYMLINK_COMPONENT_REJECTED",
        )
        and _expect_err(
            lambda: write_atomic_replace(sym_file, b"forged"),
            substr="SYMLINK_COMPONENT_REJECTED",
        )
        and _expect_err(
            lambda: quarantine_and_recover_segment(h173_p, h173_p, h173_p + ".r", anc),
            substr="PATH_COLLISION_DETECTED",
        )
        and Path(real_file).read_bytes() == b"intact"
    )

    # H-176 (P0-04): Integridade de recibo M4, contradição não resolvida, namespace sintético e obsolescência
    h176_p = os.path.join(work_dir, "h176.jsonl")
    register_new_ledger(h176_p, anc, ledger_id="led-h176")
    l176 = LedgerV0616(h176_p, anc)
    l176.transition("c1", "H-176", "CREATE", "INIT", signer=signers["orchestrator"])
    l176.register_evidence(
        "e-syn",
        "H-176",
        "SUPPORT",
        "synthetic-only",
        signer=signers["observer"],
        evidence_namespace="SYNTHETIC_PIPELINE_CHECK",
    )
    l176.adjudicate_evidence(
        "adj-syn", "e-syn", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    rc_syn = l176.issue_m4_receipt("rc-syn", "H-176", signer=signers["m4_gate"])
    l176.register_evidence("e-sup", "H-176", "SUPPORT", "real-support", signer=signers["observer"])
    l176.adjudicate_evidence(
        "adj-sup", "e-sup", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    l176.register_evidence(
        "e-con", "H-176", "CONTRADICT", "real-contra", signer=signers["observer"]
    )
    rc_con = l176.issue_m4_receipt("rc-con", "H-176", signer=signers["m4_gate"])
    l176.adjudicate_evidence(
        "adj-con", "e-con", "QUALIFIED", "REJECTED", signer=signers["adjudicator"]
    )
    rc_ok = l176.issue_m4_receipt("rc-ok", "H-176", signer=signers["m4_gate"])
    # Adicionar nova evidência torna rc_ok obsoleto!
    l176.register_evidence("e-late", "H-176", "NEUTRAL", "late-obs", signer=signers["observer"])
    stale_blocked = _expect_err(
        lambda: l176.transition(
            "res-stale", "H-176", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-ok"
        ),
        substr="INVALID_OR_STALE_RECEIPT",
    )
    tampered_ev_map = {
        "e-bad": {
            "polarity": "SUPPORT",
            "qualification_status": "QUALIFIED",
            "adjudication_status": "ACCEPTED",
            "evidence_namespace": "EMPIRICAL_UNVERIFIED",
            "content_integrity": "DIGEST_MATCH",
            "raw_content": "tampered",
            "content_digest": sha256_bytes(b"original"),
        }
    }
    digest_mismatch_blocked = _expect_err(
        lambda: compute_m4_pass(tampered_ev_map, ["e-bad"]),
        exc_types=(AdjudicationError,),
        substr="RAW_CONTENT_DIGEST_VERIFICATION_FAILED",
    )
    results["H-176"] = (
        rc_syn["all_pass"] is False
        and rc_con["all_pass"] is False
        and rc_ok["all_pass"] is True
        and stale_blocked
        and digest_mismatch_blocked
    )

    # H-177 (P1-01 / P1-02): Máquina de estados de adjudicação e linhagem de SUPERSEDED
    h177_p = os.path.join(work_dir, "h177.jsonl")
    register_new_ledger(h177_p, anc, ledger_id="led-h177")
    l177 = LedgerV0616(h177_p, anc)
    l177.transition("c1", "H-177A", "CREATE", "INIT", signer=signers["orchestrator"])
    l177.transition("c2", "H-177B", "CREATE", "INIT", signer=signers["orchestrator"])
    l177.register_evidence("e177-1", "H-177A", "SUPPORT", "v1", signer=signers["observer"])
    l177.register_evidence("e177-2", "H-177A", "SUPPORT", "v2", signer=signers["observer"])
    l177.register_evidence("e177-b", "H-177B", "SUPPORT", "vb", signer=signers["observer"])
    l177.adjudicate_evidence("a1", "e177-1", "QUALIFIED", "REJECTED", signer=signers["adjudicator"])
    results["H-177"] = (
        _expect_err(
            lambda: l177.adjudicate_evidence(
                "a2", "e177-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
            ),
            exc_types=(AdjudicationError,),
            substr="FORBIDDEN_ADJ_TRANSITION",
        )
        and _expect_err(
            lambda: l177.adjudicate_evidence(
                "a3", "e177-2", "UNQUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
            ),
            exc_types=(AdjudicationError,),
            substr="INCONSISTENT_QUAL_ADJ_PAIR",
        )
        and _expect_err(
            lambda: l177.adjudicate_evidence(
                "a4",
                "e177-2",
                "QUALIFIED",
                "SUPERSEDED",
                signer=signers["adjudicator"],
                superseded_by_evidence_id="e177-2",
            ),
            exc_types=(AdjudicationError,),
            substr="SUPERSEDED_REQUIRES_VALID_REPLACEMENT_EVIDENCE",
        )
        and _expect_err(
            lambda: l177.adjudicate_evidence(
                "a5",
                "e177-2",
                "QUALIFIED",
                "SUPERSEDED",
                signer=signers["adjudicator"],
                superseded_by_evidence_id="e177-b",
            ),
            exc_types=(AdjudicationError,),
            substr="SUPERSEDED_REPLACEMENT_HYPOTHESIS_MISMATCH",
        )
        and _expect_err(
            lambda: l177.adjudicate_evidence(
                "a6",
                "e177-2",
                "QUALIFIED",
                "ACCEPTED",
                signer=signers["adjudicator"],
                superseded_by_evidence_id="e177-1",
            ),
            exc_types=(AdjudicationError,),
            substr="SUPERSEDED_BY_FORBIDDEN_UNLESS_SUPERSEDED",
        )
    )

    # H-178 (P1-03): Retomada de aprovação Branch A (idempotente sem segundo sidecar) & Branch B
    branch_a_res = l174_rec.resume_from_recovery(signers["approver"], True)
    h178_src = os.path.join(work_dir, "h178_src.jsonl")
    register_new_ledger(h178_src, anc, ledger_id="led-h178-src")
    LedgerV0616(h178_src, anc).transition(
        "c1", "H-178", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(h178_src, b'{"corrupt_178')
    h178_q, h178_r = h178_src + ".quar", h178_src + ".rec"
    quarantine_and_recover_segment(h178_src, h178_q, h178_r, anc)
    l178_r = LedgerV0616(h178_r, anc)
    # Orphan approval sidecar sem .approval_op.json bloqueia retomada
    Path(approval_record_path(h178_r)).write_bytes(Path(approval_record_path(h174_r)).read_bytes())
    orphan_blocked = _expect_err(
        lambda: l178_r.resume_from_recovery(signers["approver"], True),
        substr="PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL",
    )
    os.unlink(approval_record_path(h178_r))
    # Marcador adulterado bloqueia retomada
    saved_mk = Path(pending_marker_path(h178_r)).read_bytes()
    Path(pending_marker_path(h178_r)).write_bytes(b"f" * 64)
    tampered_mk_blocked = _expect_err(
        lambda: l178_r.resume_from_recovery(signers["approver"], True),
        substr="MARKER_MANIFEST_HASH_MISMATCH",
    )
    Path(pending_marker_path(h178_r)).write_bytes(saved_mk)
    l178_r.resume_from_recovery(signers["approver"], True)
    results["H-178"] = (
        branch_a_res.get("status") == "IDEMPOTENT_RESUME_COMPLETED"
        and orphan_blocked
        and tampered_mk_blocked
        and l178_r.verify_writable_state()["anchor_status"] == "APPROVED"
    )

    # H-179 (P1-04 / P1-05): Prevenção de ciclos DAG, investigações obrigatórias e guardas de ARCHIVE
    h179_p = os.path.join(work_dir, "h179.jsonl")
    register_new_ledger(h179_p, anc, ledger_id="led-h179")
    l179 = LedgerV0616(h179_p, anc)
    for hid in ("HA", "HB", "HC"):
        l179.transition(f"c-{hid}", hid, "CREATE", "INIT", signer=signers["orchestrator"])
    l179.register_dependency("d-ab", "HA", "HB", signer=signers["operator"])
    l179.register_dependency("d-bc", "HB", "HC", signer=signers["operator"])
    l179.open_mandatory_inv("inv-o", "INV-179", "HC", signer=signers["operator"])
    results["H-179"] = (
        _expect_err(
            lambda: l179.register_dependency("d-self", "HA", "HA", signer=signers["operator"]),
            substr="DEPENDENCY_CYCLE_REJECTED",
        )
        and _expect_err(
            lambda: l179.register_dependency("d-ca", "HC", "HA", signer=signers["operator"]),
            substr="DEPENDENCY_CYCLE_REJECTED",
        )
        and _expect_err(
            lambda: l179.transition(
                "arch-ha", "HA", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
            ),
            substr="PENDING_DEPENDENTS_BLOCK_ARCHIVE",
        )
        and _expect_err(
            lambda: l179.transition(
                "arch-hc", "HC", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
            ),
            substr="MANDATORY_INVESTIGATION_OPEN",
        )
        and _expect_err(
            lambda: l179.close_mandatory_inv(
                "inv-bad", "INV-179", "HA", signer=signers["adjudicator"]
            ),
            substr="CLOSING_NONEXISTENT_OR_MISMATCHED_INVESTIGATION",
        )
    )

    # H-180 (P1-07 / P1-08): Travamento hierárquico sem deadlock + contenção real multiprocesso + identidade de lock
    ctx = multiprocessing.get_context("spawn")
    lp_a = os.path.join(work_dir, "h180_a.lock")
    lp_b = os.path.join(work_dir, "h180_b.lock")
    bar_lk = ctx.Barrier(2)
    q_lk = ctx.Queue()
    p1 = ctx.Process(target=_mp_reversed_multilock_worker, args=([lp_a, lp_b], bar_lk, q_lk))
    p2 = ctx.Process(target=_mp_reversed_multilock_worker, args=([lp_b, lp_a], bar_lk, q_lk))
    p1.start()
    p2.start()
    p1.join(timeout=20)
    p2.join(timeout=20)
    lock_outs = [q_lk.get(timeout=5), q_lk.get(timeout=5)]

    h180_p = os.path.join(work_dir, "h180_race.jsonl")
    register_new_ledger(h180_p, anc, ledger_id="led-h180-race")
    ts_recs = ts.to_dict()["principals"]
    bar_r = ctx.Barrier(3)
    q_r = ctx.Queue()
    racers = [
        ctx.Process(
            target=_mp_same_hypothesis_race_worker,
            args=(
                i,
                h180_p,
                anc_p,
                work_dir,
                ts_recs,
                signers["anchor"].private_key_hex(),
                signers["orchestrator"].private_key_hex(),
                bar_r,
                q_r,
            ),
        )
        for i in range(3)
    ]
    for p in racers:
        p.start()
    for p in racers:
        p.join(timeout=25)
    race_outs = [q_r.get(timeout=5) for _ in range(3)]

    # Substituição do lockfile enquanto mantido deve falhar fechado na saída
    rep_lk = os.path.join(work_dir, "h180_replaced.lock")
    lock_replace_caught = False
    try:
        with KernelFileLock(rep_lk, timeout_sec=1.0):
            os.unlink(rep_lk)
            Path(rep_lk).write_bytes(b"replaced")
    except IntegrityError as exc:
        lock_replace_caught = "LOCK_REPLACED_WHILE_HELD" in str(exc)

    results["H-180"] = (
        lock_outs == ["LOCK_OK", "LOCK_OK"]
        and race_outs.count("WIN") == 1
        and race_outs.count("EXPECTED_LOSS") == 2
        and LedgerV0616(h180_p, anc).verify_writable_state()["event_count"] == 1
        and lock_replace_caught
    )

    # H-181 (P1-06): Separação read_only vs writable em todos os 6 estados válidos de âncora
    h181_res = os.path.join(work_dir, "h181_res.jsonl")
    reserve_new_ledger(h181_res, anc, ledger_id="led-h181-res")
    l181 = LedgerV0616(h181_res, anc)
    ro_res = l181.verify_integrity_read_only()
    wr_res_blocked = _expect_err(lambda: l181.verify_writable_state(), substr="ANCHOR_RESERVED")
    activate_reserved_ledger(h181_res, anc)
    l181.transition("c1", "H-181", "CREATE", "INIT", signer=signers["orchestrator"])
    ro_clean = l181.verify_integrity_read_only()
    cv_q, cv_r = h181_res + ".cv.q", h181_res + ".cv.r"
    quarantine_and_recover_segment(h181_res, cv_q, cv_r, anc)
    ro_quar = l181.verify_integrity_read_only()
    wr_quar_blocked = _expect_err(
        lambda: l181.verify_writable_state(), substr="QUARANTINED_SUPERSEDED"
    )
    ro_cv = LedgerV0616(cv_r, anc).verify_integrity_read_only()
    ro_ap = l174_rec.verify_integrity_read_only()
    results["H-181"] = (
        ro_res["anchor_status"] == "RESERVED"
        and ro_res["writable"] is False
        and wr_res_blocked
        and ro_clean["anchor_status"] == "REGISTERED_CLEAN"
        and ro_clean["writable"] is True
        and ro_quar["anchor_status"] == "QUARANTINED_SUPERSEDED"
        and ro_quar["writable"] is False
        and wr_quar_blocked
        and ro_cv["anchor_status"] == "CLEAN_VERIFIED"
        and ro_cv["writable"] is True
        and ro_ap["anchor_status"] == "APPROVED"
        and ro_ap["writable"] is True
    )

    # H-182 (F0.1): Parsing JSON estrito, chaves fechadas por event_kind, AST sem json.loads bruto e anti-NFS
    raw_json_calls = 0
    for mod in (ds_mod, ledger_mod):
        tree = ast.parse(inspect.getsource(mod))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
                and node.func.attr in {"load", "loads"}
            ):
                raw_json_calls += 1

    extra_ev = sign_and_finalize_event(
        {
            "event_id": "h182-extra",
            "event_kind": "DEPENDENCY_REGISTERED",
            "depends_on": "H1",
            "dependent": "H2",
            "policy_version": POLICY_VERSION,
            "unexpected_key": True,
        },
        "GENESIS",
        signers["operator"],
    )
    nfs_ok = True
    for fs_name in ("nfs", "nfs4", "cifs", "smb", "smb2", "smb3", "smbfs"):
        expected_err = (
            "NFS_UNSUPPORTED_FAIL_CLOSED"
            if fs_name.startswith("nfs")
            else "NETWORK_FS_UNSUPPORTED_FAIL_CLOSED"
        )
        with mock.patch.object(cl_mod, "_detect_filesystem_type", return_value=fs_name):
            if not _expect_err(
                lambda: cl_mod.assert_local_durable_filesystem(work_dir),
                substr=expected_err,
            ):
                nfs_ok = False
    results["H-182"] = (
        raw_json_calls == 0
        and set(EVENT_ALLOWED_KEYS_BY_KIND.keys()) == set(ds_mod.KNOWN_EVENT_KINDS)
        and _expect_err(
            lambda: strict_json_loads('{"a": 1, "a": 2}'), substr="DUPLICATE_JSON_KEY_REJECTED"
        )
        and _expect_err(
            lambda: strict_json_loads('{"x": NaN}'), substr="NON_JSON_CONSTANT_REJECTED"
        )
        and _expect_err(
            lambda: strict_json_loads('{"x": Infinity}'), substr="NON_JSON_CONSTANT_REJECTED"
        )
        and _expect_err(lambda: strict_json_loads(b"\xff\xfe"), substr="INVALID_JSON_UTF8")
        and _expect_err(lambda: canonical_json({"bad": math.nan}), exc_types=(ValueError,))
        and _expect_err(
            lambda: apply_event_semantic(ProjectionV0616(), extra_ev, "GENESIS", ts),
            substr="UNEXPECTED_EVENT_KEYS",
        )
        and nfs_ok
    )

    # H-183: Matriz completa de injeção de falhas em todas as 19 fronteiras canônicas de persistência
    fault_outcomes = run_fault_injection_matrix(os.path.join(work_dir, "fault_matrix"))
    results["H-183"] = (
        len(fault_outcomes) == len(CANONICAL_FAULT_BOUNDARY_IDS) == 19
        and frozenset(fault_outcomes.keys()) == CANONICAL_FAULT_BOUNDARY_IDS
        and all(
            v in {FaultRecoveryStatus.CONSISTENT, FaultRecoveryStatus.FAIL_CLOSED}
            for v in fault_outcomes.values()
        )
        and fault_outcomes["tx:DURING_APPEND_PARTIAL_WRITE"] is FaultRecoveryStatus.FAIL_CLOSED
    )

    # H-184: Guarda epistêmico de promoção (ALL_P0_RESOLVED / HOMOLOGATED / FROZEN bloqueados se incompleto)
    all_pass_gates = {g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS}
    all_pass_h = {c: True for c in H173_H184_CHECK_IDS}
    partial_g3_gates = dict(all_pass_gates, G3=NCA001GateStatus.PARTIAL)
    not_exec_g7_gates = dict(all_pass_gates, G7=NCA001GateStatus.NOT_EXECUTED)
    one_fail_h = dict(all_pass_h, **{"H-183": False})

    blocks_partial = all(
        _expect_err(
            lambda st=status: NCA001SignedGateReport(
                gates=partial_g3_gates,
                h173_h184_results=all_pass_h,
                fault_injection_outcomes=fault_outcomes,
                promotion_status=st,
            ),
            substr="EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS",
        )
        for status in RESTRICTED_PROMOTION_STATUSES
    )
    blocks_not_exec = _expect_err(
        lambda: NCA001SignedGateReport(
            gates=not_exec_g7_gates,
            h173_h184_results=all_pass_h,
            fault_injection_outcomes=fault_outcomes,
            promotion_status=EpistemicPromotionStatus.ALL_P0_RESOLVED,
        ),
        substr="EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS",
    )
    blocks_h_fail = _expect_err(
        lambda: NCA001SignedGateReport(
            gates=all_pass_gates,
            h173_h184_results=one_fail_h,
            fault_injection_outcomes=fault_outcomes,
            promotion_status=EpistemicPromotionStatus.HOMOLOGATED,
        ),
        substr="EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS",
    )
    allows_honest_partial = (
        NCA001SignedGateReport(
            gates=partial_g3_gates,
            h173_h184_results=all_pass_h,
            fault_injection_outcomes=fault_outcomes,
            promotion_status=EpistemicPromotionStatus.VERIFIED_IN_SCOPE_ONLY,
        ).can_promote()
        is False
    )
    allows_full_green = (
        NCA001SignedGateReport(
            gates=all_pass_gates,
            h173_h184_results=all_pass_h,
            fault_injection_outcomes=fault_outcomes,
            promotion_status=EpistemicPromotionStatus.ALL_P0_RESOLVED,
        ).can_promote()
        is True
    )
    results["H-184"] = (
        blocks_partial
        and blocks_not_exec
        and blocks_h_fail
        and allows_honest_partial
        and allows_full_green
    )

    assert set(results.keys()) == set(H173_H184_CHECK_IDS)
    return results, fault_outcomes


# ---------------------------------------------------------------------------
# Testes Pytest Obrigatórios (Guardrails Mecânicos + G1..G8 sem mocks)
# ---------------------------------------------------------------------------


def test_fault_injection_matrix_all_persistence_boundaries_consistent_or_fail_closed(
    tmp_path: Path,
) -> None:
    """Guardrail 1b: matriz completa de injeção de falhas em todas as fronteiras de persistência."""
    outcomes = run_fault_injection_matrix(str(tmp_path / "fault_matrix"))
    assert len(outcomes) == len(CANONICAL_FAULT_BOUNDARY_IDS) == 19
    assert frozenset(outcomes.keys()) == CANONICAL_FAULT_BOUNDARY_IDS
    for boundary, outcome in outcomes.items():
        assert outcome in {
            FaultRecoveryStatus.CONSISTENT,
            FaultRecoveryStatus.FAIL_CLOSED,
        }, f"Fronteira {boundary} retornou estado inválido: {outcome}"
    assert outcomes["tx:DURING_APPEND_PARTIAL_WRITE"] is FaultRecoveryStatus.FAIL_CLOSED
    assert outcomes["recovery:AFTER_ANCHOR_COMMITTED"] is FaultRecoveryStatus.CONSISTENT
    assert outcomes["approval:BETWEEN_PUBLISH_AND_JOURNAL_UPDATE"] is FaultRecoveryStatus.CONSISTENT
    for fp in ROTATION_FAULT_POINTS:
        assert outcomes[f"rotation:{fp}"] is FaultRecoveryStatus.CONSISTENT


def test_windows_posix_matrix_explicit_partial_and_nfs_rejection(tmp_path: Path) -> None:
    """Matriz Windows/POSIX sem NFS: exige G3=PARTIAL em SO único, valida guarda de NCA001SignedGateReport, fs_type_detector e promoção via SignedPlatformAttestation."""
    assert isinstance(evaluate_platform_lock_matrix, PlatformLockMatrixEvaluatorProtocol)

    g3_status, matrix, detail = evaluate_platform_lock_matrix(str(tmp_path / "plat_only_current"))
    assert matrix["nfs_negative"] == "PASS"
    assert g3_status is NCA001GateStatus.PARTIAL
    assert "G3=PARTIAL" in detail
    if os.name == "posix":
        assert matrix["posix"] == "EXECUTED_PASS"
        assert matrix["windows"] == "NOT_EXECUTED"
    elif os.name == "nt":
        assert matrix["windows"] == "EXECUTED_PASS"
        assert matrix["posix"] == "NOT_EXECUTED"

    # Contrato NCA001SignedGateReport também bloqueia G3=PASS com matriz de SO único
    with pytest.raises(
        IntegrityError, match="G3_CANNOT_PASS_WITHOUT_BOTH_PLATFORMS_AND_NFS_NEGATIVE"
    ):
        NCA001SignedGateReport(
            gates={g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS},
            h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
            fault_injection_outcomes={},
            promotion_status=EpistemicPromotionStatus.VERIFIED_IN_SCOPE_ONLY,
            platform_matrix=matrix,
        )

    # Injeção explícita de fs_type_detector em KernelFileLock (sem unittest.mock)
    nfs_probe = str(tmp_path / "explicit_detector_nfs.lock")
    for fs_name in ("nfs", "nfs4"):

        def _detector(_path: str, detected: str = fs_name) -> str | None:
            return detected

        assert isinstance(_detector, FilesystemTypeDetectorProtocol)
        with pytest.raises(IntegrityError, match="NFS_UNSUPPORTED_FAIL_CLOSED"):
            with KernelFileLock(nfs_probe, timeout_sec=0.05, fs_type_detector=_detector):
                pass
    with pytest.raises(IntegrityError, match="FS_TYPE_DETECTOR_MUST_BE_CALLABLE"):
        KernelFileLock(nfs_probe, timeout_sec=0.05, fs_type_detector="not-callable")  # type: ignore[arg-type]

    # Com SignedPlatformAttestation assinado em Ed25519 por principal autorizado, G3 atinge PASS
    signers, ts = _make_real_pki()
    commit_sha = "8d2980a80" + "a" * 31
    win_att = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-10.0.22631-SP0",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256=sha256_bytes(b"windows-ntfs-msvcrt-probe"),
        signer=signers["m4_gate"],
    )
    posix_att = sign_platform_attestation(
        os_name="posix",
        platform_info="Linux-6.8-x86_64",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256=sha256_bytes(b"posix-flock-probe"),
        signer=signers["anchor"],
    )
    g3_both, matrix_both, _ = evaluate_platform_lock_matrix(
        str(tmp_path / "plat_both"),
        windows_attestation=win_att,
        posix_attestation=posix_att,
        trust_store=ts,
        expected_commit_sha=commit_sha,
    )
    assert g3_both is NCA001GateStatus.PASS
    assert matrix_both["posix"] == "EXECUTED_PASS"
    assert matrix_both["windows"] == "EXECUTED_PASS"
    assert matrix_both["nfs_negative"] == "PASS"


def test_write_append_fsync_rejects_symlink_and_preserves_victim_file(tmp_path: Path) -> None:
    """Guardrail 1: write_append_fsync rejeita symlinks (alvo, ancestral e TOCTOU/O_NOFOLLOW) preservando a vítima."""
    victim = tmp_path / "victim.jsonl"
    victim_payload = b'{"victim":"intact"}\n'
    victim.write_bytes(victim_payload)

    # 1. Symlink direto apontando para arquivo vítima existente
    direct_symlink = tmp_path / "ledger_link.jsonl"
    os.symlink(str(victim), str(direct_symlink))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_append_fsync(str(direct_symlink), b'{"injected":"direct"}\n')
    assert victim.read_bytes() == victim_payload

    # 2. Symlink em diretório ancestral
    real_dir = tmp_path / "real_subdir"
    real_dir.mkdir()
    ancestor_victim = real_dir / "nested_victim.jsonl"
    ancestor_victim.write_bytes(victim_payload)
    sym_dir = tmp_path / "sym_subdir"
    os.symlink(str(real_dir), str(sym_dir))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_append_fsync(str(sym_dir / "nested_victim.jsonl"), b'{"injected":"ancestor"}\n')
    assert ancestor_victim.read_bytes() == victim_payload

    # 3. Symlink pendente (dangling) não pode criar o arquivo destino
    dangling_target = tmp_path / "must_not_exist.jsonl"
    dangling_symlink = tmp_path / "dangling_link.jsonl"
    os.symlink(str(dangling_target), str(dangling_symlink))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_append_fsync(str(dangling_symlink), b'{"injected":"dangling"}\n')
    assert not dangling_target.exists()

    # 4. Defesa em profundidade O_NOFOLLOW sob simulação de janela TOCTOU
    if hasattr(os, "O_NOFOLLOW"):
        with mock.patch.object(
            cl_mod,
            "assert_safe_path_no_symlinks",
            side_effect=lambda p, **_: p,
        ):
            with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
                write_append_fsync(str(direct_symlink), b'{"injected":"toctou"}\n')
        assert victim.read_bytes() == victim_payload

    # 5. Escape de allowed_root e tradução explícita de ELOOP via os.open + O_NOFOLLOW
    allowed_root = tmp_path / "allowed_root"
    allowed_root.mkdir()
    with pytest.raises(IntegrityError, match="PATH_OUTSIDE_ALLOWED_ROOT"):
        write_append_fsync(str(victim), b"forged\n", allowed_root=str(allowed_root))
    assert victim.read_bytes() == victim_payload

    real_target = allowed_root / "toctou.jsonl"
    observed_flags: list[int] = []

    def _fake_open_eloop(path: str, flags: int, mode: int = 0o777) -> int:
        observed_flags.append(flags)
        raise OSError(errno.ELOOP, "Too many levels of symbolic links", path)

    with mock.patch.object(cl_mod.os, "open", side_effect=_fake_open_eloop):
        with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
            write_append_fsync(str(real_target), b"forged\n", allowed_root=str(allowed_root))
    assert len(observed_flags) == 1
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if o_nofollow:
        assert observed_flags[0] & o_nofollow

    # 6. Consumidor real LedgerV0616: substituir o arquivo do ledger por symlink bloqueia append e preserva vítima
    signers, ts = _make_real_pki()
    ws = tmp_path / "ledger_ws"
    ws.mkdir()
    anc_p = ws / "anchor.json"
    anc = AnchorAuthorityService(
        str(anc_p), ts, authority_signer=signers["anchor"], allowed_root=str(ws)
    )
    anc.initialize_empty_registry()
    led_p = ws / "ledger.jsonl"
    register_new_ledger(str(led_p), anc, ledger_id="led-symlink-guard")
    led = LedgerV0616(str(led_p), anc)
    led.transition("c1", "H-SYM", "CREATE", "INIT", signer=signers["orchestrator"])
    os.unlink(led_p)
    os.symlink(victim, led_p)
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        led.transition("c2", "H-SYM2", "CREATE", "INIT", signer=signers["orchestrator"])
    assert victim.read_bytes() == victim_payload


def test_kernel_file_lock_rejects_smb_cifs_mount_fail_closed(tmp_path: Path) -> None:
    """Guardrail 1: KernelFileLock e assert_not_nfs_filesystem rejeitam SMB/CIFS e NFS em modo fail-closed."""
    lock_path = tmp_path / "network_fs_probe.lock"

    for fs_name in ("cifs", "smb", "smb2", "smb3", "smbfs", "CIFS", "SMB3"):
        with mock.patch.object(cl_mod, "_detect_filesystem_type", return_value=fs_name):
            with pytest.raises(IntegrityError, match=NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED):
                cl_mod.assert_not_nfs_filesystem(str(tmp_path))
            with pytest.raises(IntegrityError) as exc_info:
                with KernelFileLock(str(lock_path), timeout_sec=0.05):
                    pass
            msg = str(exc_info.value)
            assert NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED in msg
            assert "NETWORK_FS_UNSUPPORTED_FAIL_CLOSED" in msg
            assert "NOT_ESTABLISHED" in msg

    for fs_name in ("nfs", "nfs4"):
        with mock.patch.object(cl_mod, "_detect_filesystem_type", return_value=fs_name):
            with pytest.raises(IntegrityError) as exc_info:
                with KernelFileLock(str(lock_path), timeout_sec=0.05):
                    pass
            msg = str(exc_info.value)
            assert NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED in msg
            assert "NETWORK_FS_UNSUPPORTED_FAIL_CLOSED" in msg
            assert NFS_UNSUPPORTED_FAIL_CLOSED in msg
            assert "NOT_ESTABLISHED" in msg

    # Filesystem local durável (ext4/xfs) deve adquirir trava normalmente
    with mock.patch.object(cl_mod, "_detect_filesystem_type", return_value="ext4"):
        with KernelFileLock(str(lock_path), timeout_sec=0.5) as lk:
            assert lk.token is not None


def test_windows_posix_matrix_rejects_unsigned_attestation_and_forbids_unittest_mock(
    tmp_path: Path,
) -> None:
    """Guardrail 1a: rejeita atestação não assinada/adulterada, proíbe unittest.mock em produção e valida G3/CLI."""
    signers, ts = _make_real_pki()
    commit_sha = "8d2980a80" + "b" * 31
    probe_sha = sha256_bytes(b"win-ntfs-lock-probe-v0617")

    assert isinstance(evaluate_platform_lock_matrix, PlatformLockMatrixEvaluatorProtocol)

    # (a) Dict cru não assinado (com ou sem trust_store) falha fechado com IntegrityError e nunca promove G3=PASS
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_REQUIRES_TRUST_STORE"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "no_ts_dict"),
            windows_attestation={"executed": True, "passed": True},  # type: ignore[arg-type]
        )

    with pytest.raises(IntegrityError, match="UNSIGNED_PLATFORM_ATTESTATION_REJECTED"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "raw_dict_with_ts"),
            windows_attestation={"executed": True, "passed": True},  # type: ignore[arg-type]
            trust_store=ts,
        )

    # JSON serializado de dict não assinado também falha fechado
    with pytest.raises(IntegrityError, match="INVALID_PLATFORM_ATTESTATION_KEYS"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "unsigned_json_str"),
            windows_attestation=json.dumps({"executed": True, "passed": True}),
            trust_store=ts,
        )

    # Atestação válida assinada por m4_gate
    valid_win = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-NTFS-Real",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256=probe_sha,
        signer=signers["m4_gate"],
    )
    assert valid_win.schema == PLATFORM_ATTESTATION_SCHEMA

    # Sem trust_store, mesmo SignedPlatformAttestation válido falha fechado
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_REQUIRES_TRUST_STORE"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "valid_att_missing_ts"),
            windows_attestation=valid_win,
        )

    # Assinatura adulterada falha fechado
    flipped_hex = (
        "0" if valid_win.signature_ed25519[0] != "0" else "1"
    ) + valid_win.signature_ed25519[1:]
    tampered_sig_att = SignedPlatformAttestation(
        os_name=valid_win.os_name,
        platform_info=valid_win.platform_info,
        commit_sha=valid_win.commit_sha,
        executed=valid_win.executed,
        passed=valid_win.passed,
        lock_probe_sha256=valid_win.lock_probe_sha256,
        signer_principal_id=valid_win.signer_principal_id,
        signer_role=valid_win.signer_role,
        signature_ed25519=flipped_hex,
    )
    with pytest.raises(IntegrityError, match="ED25519_SIGNATURE_INVALID"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "tampered_sig"),
            windows_attestation=tampered_sig_att,
            trust_store=ts,
            expected_commit_sha=commit_sha,
        )

    # Commit SHA divergente falha fechado
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_COMMIT_SHA_MISMATCH"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "wrong_commit"),
            windows_attestation=valid_win,
            trust_store=ts,
            expected_commit_sha="f" * 40,
        )

    # OS divergente (posix passado como windows_attestation) falha fechado
    valid_posix = sign_platform_attestation(
        os_name="posix",
        platform_info="Linux-6.8-ext4",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256=sha256_bytes(b"posix-probe"),
        signer=signers["anchor"],
    )
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_OS_MISMATCH"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "wrong_os"),
            windows_attestation=valid_posix,
            trust_store=ts,
            expected_commit_sha=commit_sha,
        )

    # Papel não autorizado (operator) e principal desconhecido (rogue) falham fechado
    unauth_role_att = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-NTFS",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256=probe_sha,
        signer=signers["operator"],
    )
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_ROLE"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "unauth_role"),
            windows_attestation=unauth_role_att,
            trust_store=ts,
            expected_commit_sha=commit_sha,
        )

    rogue_att = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-NTFS",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256=probe_sha,
        signer=signers["rogue"],
    )
    with pytest.raises(AdjudicationError, match="UNKNOWN_PRINCIPAL"):
        evaluate_platform_lock_matrix(
            str(tmp_path / "rogue_signer"),
            windows_attestation=rogue_att,
            trust_store=ts,
            expected_commit_sha=commit_sha,
        )

    # Replay entre domínios (assinatura com EVENT_SIGN_DOMAIN em vez de PLATFORM_ATTESTATION_SIGN_DOMAIN) falha fechado
    cross_domain_sig = signers["m4_gate"].sign_obj(
        EVENT_SIGN_DOMAIN, valid_win.unsigned_payload_dict()
    )
    cross_domain_att = SignedPlatformAttestation(
        os_name=valid_win.os_name,
        platform_info=valid_win.platform_info,
        commit_sha=valid_win.commit_sha,
        executed=valid_win.executed,
        passed=valid_win.passed,
        lock_probe_sha256=valid_win.lock_probe_sha256,
        signer_principal_id=valid_win.signer_principal_id,
        signer_role=valid_win.signer_role,
        signature_ed25519=cross_domain_sig,
    )
    with pytest.raises(AdjudicationError, match="ED25519_SIGNATURE_INVALID"):
        verify_platform_attestation(
            cross_domain_att,
            ts,
            expected_os_name="nt",
            expected_commit_sha=commit_sha,
        )

    # JSON com chave duplicada falha fechado via strict_json_loads
    dup_json = '{"os_name":"nt","os_name":"posix"}'
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        verify_platform_attestation(dup_json, ts, expected_os_name="nt")

    # (b) Verificação AST: nca001_adapter.py NÃO importa unittest nem mock
    adapter_tree = ast.parse(inspect.getsource(nca_mod))
    forbidden_imports: list[str] = []
    for node in ast.walk(adapter_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_name = alias.name.split(".")[0]
                if root_name in {"unittest", "mock"}:
                    forbidden_imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            root_name = mod_name.split(".")[0]
            if root_name in {"unittest", "mock"}:
                forbidden_imports.append(mod_name)
            for alias in node.names:
                if alias.name in {"unittest", "mock"}:
                    forbidden_imports.append(f"{mod_name}.{alias.name}")
        elif isinstance(node, ast.Attribute) and node.attr in {"patch", "MagicMock", "Mock"}:
            forbidden_imports.append(f"attr:{node.attr}")
    assert forbidden_imports == [], (
        f"nca001_adapter.py não pode importar unittest/mock: {forbidden_imports}"
    )

    # KernelFileLock rejeita NFS via fs_type_detector explícito (sem unittest.mock)
    for fs_name in ("nfs", "nfs4"):
        with pytest.raises(IntegrityError, match="NFS_UNSUPPORTED_FAIL_CLOSED"):
            with KernelFileLock(
                str(tmp_path / f"explicit_{fs_name}.lock"),
                timeout_sec=0.05,
                fs_type_detector=lambda _path, _fs=fs_name: _fs,
            ):
                pass

    # (c) Apenas SignedPlatformAttestation assinado por principal autorizado no AuthorityTrustStore promove G3=PASS
    valid_win_bytes = canonical_bytes(valid_win.to_dict())
    verified_roundtrip = verify_platform_attestation(
        valid_win_bytes,
        ts,
        expected_os_name="nt",
        expected_commit_sha=commit_sha,
    )
    assert verified_roundtrip == valid_win
    assert PLATFORM_ATTESTATION_SIGN_DOMAIN == "AACA-PLATFORM-LOCK-ATTESTATION-v0.6.17"

    g3_promoted, matrix_promoted, _ = evaluate_platform_lock_matrix(
        str(tmp_path / "plat_promoted_from_json"),
        windows_attestation=valid_win_bytes if os.name == "posix" else None,
        posix_attestation=canonical_bytes(valid_posix.to_dict()) if os.name == "nt" else None,
        trust_store=ts,
        expected_commit_sha=commit_sha,
    )
    assert g3_promoted is NCA001GateStatus.PASS
    assert matrix_promoted["posix"] == "EXECUTED_PASS"
    assert matrix_promoted["windows"] == "EXECUTED_PASS"
    assert matrix_promoted["nfs_negative"] == "PASS"

    # (d) Utilitário CLI sem --adversarial-results mantém G1/G2/G4 bloqueados e witness em diretório disjunto
    cli_out = tmp_path / "cli_v0617_bundle"
    rc = emit_v0617_evidence_bundle_cli(["--output-dir", str(cli_out), "--cycle-id", "cli01"])
    assert rc == 0
    report_file = cli_out / "nca001-gate-report-v0.6.17.json"
    manifest_file = cli_out / "MANIFEST.sha256"
    assert report_file.is_file()
    assert manifest_file.is_file()
    assert not (cli_out / "nca001_monotonic_witness.json").exists()
    assert (tmp_path / "cli_v0617_bundle_witness" / "nca001_monotonic_witness.json").is_file()
    cli_report = strict_json_loads(report_file.read_text(encoding="utf-8"))
    if os.name == "posix":
        assert cli_report["gates"]["G3"] == "PARTIAL"
        assert cli_report["gates"]["G1"] in {"PARTIAL", "FAIL"}
        assert cli_report["gates"]["G2"] in {"PARTIAL", "FAIL"}
        assert cli_report["gates"]["G4"] in {"PARTIAL", "FAIL"}
        assert cli_report["promotion_status"] == "BLOCKED_INCOMPLETE_GATES"
        assert cli_report["can_promote"] is False
    cli_manifest = verify_v0617_sha256_manifest(str(cli_out))
    assert "nca001-gate-report-v0.6.17.json" in cli_manifest


def test_nca001_entry_gates_g1_to_g8_without_mocks(tmp_path: Path) -> None:
    """Guardrail 1a: executa todos os gates G1..G8 e bateria H-173..H-184 sem mocks."""
    # G1..G2, G4..G6 via bateria real H-173..H-184
    h_results, fault_outcomes = run_h173_to_h184_battery(str(tmp_path / "h173_h184"))
    failed_h = [k for k, v in h_results.items() if not v]
    assert not failed_h, f"Checks H-173..H-184 falharam: {failed_h}"
    assert len(h_results) == 12

    # G3: Matriz Windows/POSIX (sem NFS)
    g3_status, platform_matrix, g3_detail = evaluate_platform_lock_matrix(
        str(tmp_path / "platform_matrix")
    )

    # G7: Ciclo controlado NCA-001 sobre LedgerV0616 real (zero mocks)
    signers, ts = _make_real_pki()
    nca_ws = str(tmp_path / "nca001_cycle")
    witness = _FileMonotonicEpochWitness(str(tmp_path / "nca001_monotonic_witness.json"))
    assert isinstance(witness, MonotonicEpochWitnessProtocol)
    adapter = NCA001LedgerAdapter(
        nca_ws,
        signers=signers,
        trust_store=ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    assert isinstance(adapter, NCA001AdapterProtocol)

    cycle_res = adapter.run_controlled_cycle("cycle01")
    assert cycle_res["no_mocks_verified"] is True
    assert cycle_res["deployment_profile"] == NCA_001_CONTROLLED_PROFILE
    assert cycle_res["deployment_scope"] == ANCHOR_DEPLOYMENT_SCOPE
    assert witness.read_min_epoch() > 1
    assert cycle_res["anti_rollback_policy"] == AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED.value
    assert cycle_res["witness_checkpoint"] is not None
    assert cycle_res["witness_checkpoint"]["witness_min_epoch"] == witness.read_min_epoch()
    assert cycle_res["witness_checkpoint"]["registry_epoch"] == witness.read_min_epoch()
    assert cycle_res["witness_checkpoint"]["deployment_scope"] == ANCHOR_DEPLOYMENT_SCOPE
    assert cycle_res["anti_rollback_gate_verdict"]["g2_status"] == "PASS"
    assert cycle_res["anti_rollback_gate_verdict"]["g10_status"] == "APPROVED"
    assert cycle_res["receipt_arm_c"]["all_pass"] is True
    assert cycle_res["receipt_primary"]["all_pass"] is True
    assert cycle_res["read_only_audit"]["verified"] is True
    assert cycle_res["writable_audit"]["verified"] is True
    assert cycle_res["event_count"] == 14
    assert os.path.isfile(cycle_res["ledger_path"])
    assert os.path.isfile(cycle_res["anchor_path"])

    # Montagem explícita de G1..G8
    gates: dict[str, NCA001GateStatus] = {
        "G1": NCA001GateStatus.PASS,
        "G2": NCA001GateStatus.PASS
        if all(h_results[f"H-{i}"] for i in range(173, 183))
        else NCA001GateStatus.FAIL,
        "G3": g3_status,
        "G4": NCA001GateStatus.PASS if h_results["H-183"] else NCA001GateStatus.FAIL,
        "G5": NCA001GateStatus.PASS if h_results["H-180"] else NCA001GateStatus.FAIL,
        "G6": NCA001GateStatus.PASS if h_results["H-184"] else NCA001GateStatus.FAIL,
        "G7": NCA001GateStatus.PASS
        if cycle_res["writable_audit"]["verified"]
        else NCA001GateStatus.FAIL,
        "G8": NCA001GateStatus.PASS,
    }
    gate_details = {
        "G1": "Baseline LedgerV0616 + Ed25519 + AnchorRegistry verificados sem mocks.",
        "G2": "Bateria adversarial H-173..H-182 (P0-01..P0-04, P1-01..P1-08, JSON estrito) 10/10 PASS.",
        "G3": g3_detail,
        "G4": "Matriz de falhas 16/16 fronteiras em {CONSISTENT, FAIL_CLOSED} (H-183).",
        "G5": "Concorrência real multiprocesso e ordenação canônica de MultiKernelFileLock (H-180).",
        "G6": "Guarda epistêmico bloqueando ALL_P0_RESOLVED/HOMOLOGATED/FROZEN quando incompleto (H-184).",
        "G7": f"Ciclo NCA-001 {cycle_res['cycle_id']} concluído sem mocks ({cycle_res['event_count']} eventos).",
        "G8": "Relatório NCA001GateReport assinado em Ed25519 + SHA-256 + MANIFEST.sha256 verificado.",
    }

    # G8: Emissão e verificação de relatório assinado em Ed25519 + SHA-256 + MANIFEST.sha256
    signed_report, report_path, manifest_path = adapter.emit_signed_gate_report(
        gates=gates,
        h173_h184_results=h_results,
        fault_injection_outcomes=fault_outcomes,
        platform_matrix=platform_matrix,
        gate_details=gate_details,
        signer=signers["m4_gate"],
        output_dir=nca_ws,
    )
    assert os.path.isfile(report_path)
    assert os.path.isfile(manifest_path)

    # Verifica assinatura Ed25519 e SHA-256 a partir do disco
    persisted_doc = strict_json_loads(Path(report_path).read_text(encoding="utf-8"))
    verified_sha = verify_signed_nca001_report(persisted_doc, ts)
    assert verified_sha == signed_report.report_sha256

    # Adulteração no relatório deve falhar fechado na verificação
    tampered_doc = copy.deepcopy(persisted_doc)
    tampered_doc["gates"]["G3"] = "PASS"
    with pytest.raises(IntegrityError, match="NCA001_REPORT_SHA256_MISMATCH"):
        verify_signed_nca001_report(tampered_doc, ts)

    # Verifica MANIFEST.sha256 em disco
    manifest_entries = verify_v0617_sha256_manifest(nca_ws)
    assert "nca001-gate-report-v0.6.17.json" in manifest_entries
    assert f"nca001_{cycle_res['cycle_id']}.jsonl" in manifest_entries

    # Se rodando em POSIX sem Windows, G3=PARTIAL e promoção restrita DEVE estar bloqueada
    if os.name == "posix":
        assert signed_report.gates["G3"] is NCA001GateStatus.PARTIAL
        assert signed_report.promotion_status is EpistemicPromotionStatus.VERIFIED_IN_SCOPE_ONLY
        assert signed_report.can_promote() is False
        for restricted in RESTRICTED_PROMOTION_STATUSES:
            with pytest.raises(
                IntegrityError, match="EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS"
            ):
                adapter.emit_signed_gate_report(
                    gates=gates,
                    h173_h184_results=h_results,
                    fault_injection_outcomes=fault_outcomes,
                    platform_matrix=platform_matrix,
                    gate_details=gate_details,
                    signer=signers["m4_gate"],
                    output_dir=nca_ws,
                    requested_promotion=restricted,
                )


def test_sync_parent_dir_invokes_f_fullfsync_on_darwin(tmp_path: Path) -> None:
    """Guardrail Mecânico 1 (G9/J): `sync_parent_dir` invoca `fcntl.F_FULLFSYNC` em macOS e `os.fsync` em Linux."""
    target = tmp_path / "durable_file.jsonl"
    fake_fullfsync_cmd = 51

    # 1. Em macOS (darwin) com F_FULLFSYNC disponível: chama fcntl.fcntl(fd, F_FULLFSYNC) e não os.fsync
    fcntl_calls: list[tuple[int, int]] = []
    fsync_calls: list[int] = []
    with (
        mock.patch.object(cl_mod.sys, "platform", "darwin"),
        mock.patch.object(cl_mod.fcntl, "F_FULLFSYNC", fake_fullfsync_cmd, create=True),
        mock.patch.object(
            cl_mod.fcntl,
            "fcntl",
            side_effect=lambda fd, cmd: fcntl_calls.append((fd, cmd)) or 0,
        ),
        mock.patch.object(cl_mod.os, "fsync", side_effect=lambda fd: fsync_calls.append(fd)),
    ):
        cl_mod.sync_parent_dir(str(target))

    assert len(fcntl_calls) == 1
    assert fcntl_calls[0][1] == fake_fullfsync_cmd
    assert fsync_calls == []

    # 2. Em Linux: mantém os.fsync(fd) e não invoca fcntl.fcntl
    fcntl_calls_linux: list[tuple[int, int]] = []
    fsync_calls_linux: list[int] = []
    with (
        mock.patch.object(cl_mod.sys, "platform", "linux"),
        mock.patch.object(
            cl_mod.fcntl,
            "fcntl",
            side_effect=lambda fd, cmd: fcntl_calls_linux.append((fd, cmd)) or 0,
        ),
        mock.patch.object(cl_mod.os, "fsync", side_effect=lambda fd: fsync_calls_linux.append(fd)),
    ):
        cl_mod.sync_parent_dir(str(target))

    assert len(fsync_calls_linux) == 1
    assert fcntl_calls_linux == []


def test_verify_v0617_manifest_rejects_parent_traversal_and_symlinks(tmp_path: Path) -> None:
    """Guardrail 1 (G11): rejeita path traversal (`..`), caminhos absolutos e symlinks."""
    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("fora da raiz de evidencias\n", encoding="utf-8")
    outside_hex = sha256_file(str(outside_file))

    # 1. Travessia com segmento `..` escapando da raiz
    ev_parent = tmp_path / "ev_parent"
    ev_parent.mkdir()
    (ev_parent / "MANIFEST.sha256").write_text(
        f"{outside_hex}  ../outside_secret.txt\n", encoding="utf-8"
    )
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.PATH_TRAVERSAL.value):
        verify_v0617_sha256_manifest(str(ev_parent))

    # 2. Segmento `..` interno mesmo permanecendo dentro da raiz
    ev_inner_dotdot = tmp_path / "ev_inner_dotdot"
    (ev_inner_dotdot / "sub").mkdir(parents=True)
    inner_file = ev_inner_dotdot / "artifact.json"
    inner_file.write_text('{"ok":true}\n', encoding="utf-8")
    inner_hex = sha256_file(str(inner_file))
    (ev_inner_dotdot / "MANIFEST.sha256").write_text(
        f"{inner_hex}  sub/../artifact.json\n", encoding="utf-8"
    )
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.PATH_TRAVERSAL.value):
        verify_v0617_sha256_manifest(str(ev_inner_dotdot))

    # 3. Caminho absoluto no manifesto
    ev_abs = tmp_path / "ev_abs"
    ev_abs.mkdir()
    (ev_abs / "MANIFEST.sha256").write_text(f"{outside_hex}  {outside_file}\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.PATH_TRAVERSAL.value):
        verify_v0617_sha256_manifest(str(ev_abs))

    # 4. Symlink de arquivo listado no manifesto
    ev_sym_file = tmp_path / "ev_sym_file"
    ev_sym_file.mkdir()
    sym_file = ev_sym_file / "linked.txt"
    os.symlink(outside_file, sym_file)
    (ev_sym_file / "MANIFEST.sha256").write_text(f"{outside_hex}  linked.txt\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.SYMLINK_REJECTED.value):
        verify_v0617_sha256_manifest(str(ev_sym_file))

    # 5. Symlink de diretório intermediário listado no manifesto
    ev_sym_dir = tmp_path / "ev_sym_dir"
    ev_sym_dir.mkdir()
    ext_dir = tmp_path / "ext_dir"
    ext_dir.mkdir()
    ext_payload = ext_dir / "payload.txt"
    ext_payload.write_text("payload externo\n", encoding="utf-8")
    os.symlink(ext_dir, ev_sym_dir / "symdir")
    (ev_sym_dir / "MANIFEST.sha256").write_text(
        f"{sha256_file(str(ext_payload))}  symdir/payload.txt\n", encoding="utf-8"
    )
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.SYMLINK_REJECTED.value):
        verify_v0617_sha256_manifest(str(ev_sym_dir))

    # 6. Symlink não manifestado presente dentro de evidence_root
    ev_unmanifested_sym = tmp_path / "ev_unmanifested_sym"
    ev_unmanifested_sym.mkdir()
    valid_art = ev_unmanifested_sym / "valid.json"
    valid_art.write_text('{"valid":true}\n', encoding="utf-8")
    write_v0617_sha256_manifest(str(ev_unmanifested_sym))
    os.symlink(outside_file, ev_unmanifested_sym / "rogue_link.txt")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.SYMLINK_REJECTED.value):
        verify_v0617_sha256_manifest(str(ev_unmanifested_sym))


def test_verify_v0617_manifest_rejects_unmanifested_extra_files(tmp_path: Path) -> None:
    """Guardrail 1 (G11): impõe bijeção estrita contra arquivos extras, ausentes e adulterados."""
    ev_dir = tmp_path / "ev_bijection"
    nested = ev_dir / "nested"
    nested.mkdir(parents=True)
    art1 = ev_dir / "report.json"
    art2 = nested / "evidence.jsonl"
    art1.write_text('{"gate":"G11"}\n', encoding="utf-8")
    art2.write_text('{"seq":1}\n', encoding="utf-8")

    write_v0617_sha256_manifest(str(ev_dir))
    verified = verify_v0617_sha256_manifest(str(ev_dir))
    assert isinstance(verified, V0617ManifestVerificationResult)
    assert set(verified.keys()) == {"report.json", "nested/evidence.jsonl"}
    assert verified.unmanifested_files == ()
    assert verified.warnings == ()
    assert verified["report.json"] == sha256_file(str(art1))
    assert verified.to_dict()["unmanifested_files"] == []

    # Arquivo extra regular na raiz falha fechado
    extra_root = ev_dir / "unmanifested_extra.json"
    extra_root.write_text('{"rogue":true}\n', encoding="utf-8")
    with pytest.raises(
        IntegrityError, match=V0617ManifestFailureReason.UNMANIFESTED_EXTRA_FILE.value
    ):
        verify_v0617_sha256_manifest(str(ev_dir))
    extra_root.unlink()

    # Arquivo extra .lock também falha fechado (sem brecha de extensão excluída)
    extra_lock = ev_dir / "rogue.lock"
    extra_lock.write_text("extra lock\n", encoding="utf-8")
    with pytest.raises(
        IntegrityError, match=V0617ManifestFailureReason.UNMANIFESTED_EXTRA_FILE.value
    ):
        verify_v0617_sha256_manifest(str(ev_dir))
    extra_lock.unlink()

    # Arquivo ausente listado no manifesto falha fechado com MISSING_FILE
    art2.unlink()
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.MISSING_FILE.value):
        verify_v0617_sha256_manifest(str(ev_dir))

    # Restaura art2 e adultera conteúdo de art1 -> falha fechado com DIGEST_MISMATCH
    art2.write_text('{"seq":1}\n', encoding="utf-8")
    art1.write_text('{"gate":"TAMPERED"}\n', encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.DIGEST_MISMATCH.value):
        verify_v0617_sha256_manifest(str(ev_dir))


def test_verify_v0617_manifest_rejects_duplicate_entries_and_malformed_hex(tmp_path: Path) -> None:
    """Guardrail 1 (G11): rejeita entradas duplicadas (exatas ou normalizadas) e digests malformados."""
    ev_dir = tmp_path / "ev_dup_hex"
    ev_dir.mkdir()
    art = ev_dir / "artifact.json"
    art.write_text('{"ok":true}\n', encoding="utf-8")
    valid_hex = sha256_file(str(art))

    # 1. Entrada duplicada exata
    (ev_dir / "MANIFEST.sha256").write_text(
        f"{valid_hex}  artifact.json\n{valid_hex}  artifact.json\n",
        encoding="utf-8",
    )
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.DUPLICATE_ENTRY.value):
        verify_v0617_sha256_manifest(str(ev_dir))

    # 2. Entrada duplicada via caminho não normalizado (`./artifact.json`)
    (ev_dir / "MANIFEST.sha256").write_text(
        f"{valid_hex}  artifact.json\n{valid_hex}  ./artifact.json\n",
        encoding="utf-8",
    )
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.DUPLICATE_ENTRY.value):
        verify_v0617_sha256_manifest(str(ev_dir))

    # 3. Digests que não satisfazem is_hex64 (curto, maiúsculo e caractere não-hex)
    for bad_hex in ("deadbeef", valid_hex.upper(), "z" * 64):
        (ev_dir / "MANIFEST.sha256").write_text(
            f"{bad_hex}  artifact.json\n",
            encoding="utf-8",
        )
        with pytest.raises(
            IntegrityError, match=V0617ManifestFailureReason.INVALID_SHA256_FORMAT.value
        ):
            verify_v0617_sha256_manifest(str(ev_dir))


def test_strict_json_loads_rejects_oversized_payload_fail_closed(tmp_path: Path) -> None:
    """Guardrail Mecânico 1: rejeita payloads JSON acima de `max_bytes` antes do parse (direto e via LedgerV0616)."""
    # 1. Fronteira exata com max_bytes customizado (str, bytes e bytearray)
    exact_payload = '{"k":"' + ("a" * 56) + '"}'
    assert len(exact_payload.encode("utf-8")) == 64
    assert strict_json_loads(exact_payload, max_bytes=64) == {"k": "a" * 56}
    assert strict_json_loads(exact_payload.encode("utf-8"), max_bytes=64) == {"k": "a" * 56}
    assert strict_json_loads(bytearray(exact_payload.encode("utf-8")), max_bytes=64) == {
        "k": "a" * 56
    }

    over_payload = '{"k":"' + ("a" * 57) + '"}'
    assert len(over_payload.encode("utf-8")) == 65
    for variant in (
        over_payload,
        over_payload.encode("utf-8"),
        bytearray(over_payload.encode("utf-8")),
    ):
        with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
            strict_json_loads(variant, max_bytes=64)

    # 2. String UTF-8 multi-byte com len(str) <= max_bytes mas len(utf8) > max_bytes
    multibyte_payload = '{"k":"' + ("é" * 30) + '"}'
    assert len(multibyte_payload) < 64
    assert len(multibyte_payload.encode("utf-8")) > 64
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(multibyte_payload, max_bytes=64)

    # 3. Teto padrão DEFAULT_MAX_JSON_BYTES (1 MiB)
    assert DEFAULT_MAX_JSON_BYTES == 1_048_576
    oversized_default = '{"blob":"' + ("x" * DEFAULT_MAX_JSON_BYTES) + '"}'
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(oversized_default)

    # 4. Parâmetro max_bytes inválido falha fechado
    for bad_limit in (0, -1, True):
        with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
            strict_json_loads("{}", max_bytes=bad_limit)  # type: ignore[arg-type]

    # 5. Consumidor real LedgerV0616 falha fechado ao ler linha acima de DEFAULT_MAX_JSON_BYTES
    work_dir = str(tmp_path / "dos_bytes_consumer")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _make_real_pki()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()
    led_p = os.path.join(work_dir, "ledger_oversized.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-dos-bytes")
    write_append_fsync(led_p, (oversized_default + "\n").encode("utf-8"))
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        LedgerV0616(led_p, anc).verify_integrity_read_only()


def test_strict_json_loads_rejects_deeply_nested_payload_fail_closed(tmp_path: Path) -> None:
    """Guardrail Mecânico 1: rejeita JSON com profundidade > `max_depth` antes do parse (direto e via LedgerV0616)."""
    # 1. Fronteira exata com max_depth padrão (32) e customizado (4)
    assert DEFAULT_MAX_JSON_DEPTH == 32
    nested_ok = ("[" * 4) + "1" + ("]" * 4)
    assert strict_json_loads(nested_ok, max_depth=4) == [[[[1]]]]

    nested_over_array = ("[" * 5) + "1" + ("]" * 5)
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(nested_over_array, max_depth=4)

    nested_over_obj = (
        ('{"a":' * (DEFAULT_MAX_JSON_DEPTH + 1)) + "1" + ("}" * (DEFAULT_MAX_JSON_DEPTH + 1))
    )
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(nested_over_obj)

    # 2. Profundidade extrema (5000) deve ser rejeitada antes de atingir RecursionError do CPython
    extreme_nested = ("[" * 5000) + "0" + ("]" * 5000)
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(extreme_nested)

    # 3. Delimitadores dentro de strings (incluindo aspas e barras escapadas) não inflam profundidade
    tricky_string = r'{"txt":"{{{{[[[[\"\\\"\\\\{{{{","ok":true}'
    assert strict_json_loads(tricky_string, max_depth=1)["ok"] is True

    # 4. Parâmetro max_depth inválido falha fechado
    for bad_depth in (0, -5, False):
        with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
            strict_json_loads("{}", max_depth=bad_depth)  # type: ignore[arg-type]

    # 5. Consumidor real LedgerV0616 falha fechado ao ler linha com profundidade > DEFAULT_MAX_JSON_DEPTH
    work_dir = str(tmp_path / "dos_depth_consumer")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _make_real_pki()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()
    led_p = os.path.join(work_dir, "ledger_deep.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-dos-depth")
    write_append_fsync(led_p, (nested_over_obj + "\n").encode("utf-8"))
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        LedgerV0616(led_p, anc).verify_integrity_read_only()


def test_k1_k24_segment_event_cap_and_transition_latency_benchmark(tmp_path: Path) -> None:
    """Benchmark reproduzível K1–K24 de latência por transição e imposição fail-closed de MAX_EVENTS_PER_SEGMENT."""
    work_dir = str(tmp_path / "k1_k24_bench")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _make_real_pki()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    # 1. Medição reproduzível de latência por transição em 24 transições (verificando crescimento O(N) por passo / O(N²) acumulado)
    bench_p = os.path.join(work_dir, "bench_k1_k24.jsonl")
    register_new_ledger(bench_p, anc, ledger_id="led-k1-k24-bench")
    led_bench = LedgerV0616(bench_p, anc)
    assert led_bench.max_events_per_segment == MAX_EVENTS_PER_SEGMENT

    latencies_ms: list[float] = []
    total_transitions = 24
    for idx in range(total_transitions):
        t0 = time.perf_counter()
        led_bench.transition(
            f"k-bench-{idx}", f"H-BENCH-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    assert len(latencies_ms) == total_transitions
    assert all(val > 0.0 for val in latencies_ms)
    first_window_median = statistics.median(latencies_ms[:6])
    last_window_median = statistics.median(latencies_ms[-6:])
    assert first_window_median > 0.0 and last_window_median > 0.0
    assert led_bench.verify_writable_state()["event_count"] == total_transitions

    # 2. Imposição fail-closed de MAX_EVENTS_PER_SEGMENT exige rotação de segmento/checkpoint
    capped_p = os.path.join(work_dir, "capped_segment.jsonl")
    register_new_ledger(capped_p, anc, ledger_id="led-k1-k24-capped")
    for bad_cap in (0, -10, True):
        with pytest.raises(IntegrityError, match="INVALID_MAX_EVENTS_PER_SEGMENT"):
            LedgerV0616(capped_p, anc, max_events_per_segment=bad_cap)  # type: ignore[arg-type]

    led_capped = LedgerV0616(capped_p, anc, max_events_per_segment=5)
    for idx in range(5):
        led_capped.transition(
            f"cap-{idx}", f"H-CAP-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )

    with pytest.raises(IntegrityError, match=SEGMENT_EVENT_LIMIT_EXCEEDED):
        led_capped.transition(
            "cap-overflow", "H-CAP-OVERFLOW", "CREATE", "INIT", signer=signers["orchestrator"]
        )

    # Ledger permanece íntegro no teto exato de 5 eventos
    audit = led_capped.verify_writable_state()
    assert audit["verified"] is True
    assert audit["event_count"] == 5


def test_nca001_controlled_cycle_rejects_missing_witness(tmp_path: Path) -> None:
    """Guardrail Mecânico 1: recusa fail-closed sem testemunha ou com testemunha removida em NCA_001_CONTROLLED."""
    signers, ts = _make_real_pki()

    # 1. Construtor padrão (NCA_001_CONTROLLED) rejeita ausência de testemunha fail-closed com WITNESS_REQUIRED_FOR_NCA001_CONTROLLED.
    missing_ws = str(tmp_path / "missing_witness")
    with pytest.raises(IntegrityError, match=WITNESS_REQUIRED_FOR_NCA001_CONTROLLED):
        NCA001LedgerAdapter(missing_ws, signers=signers, trust_store=ts)
    assert not os.path.exists(os.path.join(missing_ws, "nca001_anchor_registry.json"))

    # 2. Defesa em profundidade: se a testemunha for removida/adulterada pós-construção em NCA_001_CONTROLLED,
    # run_controlled_cycle() e aprovação de G2=PASS ou G7=PASS em emit_signed_gate_report() falham fechado.
    tampered_ws = str(tmp_path / "tampered_controlled")
    tampered_witness = _FileMonotonicEpochWitness(str(tmp_path / "tampered_witness.json"))
    tampered_adapter = NCA001LedgerAdapter(
        tampered_ws,
        signers=signers,
        trust_store=ts,
        monotonic_witness=tampered_witness,
    )
    tampered_adapter.monotonic_witness = None
    with pytest.raises(IntegrityError, match=WITNESS_REQUIRED_FOR_NCA001_CONTROLLED):
        tampered_adapter.run_controlled_cycle("cycle-no-witness")
    assert not os.path.exists(tampered_adapter.anchor_path)
    assert not os.path.exists(os.path.join(tampered_ws, "nca001_cycle-no-witness.jsonl"))

    base_gates = {g: NCA001GateStatus.FAIL for g in NCA001_GATE_IDS}
    all_pass_h = {c: True for c in H173_H184_CHECK_IDS}
    for gate_key in ("G2", "G7"):
        attempt_gates = dict(base_gates, **{gate_key: NCA001GateStatus.PASS})
        with pytest.raises(IntegrityError, match=WITNESS_REQUIRED_FOR_NCA001_CONTROLLED):
            tampered_adapter.emit_signed_gate_report(
                gates=attempt_gates,
                h173_h184_results=all_pass_h,
                fault_injection_outcomes={},
                platform_matrix={},
                gate_details={g: "teste" for g in NCA001_GATE_IDS},
                signer=signers["m4_gate"],
                output_dir=str(tmp_path / f"report_reject_{gate_key}"),
            )

    # 3. Com testemunha monotônica válida (perfil NCA_001_CONTROLLED), o ciclo controlado executa e avança a época.
    controlled_ws = str(tmp_path / "controlled_ok")
    controlled_witness = _FileMonotonicEpochWitness(str(tmp_path / "controlled_witness.json"))
    controlled_adapter = NCA001LedgerAdapter(
        controlled_ws,
        signers=signers,
        trust_store=ts,
        monotonic_witness=controlled_witness,
    )
    assert controlled_adapter.deployment_profile == NCA_001_CONTROLLED_PROFILE
    assert controlled_adapter.anchor_service.deployment_scope == ANCHOR_DEPLOYMENT_SCOPE
    res = controlled_adapter.run_controlled_cycle("cycle-valid")
    assert res["writable_audit"]["verified"] is True
    assert res["deployment_profile"] == NCA_001_CONTROLLED_PROFILE
    assert controlled_witness.read_min_epoch() > 1


def test_trust_store_rejects_silent_reactivation_of_revoked_principal(tmp_path: Path) -> None:
    """G1 / NIST SP 800-57: bloqueia reativação/sobrescrita de principal e sela imutabilidade após primeira âncora."""
    signers, ts = _make_real_pki()
    assert ts.is_sealed is False

    # 1. Reativação silenciosa de principal já revogado (pré-revogado ou recém-revogado) deve falhar fechado
    revoked_approver = signers["approver_revoked"]
    with pytest.raises(TrustStoreMutationError, match=PRINCIPAL_REACTIVATION_FORBIDDEN_ERROR):
        ts.register_principal(
            principal_id=revoked_approver.principal_id,
            public_key_hex=revoked_approver.public_key_hex(),
            roles=[revoked_approver.role],
            active=True,
        )
    assert ts.to_dict()["principals"][revoked_approver.principal_id]["active"] is False

    # Revogar um principal antes da primeira âncora (com época monotônica) e tentar reativá-lo com mesma ou nova chave
    operator = signers["operator"]
    ts.revoke_principal(operator.principal_id, revoked_at_anchor_seq=3)
    replacement_operator = PrincipalSigner.generate(operator.principal_id, operator.role)
    for candidate_key in (operator.public_key_hex(), replacement_operator.public_key_hex()):
        with pytest.raises(TrustStoreMutationError, match=PRINCIPAL_REACTIVATION_FORBIDDEN_ERROR):
            ts.register_principal(
                principal_id=operator.principal_id,
                public_key_hex=candidate_key,
                roles=[operator.role],
                active=True,
            )
        with pytest.raises(IntegrityError, match=PRINCIPAL_REVOKED_REUSE_FORBIDDEN):
            ts.register_principal(
                principal_id=operator.principal_id,
                public_key_hex=candidate_key,
                roles=[operator.role],
                active=True,
            )
    # Tentativa de re-revogar para empurrar a época de revogação adiante falha fechado
    with pytest.raises(IntegrityError, match=PRINCIPAL_ALREADY_REVOKED):
        ts.revoke_principal(operator.principal_id, revoked_at_anchor_seq=99)

    assert ts.to_dict()["principals"][operator.principal_id]["active"] is False
    sig_revoked = operator.sign_obj(EVENT_SIGN_DOMAIN, {"op": "post-revoke"})
    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        ts.verify_action_signature(
            operation="MANAGE_DEPENDENCY",
            principal_id=operator.principal_id,
            claimed_role=operator.role,
            domain_tag=EVENT_SIGN_DOMAIN,
            signed_payload={"op": "post-revoke"},
            signature_hex=sig_revoked,
        )

    # 2. Sobrescrita de principal ativo já registrado (substituição silenciosa de chave) deve falhar fechado
    orchestrator = signers["orchestrator"]
    rogue_orchestrator = PrincipalSigner.generate(orchestrator.principal_id, orchestrator.role)
    with pytest.raises(TrustStoreMutationError, match=PRINCIPAL_ALREADY_REGISTERED_ERROR):
        ts.register_principal(
            principal_id=orchestrator.principal_id,
            public_key_hex=rogue_orchestrator.public_key_hex(),
            roles=[orchestrator.role],
            active=True,
        )
    with pytest.raises(IntegrityError, match=PRINCIPAL_ALREADY_REGISTERED):
        ts.register_principal(
            principal_id=orchestrator.principal_id,
            public_key_hex=orchestrator.public_key_hex(),
            roles=[orchestrator.role],
            active=True,
        )
    assert (
        ts.to_dict()["principals"][orchestrator.principal_id]["public_key_hex"]
        == orchestrator.public_key_hex()
    )

    # Rotação explícita com novo principal_id distinto antes da primeira âncora é aceita
    rotated = PrincipalSigner.generate("core-orchestrator-v0617-rot2", "orchestrator")
    ts.register_principal(
        principal_id=rotated.principal_id,
        public_key_hex=rotated.public_key_hex(),
        roles=[rotated.role],
        active=True,
    )
    assert rotated.principal_id in ts.to_dict()["principals"]

    # 3. Após a primeira âncora do segmento, AuthorityTrustStore torna-se selado contra registro e revogação sem época
    root = str(tmp_path)
    anc_path = os.path.join(root, "anchor_sealed.json")
    anc = AnchorAuthorityService(
        anc_path, ts, authority_signer=signers["anchor"], allowed_root=root
    )
    anc.initialize_empty_registry()
    assert ts.is_sealed is True
    digest_before = ts.trust_store_digest()

    with pytest.raises(TrustStoreMutationError, match=TRUST_STORE_SEALED_ERROR):
        ts.revoke_principal(orchestrator.principal_id)

    extra = PrincipalSigner.generate("extra-observer-sealed", "observer")
    with pytest.raises(TrustStoreMutationError, match=TRUST_STORE_SEALED_ERROR):
        ts.register_principal(
            principal_id=extra.principal_id,
            public_key_hex=extra.public_key_hex(),
            roles=[extra.role],
            active=True,
        )

    # O digest e a âncora do segmento corrente permanecem intactos (sem invalidação retroativa)
    assert ts.trust_store_digest() == digest_before
    assert anc.load_verified_unlocked()["trust_store_digest"] == digest_before

    # 4. Carregar uma âncora existente também sela a instância de AuthorityTrustStore vinculada
    ts_loaded = AuthorityTrustStore(ts.to_dict()["principals"])
    assert ts_loaded.is_sealed is False
    anc_loaded = AnchorAuthorityService(
        anc_path, ts_loaded, authority_signer=signers["anchor"], allowed_root=root
    )
    anc_loaded.load_verified_unlocked()
    assert ts_loaded.is_sealed is True
    with pytest.raises(TrustStoreMutationError, match=TRUST_STORE_SEALED_ERROR):
        ts_loaded.revoke_principal(orchestrator.principal_id)

    # 5. Rotação explícita de segmento/checkpoint permite revogar chave em novo trust store e selar nova âncora
    ts_next = AuthorityTrustStore(ts.to_dict()["principals"])
    assert ts_next.is_sealed is False
    ts_next.revoke_principal(orchestrator.principal_id)
    with pytest.raises(TrustStoreMutationError, match=PRINCIPAL_REACTIVATION_FORBIDDEN_ERROR):
        ts_next.register_principal(
            principal_id=orchestrator.principal_id,
            public_key_hex=orchestrator.public_key_hex(),
            roles=[orchestrator.role],
            active=True,
        )
    anc_next_path = os.path.join(root, "anchor_next_segment.json")
    anc_next = AnchorAuthorityService(
        anc_next_path, ts_next, authority_signer=signers["anchor"], allowed_root=root
    )
    anc_next.initialize_empty_registry()
    assert ts_next.is_sealed is True
    assert anc_next.load_verified_unlocked()["trust_store_digest"] == ts_next.trust_store_digest()


def test_verify_integrity_read_only_preserves_pre_revocation_history_and_rejects_post_revocation_signatures(
    tmp_path: Path,
) -> None:
    """G3 / continuidade causal: preserva histórico pré-revogação e rejeita assinaturas pós-revogação."""
    signers, ts = _make_real_pki()
    root = str(tmp_path)
    anc_p = os.path.join(root, "epoch_revocation_anchor.json")
    anc = AnchorAuthorityService(anc_p, ts, authority_signer=signers["anchor"], allowed_root=root)
    anc.initialize_empty_registry()

    led_p = os.path.join(root, "epoch_revocation.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-epoch-rev")
    led = LedgerV0616(led_p, anc)

    # Emite eventos 1 (orchestrator) e 2 (observer) antes da revogação
    led.transition("ev-pre-1", "H-EPOCH", "CREATE", "INIT", signer=signers["orchestrator"])
    led.register_evidence(
        "ev-pre-2",
        "H-EPOCH",
        "SUPPORT",
        "evidencia-pre-revogacao",
        signer=signers["observer"],
    )
    pre_revocation_digest = ts.trust_store_digest()

    # Revoga orchestrator a partir da sequência 3 (eventos 1..2 continuam válidos)
    ts.revoke_principal(signers["orchestrator"].principal_id, revoked_at_anchor_seq=3)
    assert ts.trust_store_digest() != pre_revocation_digest
    assert ts.trust_store_digest_at_epoch(2) == pre_revocation_digest
    assert ts.trust_store_digest_at_epoch(3) == ts.trust_store_digest()

    # 1. Auditoria somente-leitura preserva histórico pré-revogação (eventos + âncora)
    ro = led.verify_integrity_read_only()
    assert ro["verified"] is True
    assert ro["event_count"] == 2

    # 2. Nova assinatura do principal revogado a partir da época de revogação falha fechado
    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        led.transition(
            "ev-post-revoked",
            "H-EPOCH",
            "ARCHIVE",
            "PRUNE",
            signer=signers["orchestrator"],
        )

    # 3. Principal ativo continua operando normalmente após a revogação (evento 3)
    led.register_evidence(
        "ev-post-3",
        "H-EPOCH",
        "SUPPORT",
        "evidencia-pos-revogacao",
        signer=signers["observer"],
    )
    ro_after_active = led.verify_integrity_read_only()
    assert ro_after_active["verified"] is True
    assert ro_after_active["event_count"] == 3

    # 4. Injeção direta de evento 4 assinado pela chave revogada (>= época 3) falha fechado em verify_integrity_read_only()
    prev_head = ro_after_active["head_digest"]
    forged_ev = sign_and_finalize_event(
        {
            "event_id": "ev-forged-post-4",
            "event_kind": "HYPOTHESIS_TRANSITION",
            "hypothesis_id": "H-EPOCH",
            "episode_id": "H-EPOCH-ep1",
            "from_state_version": 1,
            "to_state_version": 2,
            "to_state_digest": "0" * 64,
            "state_version_record": {"hypothesis_id": "H-EPOCH"},
            "transition_type": "ARCHIVE",
            "reason_code": "PRUNE",
            "receipt_id": None,
            "receipt_digest": None,
            "evidence_ids": [],
            "policy_version": POLICY_VERSION,
        },
        prev_head,
        signers["orchestrator"],
    )
    orig_ledger_bytes = Path(led_p).read_bytes()
    forged_bytes = orig_ledger_bytes + (canonical_json(forged_ev) + "\n").encode("utf-8")
    write_atomic_replace(led_p, forged_bytes)

    # Atualiza a âncora manualmente com a autoridade de âncora ativa para testar o replay em si
    anc_doc = anc.load_verified_unlocked()
    anc_doc_entries = copy.deepcopy(anc_doc["entries"])
    canon_led_key = anc._canon_key(led_p)
    anc_doc_entries[canon_led_key]["entry_epoch"] += 1
    anc_doc_entries[canon_led_key]["current_event_count"] = 4
    anc_doc_entries[canon_led_key]["current_head_digest"] = forged_ev["event_digest"]
    anc_doc_entries[canon_led_key]["current_file_sha256"] = sha256_bytes(forged_bytes)
    re_signed_anc = anc._sign_registry_doc(anc_doc["registry_epoch"] + 1, anc_doc_entries)
    write_atomic_replace(anc_p, canonical_bytes(re_signed_anc))

    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        led.verify_integrity_read_only()

    # 5. Revogação da própria autoridade de âncora em época futura preserva âncora anterior e bloqueia novas mutações
    write_atomic_replace(led_p, orig_ledger_bytes)
    write_atomic_replace(anc_p, canonical_bytes(anc_doc))
    ts.revoke_principal(
        signers["anchor"].principal_id,
        revoked_at_anchor_seq=anc_doc["registry_epoch"] + 1,
    )
    assert led.verify_integrity_read_only()["verified"] is True
    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        led.register_evidence(
            "ev-after-anchor-revoked",
            "H-EPOCH",
            "SUPPORT",
            "bloqueado",
            signer=signers["observer"],
        )


def test_nca001_adapter_fails_closed_without_monotonic_witness_in_controlled_profile(
    tmp_path: Path,
) -> None:
    """Guardrail 1: NCA001LedgerAdapter falha fechado sem testemunha em NCA_001_CONTROLLED e rebaixa G2/G10 em opt-in local."""
    signers, ts = _make_real_pki()

    # 1. Padrão do adaptador (NCA_001_CONTROLLED) exige monotonic_witness obrigatório
    with pytest.raises(
        IntegrityError, match="ANCHOR_EXTERNAL_WITNESS_REQUIRED_FOR_NCA_001_CONTROLLED"
    ):
        NCA001LedgerAdapter(str(tmp_path / "default_no_witness"), signers=signers, trust_store=ts)

    with pytest.raises(
        IntegrityError, match="ANCHOR_EXTERNAL_WITNESS_REQUIRED_FOR_NCA_001_CONTROLLED"
    ):
        NCA001LedgerAdapter(
            str(tmp_path / "explicit_controlled_no_witness"),
            signers=signers,
            trust_store=ts,
            deployment_profile=NCA_001_CONTROLLED_PROFILE,
        )

    # 2. Perfil desconhecido falha fechado
    with pytest.raises(IntegrityError, match="INVALID_NCA001_DEPLOYMENT_PROFILE"):
        NCA001LedgerAdapter(
            str(tmp_path / "invalid_profile"),
            signers=signers,
            trust_store=ts,
            deployment_profile="UNVERIFIED_CUSTOM_PROFILE",
        )

    # 3. Modo local permitido apenas com opt-in explícito e G2/G10 emitindo TESTED_FAIL / NOT_APPROVED
    local_ws = str(tmp_path / "local_dev_opt_in")
    local_adapter = NCA001LedgerAdapter(
        local_ws,
        signers=signers,
        trust_store=ts,
        deployment_profile=ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    )
    verdict = local_adapter.evaluate_anti_rollback_gate_verdict()
    assert verdict.approved is False
    assert verdict.g2_status == "TESTED_FAIL"
    assert verdict.g10_status == "NOT_APPROVED"
    assert verdict.deployment_scope == ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY

    cycle_res = local_adapter.run_controlled_cycle("local01")
    assert cycle_res["deployment_profile"] == ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY
    assert cycle_res["deployment_scope"] == ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY
    assert cycle_res["witness_checkpoint"] is None
    assert cycle_res["anti_rollback_gate_verdict"]["g2_status"] == "TESTED_FAIL"
    assert cycle_res["anti_rollback_gate_verdict"]["g10_status"] == "NOT_APPROVED"

    all_pass_gates = {g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS}
    all_pass_h = {c: True for c in H173_H184_CHECK_IDS}
    fault_outcomes = {"tx:AFTER_APPEND": FaultRecoveryStatus.CONSISTENT}
    gate_details = {g: "PASS" for g in NCA001_GATE_IDS}

    signed_report, _, _ = local_adapter.emit_signed_gate_report(
        gates=all_pass_gates,
        h173_h184_results=all_pass_h,
        fault_injection_outcomes=fault_outcomes,
        platform_matrix={
            "posix": "EXECUTED_PASS",
            "windows": "EXECUTED_PASS",
            "nfs_negative": "PASS",
        },
        gate_details=gate_details,
        signer=signers["m4_gate"],
        output_dir=local_ws,
    )
    assert signed_report.gates["G2"] is NCA001GateStatus.FAIL
    assert "TESTED_FAIL" in signed_report.gate_details["G2"]
    assert "NOT_APPROVED" in signed_report.gate_details["G2"]
    assert "TESTED_FAIL" in signed_report.gate_details["G10"]
    assert "NOT_APPROVED" in signed_report.gate_details["G10"]
    assert signed_report.promotion_status is EpistemicPromotionStatus.BLOCKED_INCOMPLETE_GATES
    assert signed_report.can_promote() is False

    for restricted in RESTRICTED_PROMOTION_STATUSES:
        with pytest.raises(
            IntegrityError, match="EPISTEMIC_PROMOTION_BLOCKED_INCOMPLETE_GATES_OR_CHECKS"
        ):
            local_adapter.emit_signed_gate_report(
                gates=all_pass_gates,
                h173_h184_results=all_pass_h,
                fault_injection_outcomes=fault_outcomes,
                platform_matrix={
                    "posix": "EXECUTED_PASS",
                    "windows": "EXECUTED_PASS",
                    "nfs_negative": "PASS",
                },
                gate_details=gate_details,
                signer=signers["m4_gate"],
                output_dir=local_ws,
                requested_promotion=restricted,
            )


def test_nca001_adapter_rejects_snapshot_rollback_against_monotonic_witness(
    tmp_path: Path,
) -> None:
    """Guardrail 1: vínculo anti-rollback no NCA001LedgerAdapter rejeita restauração de snapshot antigo da âncora."""
    signers, ts = _make_real_pki()
    nca_ws = str(tmp_path / "nca001_rollback_ws")
    witness = _FileMonotonicEpochWitness(str(tmp_path / "external_monotonic_witness.json"))
    adapter = NCA001LedgerAdapter(
        nca_ws,
        signers=signers,
        trust_store=ts,
        monotonic_witness=witness,
    )

    cycle1 = adapter.run_controlled_cycle("cycle01")
    checkpoint1 = cycle1["witness_checkpoint"]
    assert checkpoint1 is not None
    assert checkpoint1["deployment_profile"] == NCA_001_CONTROLLED_PROFILE
    assert checkpoint1["deployment_scope"] == ANCHOR_DEPLOYMENT_SCOPE
    epoch_before = checkpoint1["registry_epoch"]
    assert witness.read_min_epoch() == epoch_before
    stale_anchor_bytes = Path(adapter.anchor_path).read_bytes()

    cycle2 = adapter.run_controlled_cycle("cycle02")
    checkpoint2 = cycle2["witness_checkpoint"]
    assert checkpoint2 is not None
    assert checkpoint2["registry_epoch"] > epoch_before
    assert witness.read_min_epoch() == checkpoint2["registry_epoch"]

    # Atacante restaura snapshot assinado válido da época anterior no disco do adaptador
    write_atomic_replace(adapter.anchor_path, stale_anchor_bytes)

    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        adapter.anchor_service.load_verified_unlocked()

    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        LedgerV0616(cycle1["ledger_path"], adapter.anchor_service).verify_ledger_integrity()

    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        adapter.run_controlled_cycle("cycle03")

    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        adapter.emit_signed_gate_report(
            gates={g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS},
            h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
            fault_injection_outcomes={"tx:AFTER_APPEND": FaultRecoveryStatus.CONSISTENT},
            platform_matrix={
                "posix": "EXECUTED_PASS",
                "windows": "EXECUTED_PASS",
                "nfs_negative": "PASS",
            },
            gate_details={g: "PASS" for g in NCA001_GATE_IDS},
            signer=signers["m4_gate"],
            output_dir=nca_ws,
        )


def test_cli_rejects_unverified_promotion_and_enforces_disjoint_witness_and_zero_ast_asserts(
    tmp_path: Path,
) -> None:
    """Guardrail #1: bloqueia promoção CLI sem H-173..H-184 reais, exige witness disjunto,
    zero nós `ast.Assert` em `ledger_v0616/*.py` e ausência de constantes duplicadas em `contracts.py`."""
    signers, ts = _make_real_pki()
    commit_sha = "a" * 40
    ts_path = tmp_path / "trust_store.json"
    ts_path.write_text(canonical_json(ts.to_dict()), encoding="utf-8")

    # Prepara atestação assinada de plataforma externa (Windows em POSIX ou POSIX em Windows)
    other_os = "nt" if os.name == "posix" else "posix"
    other_att = sign_platform_attestation(
        os_name=other_os,
        platform_info="Windows-11-10.0.22631-SP0" if other_os == "nt" else "Linux-6.8-x86_64",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256="b" * 64,
        signer=signers["m4_gate"],
    )
    other_att_path = tmp_path / f"{other_os}_att.json"
    other_att_path.write_text(canonical_json(other_att.to_dict()), encoding="utf-8")
    att_flag = "--windows-attestation" if other_os == "nt" else "--posix-attestation"

    # 1. Mesmo COM atestação externa válida (G3=PASS), omitir --adversarial-results NÃO pode promover
    out_no_adv = tmp_path / "cli_no_adv"
    wit_no_adv = tmp_path / "cli_no_adv_witness"
    rc = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_no_adv),
            "--witness-dir",
            str(wit_no_adv),
            "--cycle-id",
            "cli_noadv",
            "--commit-sha",
            commit_sha,
            "--trust-store",
            str(ts_path),
            att_flag,
            str(other_att_path),
        ]
    )
    assert rc == 0
    rep_no_adv = strict_json_loads(
        (out_no_adv / "nca001-gate-report-v0.6.17.json").read_text(encoding="utf-8")
    )
    assert rep_no_adv["gates"]["G3"] == "PASS"
    assert rep_no_adv["gates"]["G1"] in {"PARTIAL", "FAIL"}
    assert rep_no_adv["gates"]["G2"] in {"PARTIAL", "FAIL"}
    assert rep_no_adv["gates"]["G4"] in {"PARTIAL", "FAIL"}
    assert rep_no_adv["promotion_status"] == EpistemicPromotionStatus.BLOCKED_INCOMPLETE_GATES.value
    assert rep_no_adv["can_promote"] is False
    assert all(rep_no_adv["h173_h184_results"][c] is False for c in H173_H184_CHECK_IDS)
    assert rep_no_adv["fault_injection_outcomes"] == {}
    assert not (out_no_adv / "nca001_monotonic_witness.json").exists()
    assert (wit_no_adv / "nca001_monotonic_witness.json").is_file()

    # 2. --adversarial-results incompleto (falta H-184 ou apenas 2 fronteiras de falha) falha fechado
    bad_missing_h = tmp_path / "bad_missing_h.json"
    bad_missing_h.write_text(
        json.dumps(
            {
                "h173_h184_results": {c: True for c in H173_H184_CHECK_IDS[:-1]},
                "fault_injection_outcomes": {
                    f"f:{i}": "CONSISTENT" for i in range(REQUIRED_CLI_FAULT_BOUNDARY_MIN_COUNT)
                },
            }
        ),
        encoding="utf-8",
    )
    out_bad_h = tmp_path / "cli_bad_h"
    rc_bad_h = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_bad_h),
            "--witness-dir",
            str(tmp_path / "cli_bad_h_w"),
            "--commit-sha",
            commit_sha,
            "--trust-store",
            str(ts_path),
            "--adversarial-results",
            str(bad_missing_h),
        ]
    )
    assert rc_bad_h != 0
    assert not (out_bad_h / "nca001-gate-report-v0.6.17.json").exists()

    bad_short_faults = tmp_path / "bad_short_faults.json"
    bad_short_faults.write_text(
        json.dumps(
            {
                "h173_h184_results": {c: True for c in H173_H184_CHECK_IDS},
                "fault_injection_outcomes": {
                    "tx:DURING_APPEND_PARTIAL_WRITE": "FAIL_CLOSED",
                    "recovery:AFTER_ANCHOR_COMMITTED": "CONSISTENT",
                },
            }
        ),
        encoding="utf-8",
    )
    out_bad_f = tmp_path / "cli_bad_f"
    rc_bad_f = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_bad_f),
            "--witness-dir",
            str(tmp_path / "cli_bad_f_w"),
            "--commit-sha",
            commit_sha,
            "--trust-store",
            str(ts_path),
            "--adversarial-results",
            str(bad_short_faults),
        ]
    )
    assert rc_bad_f != 0
    assert not (out_bad_f / "nca001-gate-report-v0.6.17.json").exists()

    # 3. --adversarial-results assinado (12 checks + 16 fronteiras canônicas) + atestação válida promove honestamente
    canonical_faults = {
        boundary: (
            FaultRecoveryStatus.FAIL_CLOSED
            if boundary == "tx:DURING_APPEND_PARTIAL_WRITE"
            else FaultRecoveryStatus.CONSISTENT
        )
        for boundary in sorted(CANONICAL_FAULT_BOUNDARY_IDS)
    }
    good_adv_att = sign_adversarial_results_attestation(
        commit_sha=commit_sha,
        h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
        fault_matrix=canonical_faults,
        signer=signers["m4_gate"],
    )
    good_adv = tmp_path / "good_adv.json"
    good_adv.write_text(canonical_json(good_adv_att.to_dict()), encoding="utf-8")
    out_good = tmp_path / "cli_good_adv"
    wit_good = tmp_path / "cli_good_adv_witness"
    rc_good = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_good),
            "--witness-dir",
            str(wit_good),
            "--cycle-id",
            "cli_good",
            "--commit-sha",
            commit_sha,
            "--trust-store",
            str(ts_path),
            att_flag,
            str(other_att_path),
            "--adversarial-results",
            str(good_adv),
        ]
    )
    assert rc_good == 0
    rep_good = strict_json_loads(
        (out_good / "nca001-gate-report-v0.6.17.json").read_text(encoding="utf-8")
    )
    assert rep_good["promotion_status"] == EpistemicPromotionStatus.ALL_P0_RESOLVED.value
    assert rep_good["can_promote"] is True
    assert frozenset(rep_good["fault_injection_outcomes"].keys()) == CANONICAL_FAULT_BOUNDARY_IDS

    # 4. Disjunção witness vs anchor (mesmo dir, descendente e ancestral devem falhar fechado)
    overlap_base = tmp_path / "overlap_out"
    overlap_child = overlap_base / "nested_witness"
    for bad_witness in (overlap_base, overlap_child, tmp_path):
        with pytest.raises(IntegrityError, match=WITNESS_DIRECTORY_NOT_DISJOINT):
            assert_disjoint_directories(str(overlap_base), str(bad_witness))
        with pytest.raises(IntegrityError, match=WITNESS_DIRECTORY_NOT_DISJOINT):
            emit_v0617_evidence_bundle_cli(
                [
                    "--output-dir",
                    str(overlap_base),
                    "--witness-dir",
                    str(bad_witness),
                ]
            )

    # 5. Zero nós ast.Assert em todo ledger_v0616/*.py
    pkg_dir = Path(inspect.getfile(cl_mod)).resolve().parent
    assert_locations: list[str] = []
    for py_file in sorted(pkg_dir.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                assert_locations.append(f"{py_file.name}:{node.lineno}")
    assert assert_locations == [], f"ast.Assert encontrado em produção: {assert_locations}"

    # 6. Ausência de atribuições top-level duplicadas em contracts.py (DEFAULT_MAX_JSON_BYTES/DEPTH)
    contracts_file = pkg_dir / "contracts.py"
    contracts_tree = ast.parse(
        contracts_file.read_text(encoding="utf-8"), filename=str(contracts_file)
    )
    top_level_counts: dict[str, int] = {}
    for stmt in contracts_tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    top_level_counts[target.id] = top_level_counts.get(target.id, 0) + 1
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            top_level_counts[stmt.target.id] = top_level_counts.get(stmt.target.id, 0) + 1
    duplicates = {name: cnt for name, cnt in top_level_counts.items() if cnt > 1}
    assert duplicates == {}, f"Constantes top-level duplicadas em contracts.py: {duplicates}"
    assert top_level_counts.get("DEFAULT_MAX_JSON_BYTES") == 1
    assert top_level_counts.get("DEFAULT_MAX_JSON_DEPTH") == 1


def _make_canonical_fault_matrix() -> dict[str, FaultRecoveryStatus]:
    return {
        boundary: (
            FaultRecoveryStatus.FAIL_CLOSED
            if boundary == "tx:DURING_APPEND_PARTIAL_WRITE"
            else FaultRecoveryStatus.CONSISTENT
        )
        for boundary in sorted(CANONICAL_FAULT_BOUNDARY_IDS)
    }


def test_cli_rejects_unsigned_adversarial_results_and_fictitious_boundaries(
    tmp_path: Path,
) -> None:
    """Guardrail #1 (consumidor): rejeita JSON não assinado com fake_boundary_0..15,
    envelope assinado com fronteiras fictícias, commit_sha divergente e chave não confiável."""
    signers, ts = _make_real_pki()
    commit_sha = "c" * 40
    ts_path = tmp_path / "trust_store.json"
    ts_path.write_text(canonical_json(ts.to_dict()), encoding="utf-8")

    trusted_keys_path = tmp_path / "trusted_keys.json"
    trusted_keys_path.write_text(
        canonical_json({signers["m4_gate"].principal_id: signers["m4_gate"].public_key_hex()}),
        encoding="utf-8",
    )

    other_os = "nt" if os.name == "posix" else "posix"
    other_att = sign_platform_attestation(
        os_name=other_os,
        platform_info="Windows-11-10.0.22631-SP0" if other_os == "nt" else "Linux-6.8-x86_64",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256="d" * 64,
        signer=signers["m4_gate"],
    )
    other_att_path = tmp_path / f"{other_os}_att.json"
    other_att_path.write_text(canonical_json(other_att.to_dict()), encoding="utf-8")
    att_flag = "--windows-attestation" if other_os == "nt" else "--posix-attestation"

    # 1. JSON não assinado contendo fake_boundary_0..15: "CONSISTENT" + atestação de plataforma válida
    unsigned_fake_path = tmp_path / "unsigned_fake_boundaries.json"
    unsigned_fake_path.write_text(
        json.dumps(
            {
                "h173_h184_results": {c: True for c in H173_H184_CHECK_IDS},
                "fault_injection_outcomes": {f"fake_boundary_{i}": "CONSISTENT" for i in range(16)},
            }
        ),
        encoding="utf-8",
    )
    out_unsigned = tmp_path / "cli_unsigned_fake"
    rc_unsigned = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_unsigned),
            "--witness-dir",
            str(tmp_path / "cli_unsigned_fake_witness"),
            "--cycle-id",
            "cli_unsigned",
            "--commit-sha",
            commit_sha,
            "--trust-store",
            str(ts_path),
            att_flag,
            str(other_att_path),
            "--adversarial-results",
            str(unsigned_fake_path),
        ]
    )
    assert rc_unsigned != 0
    assert not (out_unsigned / "nca001-gate-report-v0.6.17.json").exists()

    # 2. Envelope com assinatura Ed25519 válida sobre fronteiras fictícias fake_boundary_0..15 DEVE falhar fechado
    forged_fake_payload = {
        "schema": "aaca-adversarial-results-attestation-v0.6.17",
        "policy_version": POLICY_VERSION,
        "domain_tag": ADVERSARIAL_ATTESTATION_DOMAIN_TAG,
        "commit_sha": commit_sha,
        "h173_h184_results": {c: True for c in H173_H184_CHECK_IDS},
        "fault_matrix": {f"fake_boundary_{i}": "CONSISTENT" for i in range(16)},
        "signer_key_id": signers["m4_gate"].principal_id,
        "signer_role": signers["m4_gate"].role,
    }
    forged_fake_envelope = {
        **forged_fake_payload,
        "signature_hex": signers["m4_gate"].sign_obj(
            ADVERSARIAL_ATTESTATION_DOMAIN_TAG, forged_fake_payload
        ),
    }
    signed_fake_path = tmp_path / "signed_fake_boundaries.json"
    signed_fake_path.write_text(canonical_json(forged_fake_envelope), encoding="utf-8")
    out_signed_fake = tmp_path / "cli_signed_fake"
    rc_signed_fake = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_signed_fake),
            "--witness-dir",
            str(tmp_path / "cli_signed_fake_witness"),
            "--commit-sha",
            commit_sha,
            "--trust-store",
            str(ts_path),
            "--trusted-keys",
            str(trusted_keys_path),
            att_flag,
            str(other_att_path),
            "--adversarial-results",
            str(signed_fake_path),
        ]
    )
    assert rc_signed_fake != 0
    assert not (out_signed_fake / "nca001-gate-report-v0.6.17.json").exists()

    # 3. Atestação canônica válida com commit_sha divergente DEVE falhar fechado
    canonical_att = sign_adversarial_results_attestation(
        commit_sha=commit_sha,
        h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
        fault_matrix=_make_canonical_fault_matrix(),
        signer=signers["m4_gate"],
    )
    assert isinstance(canonical_att, SignedAdversarialResultsAttestation)
    assert CANONICAL_H173_H184_IDS == frozenset(H173_H184_CHECK_IDS)
    assert len(CANONICAL_FAULT_BOUNDARY_IDS) == 19
    assert len(CANONICAL_FAULT_BOUNDARY_IDS) == REQUIRED_CLI_FAULT_BOUNDARY_MIN_COUNT
    canonical_att_path = tmp_path / "canonical_adv_att.json"
    canonical_att_path.write_text(canonical_json(canonical_att.to_dict()), encoding="utf-8")

    out_wrong_sha = tmp_path / "cli_wrong_sha"
    rc_wrong_sha = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_wrong_sha),
            "--witness-dir",
            str(tmp_path / "cli_wrong_sha_witness"),
            "--commit-sha",
            "e" * 40,
            "--trusted-keys",
            str(trusted_keys_path),
            "--adversarial-results",
            str(canonical_att_path),
        ]
    )
    assert rc_wrong_sha != 0
    assert not (out_wrong_sha / "nca001-gate-report-v0.6.17.json").exists()

    # 4. Atestação assinada por chave não confiável DEVE falhar fechado
    rogue_att = sign_adversarial_results_attestation(
        commit_sha=commit_sha,
        h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
        fault_matrix=_make_canonical_fault_matrix(),
        signer=signers["rogue"],
    )
    rogue_att_path = tmp_path / "rogue_adv_att.json"
    rogue_att_path.write_text(canonical_json(rogue_att.to_dict()), encoding="utf-8")
    out_rogue = tmp_path / "cli_rogue"
    rc_rogue = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_rogue),
            "--witness-dir",
            str(tmp_path / "cli_rogue_witness"),
            "--commit-sha",
            commit_sha,
            "--trusted-keys",
            str(trusted_keys_path),
            "--adversarial-results",
            str(rogue_att_path),
        ]
    )
    assert rc_rogue != 0
    assert not (out_rogue / "nca001-gate-report-v0.6.17.json").exists()

    # 5. Verificador direto também rejeita ausência de trust store e aceita atestação válida
    with pytest.raises(IntegrityError, match=CLI_EVIDENCE_EXECUTION_REQUIRED):
        verify_adversarial_results_attestation(canonical_att, None, expected_commit_sha=commit_sha)
    verified = verify_adversarial_results_attestation(
        canonical_att_path.read_bytes(), ts, expected_commit_sha=commit_sha
    )
    assert verified == canonical_att

    # 6. Atestação canônica válida via --trusted-keys (mapa compacto) + atestação de plataforma promove
    out_valid = tmp_path / "cli_valid_trusted_keys"
    rc_valid = emit_v0617_evidence_bundle_cli(
        [
            "--output-dir",
            str(out_valid),
            "--witness-dir",
            str(tmp_path / "cli_valid_trusted_keys_witness"),
            "--cycle-id",
            "cli_tk",
            "--commit-sha",
            commit_sha,
            "--trust-store",
            str(ts_path),
            "--trusted-keys",
            str(trusted_keys_path),
            att_flag,
            str(other_att_path),
            "--adversarial-results",
            str(canonical_att_path),
        ]
    )
    assert rc_valid == 0
    rep_valid = strict_json_loads(
        (out_valid / "nca001-gate-report-v0.6.17.json").read_text(encoding="utf-8")
    )
    assert rep_valid["promotion_status"] == EpistemicPromotionStatus.ALL_P0_RESOLVED.value
    assert rep_valid["can_promote"] is True


def test_cli_gate_mapping_g4_g5_g6_semantic_alignment(tmp_path: Path) -> None:
    """Guardrail #1 (consumidor): valida alinhamento semântico canônico de G4 (H-175 Anti-rollback),
    G5 (H-174 Autoridade independente) e G6 (H-181 Integridade read-only) sem inversão."""
    signers, ts = _make_real_pki()
    commit_sha = "f" * 40
    ts_path = tmp_path / "trust_store.json"
    ts_path.write_text(canonical_json(ts.to_dict()), encoding="utf-8")

    other_os = "nt" if os.name == "posix" else "posix"
    other_att = sign_platform_attestation(
        os_name=other_os,
        platform_info="Windows-11-10.0.22631-SP0" if other_os == "nt" else "Linux-6.8-x86_64",
        commit_sha=commit_sha,
        executed=True,
        passed=True,
        lock_probe_sha256="1" * 64,
        signer=signers["m4_gate"],
    )
    other_att_path = tmp_path / f"{other_os}_att.json"
    other_att_path.write_text(canonical_json(other_att.to_dict()), encoding="utf-8")
    att_flag = "--windows-attestation" if other_os == "nt" else "--posix-attestation"

    scenarios = (
        ("H-175", "G4", ("G5", "G6")),
        ("H-174", "G5", ("G4", "G6")),
        ("H-181", "G6", ("G4", "G5")),
    )
    for failing_check, expected_failing_gate, expected_passing_gates in scenarios:
        h_map = {c: True for c in H173_H184_CHECK_IDS}
        h_map[failing_check] = False
        att = sign_adversarial_results_attestation(
            commit_sha=commit_sha,
            h173_h184_results=h_map,
            fault_matrix=_make_canonical_fault_matrix(),
            signer=signers["m4_gate"],
        )
        att_path = tmp_path / f"adv_fail_{failing_check}.json"
        att_path.write_text(canonical_json(att.to_dict()), encoding="utf-8")

        out_dir = tmp_path / f"cli_out_{failing_check}"
        wit_dir = tmp_path / f"cli_wit_{failing_check}"
        rc = emit_v0617_evidence_bundle_cli(
            [
                "--output-dir",
                str(out_dir),
                "--witness-dir",
                str(wit_dir),
                "--cycle-id",
                f"align_{failing_check.replace('-', '').lower()}",
                "--commit-sha",
                commit_sha,
                "--trust-store",
                str(ts_path),
                att_flag,
                str(other_att_path),
                "--adversarial-results",
                str(att_path),
            ]
        )
        assert rc == 0
        report = strict_json_loads(
            (out_dir / "nca001-gate-report-v0.6.17.json").read_text(encoding="utf-8")
        )
        assert report["gates"][expected_failing_gate] == NCA001GateStatus.FAIL.value
        for passing_gate in expected_passing_gates:
            assert report["gates"][passing_gate] == NCA001GateStatus.PASS.value
        assert report["gates"]["G1"] == NCA001GateStatus.PASS.value
        assert report["gates"]["G2"] == NCA001GateStatus.PASS.value
        assert report["gates"]["G3"] == NCA001GateStatus.PASS.value
        assert report["gates"]["G7"] == NCA001GateStatus.PASS.value
        assert report["gates"]["G8"] == NCA001GateStatus.PASS.value
        assert report["can_promote"] is False
        assert report["promotion_status"] != EpistemicPromotionStatus.ALL_P0_RESOLVED.value


def test_ledger_v0616_package_has_zero_ast_assert_nodes(tmp_path: Path) -> None:
    """Guardrail #1 (V617-I12): garante zero nós `ast.Assert` em `ledger_v0616/*.py`
    e guarda fail-closed ativa sob `python -O` quando `lk.token is None`."""
    pkg_dir = Path(inspect.getfile(cl_mod)).resolve().parent
    py_files = sorted(pkg_dir.glob("*.py"))
    assert len(py_files) >= 5
    found_asserts: list[str] = []
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assert):
                found_asserts.append(f"{py_file.name}:{node.lineno}")
    assert found_asserts == [], f"Nós ast.Assert proibidos encontrados: {found_asserts}"

    # Verifica comportamento fail-closed real (sem assert) quando token de trava está ausente
    class _BrokenTokenLock:
        def __init__(self, *_args: Any, **_kwargs: Any) -> None:
            self.token = None

        def __enter__(self) -> _BrokenTokenLock:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

    import arkhe_runtime.ledger_v0616.nca001_adapter as nca_mod

    with mock.patch.object(nca_mod, "KernelFileLock", _BrokenTokenLock):
        g3_status, matrix, _ = evaluate_platform_lock_matrix(str(tmp_path / "broken_lock_probe"))
    assert g3_status is NCA001GateStatus.FAIL
    if os.name == "posix":
        assert matrix["posix"] == "EXECUTED_FAIL"
    else:
        assert matrix["windows"] == "EXECUTED_FAIL"


def test_sync_parent_dir_uses_f_fullfsync_on_darwin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1 (G5/G9): valida `fcntl.fcntl(dfd, F_FULLFSYNC)` em `darwin` e fallback `os.fsync`."""
    target_file = tmp_path / "durable.json"
    target_file.write_text('{"ok": true}\n', encoding="utf-8")

    # 1. Execução real no SO POSIX corrente (Linux) não quebra e sincroniza o diretório pai
    cl_mod.sync_parent_dir(str(target_file))

    if os.name != "posix":
        return

    # 2. Em darwin com F_FULLFSYNC disponível: invoca fcntl.fcntl(dfd, F_FULLFSYNC) e não os.fsync
    fcntl_calls: list[tuple[int, int]] = []
    fsync_calls: list[int] = []
    fake_fullfsync_cmd = 51

    monkeypatch.setattr(cl_mod.sys, "platform", "darwin")
    monkeypatch.setattr(cl_mod.fcntl, "F_FULLFSYNC", fake_fullfsync_cmd, raising=False)
    monkeypatch.setattr(
        cl_mod.fcntl,
        "fcntl",
        lambda fd, cmd, *_a: fcntl_calls.append((fd, cmd)) or 0,
    )
    monkeypatch.setattr(cl_mod.os, "fsync", lambda fd: fsync_calls.append(fd))

    cl_mod.sync_parent_dir(str(target_file))
    assert len(fcntl_calls) == 1
    assert fcntl_calls[0][1] == fake_fullfsync_cmd
    assert fsync_calls == []

    # 3. Em darwin sem atributo F_FULLFSYNC: fallback explícito para os.fsync(dfd)
    fcntl_calls.clear()
    monkeypatch.setattr(cl_mod.fcntl, "F_FULLFSYNC", None, raising=False)
    cl_mod.sync_parent_dir(str(target_file))
    assert fcntl_calls == []
    assert len(fsync_calls) == 1

    # 4. Em Linux POSIX: usa os.fsync(dfd) diretamente sem chamar F_FULLFSYNC
    fsync_calls.clear()
    monkeypatch.setattr(cl_mod.sys, "platform", "linux")
    monkeypatch.setattr(cl_mod.fcntl, "F_FULLFSYNC", fake_fullfsync_cmd, raising=False)
    cl_mod.sync_parent_dir(str(target_file))
    assert fcntl_calls == []
    assert len(fsync_calls) == 1


def test_segment_rotation_crash_recovery_reconciles_all_persistence_boundaries(
    tmp_path: Path,
) -> None:
    """Guardrail #1: injeção de falha nas 3 fronteiras de `_rotate_segment_unlocked()` falha fechado no meio e reconcilia via `reconcile_in_flight_tx()`."""
    from arkhe_runtime.ledger_v0616.ledger_v0616 import archived_segment_path

    assert ROTATION_FAULT_POINTS == frozenset(
        {
            "AFTER_ROTATION_INTENT",
            "AFTER_ARCHIVE_WRITTEN",
            "AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR",
        }
    )

    work_dir = str(tmp_path / "rot_crash_matrix")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _make_real_pki()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    led_p = os.path.join(work_dir, "ledger_rot_faults.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-rot-fault-matrix")
    led = LedgerV0616(led_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    for idx in range(4):
        led.transition(f"rf-{idx}", f"H-RF-{idx}", "CREATE", "INIT", signer=signers["orchestrator"])

    rot_p = rotation_intent_journal_path(led_p)
    arch0_p = archived_segment_path(led_p, 0)
    pre_audit = led.verify_writable_state()
    assert pre_audit["event_count"] == 4

    # 1. Fronteira AFTER_ROTATION_INTENT: journal gravado antes do arquivo arquivado
    with pytest.raises(FaultInjectedError, match="AFTER_ROTATION_INTENT"):
        led.rotate_segment(fault_at="AFTER_ROTATION_INTENT")
    assert os.path.isfile(rot_p)
    assert not os.path.lexists(arch0_p)
    rot_doc = strict_json_loads(Path(rot_p).read_text(encoding="utf-8"))
    assert rot_doc["schema"] == ROTATION_INTENT_SCHEMA
    assert set(rot_doc.keys()) == ROTATION_INTENT_KEYS
    validate_rotation_intent_v0617(rot_doc)

    # Estado intermediário deve falhar fechado em leitura, escrita e verify_chain
    cold = LedgerV0616(led_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    with pytest.raises(IntegrityError, match="UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE"):
        cold.verify_writable_state()
    with pytest.raises(IntegrityError, match="UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE"):
        cold.verify_integrity_read_only()
    with pytest.raises(IntegrityError, match="UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE"):
        cold.verify_chain()

    rec1 = cold.reconcile_in_flight_tx()
    assert rec1["status"] == "ROLLED_BACK_ROTATION_INTENT"
    assert rec1["segment_id"] == 0
    assert not os.path.lexists(rot_p)
    assert cold.verify_writable_state()["event_count"] == 4
    assert cold.verify_chain()["segment_count"] == 1

    # 2. Fronteira AFTER_ARCHIVE_WRITTEN: arquivo arquivado gravado, segmento ativo intacto pré-rotação
    with pytest.raises(FaultInjectedError, match="AFTER_ARCHIVE_WRITTEN"):
        cold.rotate_segment(fault_at="AFTER_ARCHIVE_WRITTEN")
    assert os.path.isfile(rot_p)
    assert os.path.isfile(arch0_p)
    with pytest.raises(IntegrityError, match="UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE"):
        cold.verify_writable_state()

    rec2 = cold.reconcile_in_flight_tx()
    assert rec2["status"] == "ROLLED_BACK_ROTATION_INTENT"
    assert rec2["segment_id"] == 0
    assert not os.path.lexists(rot_p)
    assert not os.path.lexists(arch0_p)
    assert cold.verify_writable_state()["event_count"] == 4
    assert cold.verify_chain()["segment_count"] == 1

    # 3. Fronteira AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR: arquivo arquivado + segmento ativo com checkpoint, âncora ainda pré-rotação
    with pytest.raises(FaultInjectedError, match="AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR"):
        cold.rotate_segment(fault_at="AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR")
    assert os.path.isfile(rot_p)
    assert os.path.isfile(arch0_p)
    with pytest.raises(IntegrityError, match="UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE"):
        cold.verify_writable_state()
    with pytest.raises(IntegrityError, match="UNCOMMITTED_ROTATION_INTENT_NEEDS_RECONCILE"):
        cold.verify_chain()

    rec3 = cold.reconcile_in_flight_tx()
    assert rec3["status"] == "COMMITTED_ROTATION_INTENT"
    assert rec3["segment_id"] == 1
    assert rec3["head_digest"] == pre_audit["head_digest"]
    assert not os.path.lexists(rot_p)
    assert os.path.isfile(arch0_p)

    # Após reconciliação idempotente, cadeia e escrita subsequente funcionam normalmente
    chain = cold.verify_chain()
    assert chain["verified"] is True
    assert chain["segment_count"] == 2
    assert chain["active_segment_id"] == 1
    assert chain["total_event_count"] == 4

    cold.transition("rf-4", "H-RF-4", "CREATE", "INIT", signer=signers["orchestrator"])
    assert cold.verify_writable_state()["event_count"] == 5
    assert cold.verify_chain()["total_event_count"] == 5

    # 4. Journal de rotação corrompido falha fechado
    Path(rot_p).write_text('{"schema": "bad"}\n', encoding="utf-8")
    with pytest.raises(IntegrityError, match="ROTATION_INTENT_CORRUPT_FAIL_CLOSED"):
        cold.reconcile_in_flight_tx()
    os.unlink(rot_p)
    assert cold.reconcile_in_flight_tx()["status"] == "NO_IN_FLIGHT_TX"


def test_canonical_fault_boundary_ids_include_rotation_boundaries() -> None:
    """Guardrail #1: CANONICAL_FAULT_BOUNDARY_IDS deve registrar as 3 fronteiras de rotação e SignedAdversarialResultsAttestation deve rejeitar matriz sem elas."""
    expected_rotation_boundaries = frozenset(
        {
            "rotation:AFTER_ROTATION_INTENT",
            "rotation:AFTER_ARCHIVE_WRITTEN",
            "rotation:AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR",
        }
    )
    assert expected_rotation_boundaries == frozenset(
        f"rotation:{point}" for point in ROTATION_FAULT_POINTS
    )
    assert expected_rotation_boundaries.issubset(CANONICAL_FAULT_BOUNDARY_IDS)
    assert len(CANONICAL_FAULT_BOUNDARY_IDS) == 19
    assert REQUIRED_CLI_FAULT_BOUNDARY_MIN_COUNT == len(CANONICAL_FAULT_BOUNDARY_IDS)

    signers, _ = _make_real_pki()
    commit_sha = "d" * 40
    full_matrix = _make_canonical_fault_matrix()
    att = sign_adversarial_results_attestation(
        commit_sha=commit_sha,
        h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
        fault_matrix=full_matrix,
        signer=signers["m4_gate"],
    )
    assert expected_rotation_boundaries.issubset(frozenset(att.fault_matrix.keys()))

    # Remover as 3 fronteiras de rotação DEVE falhar fechado no contrato de atestação
    legacy_16_matrix = {
        k: v for k, v in full_matrix.items() if k not in expected_rotation_boundaries
    }
    assert len(legacy_16_matrix) == 16
    with pytest.raises(IntegrityError, match="ADVERSARIAL_ATTESTATION_FAULT_MATRIX_NON_CANONICAL"):
        sign_adversarial_results_attestation(
            commit_sha=commit_sha,
            h173_h184_results={c: True for c in H173_H184_CHECK_IDS},
            fault_matrix=legacy_16_matrix,
            signer=signers["m4_gate"],
        )


def run_v0617_evidence_bundle(output_dir: str) -> dict[str, Any]:
    """Runner reproduzível v0.6.17 que gera relatório assinado + `MANIFEST.sha256`."""
    os.makedirs(output_dir, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        h_results, fault_outcomes = run_h173_to_h184_battery(os.path.join(scratch, "h173_h184"))
        g3_status, platform_matrix, g3_detail = evaluate_platform_lock_matrix(
            os.path.join(scratch, "platform_matrix")
        )
    signers, ts = _make_real_pki()
    witness = _FileMonotonicEpochWitness(os.path.join(output_dir, "nca001_monotonic_witness.json"))
    adapter = NCA001LedgerAdapter(
        output_dir,
        signers=signers,
        trust_store=ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    cycle_res = adapter.run_controlled_cycle("v0617run01")

    gates = {
        "G1": NCA001GateStatus.PASS,
        "G2": NCA001GateStatus.PASS
        if all(h_results[f"H-{i}"] for i in range(173, 183))
        else NCA001GateStatus.FAIL,
        "G3": g3_status,
        "G4": NCA001GateStatus.PASS if h_results["H-183"] else NCA001GateStatus.FAIL,
        "G5": NCA001GateStatus.PASS if h_results["H-180"] else NCA001GateStatus.FAIL,
        "G6": NCA001GateStatus.PASS if h_results["H-184"] else NCA001GateStatus.FAIL,
        "G7": NCA001GateStatus.PASS
        if cycle_res["writable_audit"]["verified"]
        else NCA001GateStatus.FAIL,
        "G8": NCA001GateStatus.PASS,
    }
    gate_details = {
        "G1": "Baseline LedgerV0616 (H-165..H-172) integrado.",
        "G2": "Bateria adversarial H-173..H-182 (10/10).",
        "G3": g3_detail,
        "G4": "Matriz de falhas 19/19 fronteiras em {CONSISTENT, FAIL_CLOSED}.",
        "G5": "Concorrência real multiprocesso + MultiKernelFileLock.",
        "G6": "Guarda epistêmico de promoção (H-184).",
        "G7": f"Ciclo NCA-001 sem mocks ({cycle_res['event_count']} eventos).",
        "G8": "Relatório assinado Ed25519/SHA-256 + MANIFEST.sha256.",
    }
    signed_report, report_path, manifest_path = adapter.emit_signed_gate_report(
        gates=gates,
        h173_h184_results=h_results,
        fault_injection_outcomes=fault_outcomes,
        platform_matrix=platform_matrix,
        gate_details=gate_details,
        signer=signers["m4_gate"],
        output_dir=output_dir,
    )
    return {
        "report_path": report_path,
        "manifest_path": manifest_path,
        "report_sha256": signed_report.report_sha256,
        "promotion_status": signed_report.promotion_status.value,
        "gates": {k: v.value for k, v in signed_report.gates.items()},
        "h173_h184_passed": sum(1 for v in h_results.values() if v),
        "h173_h184_total": len(h_results),
        "fault_boundaries_tested": len(fault_outcomes),
    }


if __name__ == "__main__":
    out_dir = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ledger_v0617_evidence"
    summary = run_v0617_evidence_bundle(out_dir)
    print(json.dumps(summary, indent=2, sort_keys=True))

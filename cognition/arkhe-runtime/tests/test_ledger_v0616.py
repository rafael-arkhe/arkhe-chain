#!/usr/bin/env python3
"""
Comprehensive Adversarial, Fault-Injection, Multi-Process & Homologation Suite
for LedgerV0616 (H-165..H-172).

Covers:
  - H-165: Complete APPROVED schema & bidirectional approval_digest + Ed25519 checks.
  - H-166: Full Anchor Registry validation across ALL entries + Ed25519 anchor auth.
  - H-167 & H-170: Post-approval causal continuity, byte-prefix snapshot derivation,
                   external valid-event injection rejection, rewrite & rollback rejection.
  - H-168 & H-171: Fault injection at EVERY persistence boundary (6 recovery phases,
                   4 approval phases, 4 tx phases) + 4-process OS concurrency tests.
  - H-169: Closed manifest schema, path collision, allowed_root, & ancestor symlinks.
  - H-172: Negative & lifecycle homologation across all 8 event kinds and public APIs.

Persists durable evidence artifacts + SHA-256 manifest in `v0616/evidence/`.
"""

import ast
import copy
import datetime
import inspect
import json
import math
import multiprocessing
import os
import platform
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path
from unittest import mock

import pytest
from arkhe_runtime.ledger_v0616 import crypto_and_locks_v0616 as cl_mod
from arkhe_runtime.ledger_v0616.contracts import (
    APPROVAL_OP_SCHEMA,
    APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH,
    BRANCH_B_RESUMABLE_APPROVAL_PHASES,
    QUARANTINE_ALLOWED_SOURCE_STATUSES,
    QUARANTINE_BLOCKED_SOURCE_STATUSES,
    SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR,
    AnchorAuthorityServiceProtocol,
    AuthorityTrustStoreProtocol,
    LedgerV0616Protocol,
    PrincipalSignerProtocol,
    SourceRecoveryPreconditionResult,
)
from arkhe_runtime.ledger_v0616.crypto_and_locks_v0616 import (
    AdjudicationError,
    AuthorityTrustStore,
    FaultInjectedError,
    IntegrityError,
    KernelFileLock,
    PrincipalSigner,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    canonical_json,
    sha256_bytes,
    sha256_file,
    sha256_json,
    write_append_fsync,
    write_atomic_replace,
)
from arkhe_runtime.ledger_v0616.domain_semantics_v0616 import (
    POLICY_VERSION,
    ProjectionV0616,
    apply_event_semantic,
    compute_m4_pass,
    replay_v0616,
    sign_and_finalize_event,
)
from arkhe_runtime.ledger_v0616.ledger_v0616 import (
    V0617_SEGMENT_CHAIN_MISMATCH,
    V0617_SEGMENT_ROLLBACK,
    AnchorAuthorityService,
    LedgerV0616,
    SegmentCheckpoint,
    activate_reserved_ledger,
    approval_record_path,
    archived_segment_path,
    manifest_sidecar_path,
    pending_marker_path,
    quarantine_and_recover_segment,
    recovery_op_journal_path,
    register_new_ledger,
    reserve_new_ledger,
    validate_anchor_entry_v0616,
    validate_manifest_v0616,
)


def make_standard_pki():
    """Creates distinct Ed25519 keypairs per role + read-only public-key trust store."""
    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-01", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-01", "recovery_approver"),
        "approver_revoked": PrincipalSigner.generate("human-approver-revoked", "recovery_approver"),
        "observer": PrincipalSigner.generate("sensor-observer-01", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-01", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-01", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-01", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-01", "operator"),
        "rogue": PrincipalSigner.generate("untrusted-rogue-01", "recovery_approver"),
    }
    ts = AuthorityTrustStore()
    for key_name, s in signers.items():
        if key_name == "rogue":
            continue  # Not registered in trust store!
        ts.register_principal(
            principal_id=s.principal_id,
            public_key_hex=s.public_key_hex(),
            roles=[s.role],
            active=(key_name != "approver_revoked"),
        )
    return signers, ts


# ---------------------------------------------------------------------------
# Multi-process workers (Windows `spawn` safe)
# ---------------------------------------------------------------------------


def _mp_distinct_writer(
    idx: int,
    ledger_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    orch_priv_hex: str,
    obs_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    orch_sig = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", orch_priv_hex
    )
    obs_sig = PrincipalSigner.from_private_hex("sensor-observer-01", "observer", obs_priv_hex)
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    led = LedgerV0616(ledger_path, anc, lock_timeout_sec=15.0)
    barrier.wait(timeout=15)
    try:
        hid = f"H-MP-{idx}"
        led.transition(f"ev-c-{idx}", hid, "CREATE", "INIT", signer=orch_sig)
        led.register_evidence(f"e-mp-{idx}", hid, "SUPPORT", f"payload-{idx}", signer=obs_sig)
        out_q.put(("OK", idx))
    except Exception as exc:
        out_q.put((f"ERR:{type(exc).__name__}:{exc}", idx))


def _mp_race_same_h_writer(
    idx: int,
    ledger_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    orch_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    orch_sig = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", orch_priv_hex
    )
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    led = LedgerV0616(ledger_path, anc, lock_timeout_sec=15.0)
    barrier.wait(timeout=15)
    try:
        led.transition(f"race-c-{idx}", "H-RACE", "CREATE", "RACE", signer=orch_sig)
        out_q.put("WIN")
    except IntegrityError as exc:
        if "INVALID_TRANSITION" in str(exc):
            out_q.put("EXPECTED_LOSS")
        else:
            out_q.put(f"UNEXPECTED_INTEGRITY:{exc}")
    except Exception as exc:
        out_q.put(f"ERR:{exc}")


def _mp_recovery_racer(
    src_path: str,
    quar_path: str,
    rec_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    barrier.wait(timeout=15)
    try:
        mf = quarantine_and_recover_segment(src_path, quar_path, rec_path, anc)
        out_q.put(("REC_OK", mf["valid_events_recovered"]))
    except Exception as exc:
        out_q.put((f"REC_ERR:{type(exc).__name__}:{exc}", -1))


def _mp_writer_vs_recovery_racer(
    src_path: str,
    anchor_path: str,
    allowed_root: str,
    ts_records: dict,
    anchor_priv_hex: str,
    orch_priv_hex: str,
    barrier,
    out_q,
):
    ts = AuthorityTrustStore(ts_records)
    anc_sig = PrincipalSigner.from_private_hex(
        "authority-anchor-01", "anchor_authority", anchor_priv_hex
    )
    orch_sig = PrincipalSigner.from_private_hex(
        "core-orchestrator-01", "orchestrator", orch_priv_hex
    )
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=anc_sig, allowed_root=allowed_root, lock_timeout_sec=15.0
    )
    led = LedgerV0616(src_path, anc, lock_timeout_sec=15.0)
    barrier.wait(timeout=15)
    try:
        led.transition("c-vs-rec", "H-VS-REC", "CREATE", "RACE", signer=orch_sig)
        out_q.put(("WRITE_WON_FIRST", 1))
    except IntegrityError as exc:
        if "QUARANTINED_SUPERSEDED" in str(exc):
            out_q.put(("WRITE_BLOCKED_AFTER_QUARANTINE", 0))
        else:
            out_q.put((f"WRITE_UNEXPECTED:{exc}", -1))
    except Exception as exc:
        out_q.put((f"WRITE_ERR:{exc}", -1))


# ---------------------------------------------------------------------------
# Comprehensive Suite Runner
# ---------------------------------------------------------------------------


def run_comprehensive_suite(evidence_dir: str) -> dict:
    checks = []

    def add(tid: str, ok: bool, detail: str = ""):
        checks.append({"id": tid, "status": "PASSED" if ok else "FAILED", "detail": detail})

    def expect_err(fn, exc_types=(IntegrityError, AdjudicationError), substr: str = "") -> bool:
        try:
            fn()
            return False
        except exc_types as exc:
            return (substr in str(exc)) if substr else True

    signers, ts = make_standard_pki()

    # =======================================================================
    # 1. H-165: APPROVED schema & bidirectional approval_digest + Ed25519
    # =======================================================================
    h64 = "a" * 64
    base_approved_entry = {
        "ledger_id": "led-test-1",
        "status": "APPROVED",
        "entry_epoch": 2,
        "current_head_digest": h64,
        "current_event_count": 1,
        "current_file_sha256": h64,
        "recovery_op_id": "recop-01",
        "manifest_sha256": h64,
        "snapshot_recovered_sha256": h64,
        "snapshot_head_digest": h64,
        "snapshot_event_count": 1,
        "expected_original_path": os.path.abspath("/tmp/orig.jsonl"),
        "expected_quarantine_path": os.path.abspath("/tmp/quar.jsonl"),
        "approval_digest": "b" * 64,
    }
    validate_anchor_entry_v0616(base_approved_entry)  # valid baseline

    bad_no_ap = dict(base_approved_entry, approval_digest=None)
    add(
        "H-165a_approved_missing_approval_digest_rejected",
        expect_err(
            lambda: validate_anchor_entry_v0616(bad_no_ap),
            substr="APPROVED_ANCHOR_MISSING_OR_INVALID_APPROVAL_DIGEST",
        ),
    )

    bad_clean_ap = {
        "ledger_id": "led-c",
        "status": "REGISTERED_CLEAN",
        "entry_epoch": 1,
        "current_head_digest": "GENESIS",
        "current_event_count": 0,
        "current_file_sha256": h64,
        "recovery_op_id": None,
        "manifest_sha256": None,
        "snapshot_recovered_sha256": None,
        "snapshot_head_digest": None,
        "snapshot_event_count": None,
        "expected_original_path": None,
        "expected_quarantine_path": None,
        "approval_digest": h64,
    }
    bad_cv_ap = dict(base_approved_entry, status="CLEAN_VERIFIED", approval_digest=h64)
    bad_pend_ap = dict(base_approved_entry, status="PENDING", approval_digest=h64)
    add(
        "H-165b_non_approved_forbids_approval_digest",
        expect_err(lambda: validate_anchor_entry_v0616(bad_clean_ap), substr="FORBIDDEN")
        and expect_err(
            lambda: validate_anchor_entry_v0616(bad_cv_ap),
            substr="FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_VERIFIED",
        )
        and expect_err(
            lambda: validate_anchor_entry_v0616(bad_pend_ap),
            substr="FORBIDDEN_APPROVAL_DIGEST_ON_PENDING",
        ),
    )

    with tempfile.TemporaryDirectory() as td:
        anc_p = os.path.join(td, "anchor.json")
        anc = AnchorAuthorityService(anc_p, ts, authority_signer=signers["anchor"], allowed_root=td)
        anc.initialize_empty_registry()

        src_p = os.path.join(td, "src165.jsonl")
        register_new_ledger(src_p, anc, ledger_id="led-src165")
        l_src = LedgerV0616(src_p, anc)
        l_src.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        write_append_fsync(src_p, b'{"event_id":"corrupt_tail')

        q_p, r_p = src_p + ".quar", src_p + ".rec"
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)
        l_rec = LedgerV0616(r_p, anc)

        # H-165d/e/f: Untrusted, wrong-role, and revoked Ed25519 signers MUST fail approval
        add(
            "H-165d_untrusted_ed25519_approver_blocked",
            expect_err(
                lambda: l_rec.resume_from_recovery(signers["rogue"], True),
                substr="UNKNOWN_PRINCIPAL",
            ),
        )
        add(
            "H-165e_wrong_role_ed25519_approver_blocked",
            expect_err(
                lambda: l_rec.resume_from_recovery(signers["observer"], True),
                substr="UNAUTHORIZED_ROLE",
            ),
        )
        add(
            "H-165f_revoked_ed25519_approver_blocked",
            expect_err(
                lambda: l_rec.resume_from_recovery(signers["approver_revoked"], True),
                substr="REVOKED_PRINCIPAL",
            ),
        )

        # Valid approval succeeds
        l_rec.resume_from_recovery(signers["approver"], True)

        # H-165c: Anchor signed with mismatched approval_digest MUST be caught by gate!
        doc = anc.load_verified_unlocked()
        orig_doc_bytes = open(anc_p, "rb").read()
        r_key = anc._canon_key(r_p)
        tampered_entries = copy.deepcopy(doc["entries"])
        tampered_entries[r_key]["approval_digest"] = "f" * 64
        forged_signed_doc = anc._sign_registry_doc(doc["registry_epoch"] + 1, tampered_entries)
        write_atomic_replace(anc_p, canonical_bytes(forged_signed_doc))
        add(
            "H-165c_anchor_sidecar_approval_digest_mismatch_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="ANCHOR_APPROVAL_DIGEST_MISMATCH"
            ),
        )
        write_atomic_replace(anc_p, orig_doc_bytes)
        assert l_rec.verify_ledger_integrity()["verified"] is True

        # H-165g: Exhaustive sidecar coherence matrix across REGISTERED_CLEAN, CLEAN_VERIFIED, PENDING, APPROVED
        coh_ok = True
        # (a) REGISTERED_CLEAN: any of the 7 non-empty (mk, mf, ap) sidecar combos must fail closed
        coh_clean_p = os.path.join(td, "coh_clean.jsonl")
        register_new_ledger(coh_clean_p, anc)
        l_coh_clean = LedgerV0616(coh_clean_p, anc)
        for mk_b, mf_b, ap_b in [
            (a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1) if (a, b, c) != (0, 0, 0)
        ]:
            if mk_b:
                open(pending_marker_path(coh_clean_p), "wb").write(b"x")
            if mf_b:
                open(manifest_sidecar_path(coh_clean_p), "wb").write(b"{}")
            if ap_b:
                open(approval_record_path(coh_clean_p), "wb").write(b"{}")
            if not expect_err(
                lambda: l_coh_clean.verify_ledger_integrity(),
                substr="UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN",
            ):
                coh_ok = False
            for sp in (
                pending_marker_path(coh_clean_p),
                manifest_sidecar_path(coh_clean_p),
                approval_record_path(coh_clean_p),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
        # (b) CLEAN_VERIFIED: clean recovery (no tail corruption) -> only (mk=0, mf=1, ap=0) valid
        coh_cv_src = os.path.join(td, "coh_cv_src.jsonl")
        register_new_ledger(coh_cv_src, anc)
        LedgerV0616(coh_cv_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        coh_cv_q, coh_cv_r = coh_cv_src + ".q", coh_cv_src + ".r"
        quarantine_and_recover_segment(coh_cv_src, coh_cv_q, coh_cv_r, anc)
        l_coh_cv = LedgerV0616(coh_cv_r, anc)
        saved_cv_mf = open(manifest_sidecar_path(coh_cv_r), "rb").read()
        assert l_coh_cv.verify_ledger_integrity()["anchor_status"] == "CLEAN_VERIFIED"
        for mk_b, mf_b, ap_b in [
            (a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1) if (a, b, c) != (0, 1, 0)
        ]:
            for sp in (
                pending_marker_path(coh_cv_r),
                manifest_sidecar_path(coh_cv_r),
                approval_record_path(coh_cv_r),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
            if mk_b:
                open(pending_marker_path(coh_cv_r), "wb").write(b"x")
            if mf_b:
                open(manifest_sidecar_path(coh_cv_r), "wb").write(saved_cv_mf)
            if ap_b:
                open(approval_record_path(coh_cv_r), "wb").write(b"{}")
            if not expect_err(
                lambda: l_coh_cv.verify_ledger_integrity(),
                substr="CLEAN_VERIFIED_SIDECAR_INCONSISTENT",
            ):
                coh_ok = False
        open(manifest_sidecar_path(coh_cv_r), "wb").write(saved_cv_mf)
        for sp in (pending_marker_path(coh_cv_r), approval_record_path(coh_cv_r)):
            if os.path.exists(sp):
                os.unlink(sp)
        # (c) PENDING: all 8 combos blocked in write gate + missing marker or orphan approval sidecar blocked in resume_from_recovery!
        coh_pd_src = os.path.join(td, "coh_pd_src.jsonl")
        register_new_ledger(coh_pd_src, anc)
        LedgerV0616(coh_pd_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(coh_pd_src, b'{"tail_cut')
        coh_pd_q, coh_pd_r = coh_pd_src + ".q", coh_pd_src + ".r"
        quarantine_and_recover_segment(coh_pd_src, coh_pd_q, coh_pd_r, anc)
        l_coh_pd = LedgerV0616(coh_pd_r, anc)
        saved_pd_mk = open(pending_marker_path(coh_pd_r), "rb").read()
        saved_pd_mf = open(manifest_sidecar_path(coh_pd_r), "rb").read()
        saved_valid_ap_bytes = open(approval_record_path(r_p), "rb").read()
        for mk_b, mf_b, ap_b in [(a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1)]:
            for sp in (
                pending_marker_path(coh_pd_r),
                manifest_sidecar_path(coh_pd_r),
                approval_record_path(coh_pd_r),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
            if mk_b:
                open(pending_marker_path(coh_pd_r), "wb").write(saved_pd_mk)
            if mf_b:
                open(manifest_sidecar_path(coh_pd_r), "wb").write(saved_pd_mf)
            if ap_b:
                open(approval_record_path(coh_pd_r), "wb").write(saved_valid_ap_bytes)
            if not expect_err(
                lambda: l_coh_pd.verify_ledger_integrity(), substr="ANCHOR_PENDING_NOT_WRITABLE"
            ):
                coh_ok = False
        # Missing marker on PENDING blocks resume_from_recovery
        open(manifest_sidecar_path(coh_pd_r), "wb").write(saved_pd_mf)
        for sp in (pending_marker_path(coh_pd_r), approval_record_path(coh_pd_r)):
            if os.path.exists(sp):
                os.unlink(sp)
        if not expect_err(
            lambda: l_coh_pd.resume_from_recovery(signers["approver"], True),
            substr="PENDING_STATE_MISSING_MARKER_SIDECAR",
        ):
            coh_ok = False
        # Orphan approval sidecar without `.approval_op.json` on PENDING blocks resume_from_recovery
        open(pending_marker_path(coh_pd_r), "wb").write(saved_pd_mk)
        open(approval_record_path(coh_pd_r), "wb").write(saved_valid_ap_bytes)
        if not expect_err(
            lambda: l_coh_pd.resume_from_recovery(signers["approver"], True),
            substr="PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL",
        ):
            coh_ok = False
        os.unlink(approval_record_path(coh_pd_r))
        # (d) APPROVED: all 7 combos other than (mk=0, mf=1, ap=1) fail closed
        saved_r_mf = open(manifest_sidecar_path(r_p), "rb").read()
        saved_r_ap = open(approval_record_path(r_p), "rb").read()
        for mk_b, mf_b, ap_b in [
            (a, b, c) for a in (0, 1) for b in (0, 1) for c in (0, 1) if (a, b, c) != (0, 1, 1)
        ]:
            for sp in (
                pending_marker_path(r_p),
                manifest_sidecar_path(r_p),
                approval_record_path(r_p),
            ):
                if os.path.exists(sp):
                    os.unlink(sp)
            if mk_b:
                open(pending_marker_path(r_p), "wb").write(b"x")
            if mf_b:
                open(manifest_sidecar_path(r_p), "wb").write(saved_r_mf)
            if ap_b:
                open(approval_record_path(r_p), "wb").write(saved_r_ap)
            if not expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="APPROVED_SIDECAR_INCONSISTENT"
            ):
                coh_ok = False
        for sp in (pending_marker_path(r_p), manifest_sidecar_path(r_p), approval_record_path(r_p)):
            if os.path.exists(sp):
                os.unlink(sp)
        open(manifest_sidecar_path(r_p), "wb").write(saved_r_mf)
        open(approval_record_path(r_p), "wb").write(saved_r_ap)
        assert l_rec.verify_ledger_integrity()["verified"] is True
        add("H-165g_exhaustive_sidecar_coherence_matrix_all_32_combos", coh_ok)

        # ===================================================================
        # 2. H-166: Full Anchor Registry validation across ALL entries & sig
        # ===================================================================
        doc = anc.load_verified_unlocked()
        orig_doc_bytes = open(anc_p, "rb").read()

        # Inject malformed sibling entry `/sibling.jsonl` (signed with authority key to test entry loop!)
        sib_key = anc._canon_key(os.path.join(td, "sibling_bad.jsonl"))
        bad_entries_status = copy.deepcopy(doc["entries"])
        bad_entries_status[sib_key] = dict(base_approved_entry, status="UNKNOWN_BOGUS")
        write_atomic_replace(
            anc_p,
            canonical_bytes(anc._sign_registry_doc(doc["registry_epoch"] + 1, bad_entries_status)),
        )
        add(
            "H-166a_invalid_sibling_entry_status_blocks_load",
            expect_err(lambda: l_rec.verify_ledger_integrity(), substr="UNKNOWN_ANCHOR_STATUS"),
        )

        bad_entries_keys = copy.deepcopy(doc["entries"])
        bad_entries_keys[sib_key] = {"status": "PENDING"}
        write_atomic_replace(
            anc_p,
            canonical_bytes(anc._sign_registry_doc(doc["registry_epoch"] + 1, bad_entries_keys)),
        )
        add(
            "H-166b_sibling_entry_missing_keys_blocks_load",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="MALFORMED_ANCHOR_ENTRY_KEYS"
            ),
        )

        # Direct unsigned edit on disk
        unsigned_doc = copy.deepcopy(doc)
        unsigned_doc["registry_epoch"] = 999
        write_atomic_replace(anc_p, canonical_bytes(unsigned_doc))
        add(
            "H-166c_unsigned_anchor_edit_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="ANCHOR_ENTRIES_DIGEST_MISMATCH"
            ),
        )

        # Signature with wrong key on valid digest
        bad_sig_doc = copy.deepcopy(doc)
        bad_sig_doc["authority_signature_ed25519"] = "00" * 64
        write_atomic_replace(anc_p, canonical_bytes(bad_sig_doc))
        add(
            "H-166d_bad_ed25519_anchor_signature_blocked",
            expect_err(lambda: l_rec.verify_ledger_integrity(), substr="ED25519_SIGNATURE_INVALID"),
        )

        # Root non-dict
        write_atomic_replace(anc_p, b"[]")
        add(
            "H-166e_non_dict_anchor_root_blocked",
            expect_err(lambda: anc.load_verified_unlocked(), substr="ANCHOR_ROOT_SCHEMA_INVALID"),
        )
        write_atomic_replace(anc_p, orig_doc_bytes)

        # ===================================================================
        # 3. H-167 & H-170: Post-approval continuity, snapshot derivation & tampering
        # ===================================================================
        snap_before = anc.get_entry(r_p)
        l_rec.register_evidence(
            "e1", "H1", "SUPPORT", "empirical-obs-1", signer=signers["observer"]
        )
        l_rec.adjudicate_evidence(
            "adj1", "e1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
        )
        l_rec.transition("u1", "H1", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
        l_rec.issue_m4_receipt("rc1", "H1", signer=signers["m4_gate"])
        l_rec.transition(
            "res1", "H1", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc1"
        )

        snap_after = anc.get_entry(r_p)
        integ = l_rec.verify_ledger_integrity()
        add(
            "H-167a_legitimate_post_approval_evolution_preserves_snapshot",
            integ["verified"] is True
            and integ["event_count"] == 6
            and snap_after["snapshot_recovered_sha256"] == snap_before["snapshot_recovered_sha256"]
            and snap_after["snapshot_head_digest"] == snap_before["snapshot_head_digest"]
            and snap_after["snapshot_event_count"] == 1
            and snap_after["current_event_count"] == 6
            and snap_after["current_head_digest"] != snap_after["snapshot_head_digest"],
        )

        saved_valid_ledger_bytes = open(r_p, "rb").read()

        # H-170a: External writer appends a 100% cryptographically & semantically VALID signed event directly!
        proj_cur, _ = replay_v0616(r_p, ts)
        sv_ext = {
            "hypothesis_id": "H-EXT",
            "episode_id": "H-EXT-ep1",
            "state_version": 1,
            "previous_state_digest": None,
            "epistemic_status": "ACTIVE",
            "evidence_ids": [],
            "policy_version": POLICY_VERSION,
        }
        sv_ext["state_digest"] = sha256_json(sv_ext)
        ext_core = {
            "event_id": "ext-bypass-1",
            "event_kind": "HYPOTHESIS_TRANSITION",
            "hypothesis_id": "H-EXT",
            "episode_id": "H-EXT-ep1",
            "from_state_version": 0,
            "to_state_version": 1,
            "to_state_digest": sv_ext["state_digest"],
            "state_version_record": sv_ext,
            "transition_type": "CREATE",
            "reason_code": "INIT",
            "receipt_id": None,
            "receipt_digest": None,
            "evidence_ids": [],
            "policy_version": POLICY_VERSION,
        }
        ext_ev = sign_and_finalize_event(ext_core, proj_cur.head_digest(), signers["orchestrator"])
        # Confirm event is 100% semantically valid in isolation:
        apply_event_semantic(copy.deepcopy(proj_cur), ext_ev, proj_cur.head_digest(), ts)
        write_append_fsync(r_p, (canonical_json(ext_ev) + "\n").encode("utf-8"))
        add(
            "H-170a_external_valid_signed_event_injected_post_approval_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(),
                substr="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK",
            )
            and expect_err(
                lambda: l_rec.transition(
                    "c9", "H9", "CREATE", "INIT", signer=signers["orchestrator"]
                ),
                substr="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK",
            ),
        )

        # H-170b: Rewrite entire file with a DIFFERENT semantically valid 6-event history -> caught by snapshot prefix derivation!
        alt_ev0 = sign_and_finalize_event(ext_core, "GENESIS", signers["orchestrator"])
        write_atomic_replace(r_p, (canonical_json(alt_ev0) + "\n").encode("utf-8"))
        add(
            "H-170b_post_approval_history_rewrite_blocked_by_snapshot_prefix",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(), substr="SNAPSHOT_PREFIX_BYTES_DIVERGED"
            ),
        )

        # H-170c: Rollback truncation back to initial 1-event approved snapshot -> caught by monotonic current_event_count!
        first_line = saved_valid_ledger_bytes.splitlines(keepends=True)[0]
        write_atomic_replace(r_p, first_line)
        add(
            "H-170c_post_approval_rollback_truncation_blocked",
            expect_err(
                lambda: l_rec.verify_ledger_integrity(),
                substr="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK",
            ),
        )
        write_atomic_replace(r_p, saved_valid_ledger_bytes)
        assert l_rec.verify_ledger_integrity()["verified"] is True

        # H-170d: Quarantined source is permanently non-writable AND cannot fork a second recovery!
        add(
            "H-170d_quarantined_source_non_writable_and_no_fork_recovery",
            expect_err(
                lambda: l_src.transition(
                    "c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"]
                ),
                substr="LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE",
            )
            and expect_err(
                lambda: quarantine_and_recover_segment(src_p, src_p + ".q2", src_p + ".r2", anc),
                substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
            ),
        )

        # H-170e: RESERVED ledger is non-writable until activate_reserved_ledger()
        res_p = os.path.join(td, "reserved_only.jsonl")
        reserve_new_ledger(res_p, anc, ledger_id="led-res-01")
        l_res = LedgerV0616(res_p, anc)
        blocked_before_act = expect_err(
            lambda: l_res.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]),
            substr="ANCHOR_RESERVED_NOT_INITIALIZED",
        )
        activate_reserved_ledger(res_p, anc)
        l_res.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        add(
            "H-170e_reserved_lifecycle_enforced",
            blocked_before_act and l_res.verify_ledger_integrity()["event_count"] == 1,
        )

        # ===================================================================
        # 4. H-168 & H-171: Fault Injection at ALL Boundaries + Multi-Process
        # ===================================================================
        rec_fault_points = [
            "AFTER_STARTED",
            "AFTER_QUARANTINE_PUBLISHED",
            "AFTER_RECOVERED_PUBLISHED",
            "AFTER_MANIFEST_PUBLISHED",
            "AFTER_PENDING_PUBLISHED",
            "AFTER_ANCHOR_COMMITTED",
        ]
        all_rec_phases_ok = True
        for idx_fp, fp in enumerate(rec_fault_points):
            fp_src = os.path.join(td, f"fp_src_{idx_fp}.jsonl")
            register_new_ledger(fp_src, anc)
            l_fp_src = LedgerV0616(fp_src, anc)
            l_fp_src.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
            write_append_fsync(fp_src, b'{"broken_tail')
            fp_q, fp_r = fp_src + ".q", fp_src + ".rec"

            threw_fault = expect_err(
                lambda: quarantine_and_recover_segment(fp_src, fp_q, fp_r, anc, fault_at=fp),
                exc_types=(FaultInjectedError,),
            )
            # Intermediate state MUST be FailClosed for writes!
            l_fp_rec = LedgerV0616(fp_r, anc)
            fail_closed_mid = expect_err(
                lambda: l_fp_rec.transition(
                    "c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"]
                ),
            )
            # Resuming without fault MUST succeed idempotently!
            mf_done = quarantine_and_recover_segment(fp_src, fp_q, fp_r, anc)
            if not (
                threw_fault
                and fail_closed_mid
                and mf_done["valid_events_recovered"] == 1
                and not os.path.exists(recovery_op_journal_path(fp_r))
            ):
                all_rec_phases_ok = False
        add("H-168a_recovery_crash_at_all_6_phases_resumes_safely", all_rec_phases_ok)

        # H-168b: Conflicting partial artifact during interrupted recovery fails closed
        cf_src = os.path.join(td, "cf_src.jsonl")
        register_new_ledger(cf_src, anc)
        LedgerV0616(cf_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(cf_src, b'{"broken')
        cf_q, cf_r = cf_src + ".q", cf_src + ".rec"
        try:
            quarantine_and_recover_segment(
                cf_src, cf_q, cf_r, anc, fault_at="AFTER_QUARANTINE_PUBLISHED"
            )
        except FaultInjectedError:
            pass
        # Corrupt the partial quarantine file with bytes from another source
        write_atomic_replace(cf_q, b"conflicting-bytes-from-other-run")
        add(
            "H-168b_conflicting_partial_recovery_artifact_fails_closed",
            expect_err(
                lambda: quarantine_and_recover_segment(cf_src, cf_q, cf_r, anc),
                substr="CONFLICTING_PARTIAL_QUARANTINE_FILE",
            ),
        )

        # H-168c: Fault injection at ALL 4 phases of resume_from_recovery()
        ap_fault_points = [
            "AFTER_APPROVAL_JOURNAL",
            "AFTER_APPROVAL_PUBLISHED",
            "AFTER_ANCHOR_APPROVED",
            "AFTER_MARKER_REMOVED",
        ]
        all_ap_phases_ok = True
        for idx_ap, fp in enumerate(ap_fault_points):
            ap_src = os.path.join(td, f"ap_src_{idx_ap}.jsonl")
            register_new_ledger(ap_src, anc)
            LedgerV0616(ap_src, anc).transition(
                "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
            )
            write_append_fsync(ap_src, b'{"broken')
            ap_q, ap_r = ap_src + ".q", ap_src + ".rec"
            quarantine_and_recover_segment(ap_src, ap_q, ap_r, anc)

            threw_fault = expect_err(
                lambda: LedgerV0616(ap_r, anc).resume_from_recovery(
                    signers["approver"], True, fault_at=fp
                ),
                exc_types=(FaultInjectedError,),
            )
            # Brand-new LedgerV0616 instance MUST be FailClosed before completion!
            fresh_mid = LedgerV0616(ap_r, anc)
            fail_closed_mid = expect_err(
                lambda: fresh_mid.transition(
                    "c2", "H2", "CREATE", "POST_RECOVERY", signer=signers["orchestrator"]
                ),
            )
            # Brand-new LedgerV0616 instance resumes to SafeCompletion!
            fresh_resume = LedgerV0616(ap_r, anc)
            fresh_resume.resume_from_recovery(signers["approver"], True)
            fresh_resume.transition(
                "c2", "H2", "CREATE", "POST_RECOVERY", signer=signers["orchestrator"]
            )
            if not (
                threw_fault
                and fail_closed_mid
                and fresh_resume.verify_ledger_integrity()["event_count"] == 2
            ):
                all_ap_phases_ok = False
        add("H-168c_approval_crash_at_all_4_phases_resumes_safely", all_ap_phases_ok)

        # H-168d (P1-03): APPROVED anchor with deleted `.recovery_approved.json` fails closed without creating new sidecar!
        p103_r = os.path.join(td, "ap_src_0.jsonl.rec")
        ap_sidecar = approval_record_path(p103_r)
        saved_ap = open(ap_sidecar, "rb").read()
        os.unlink(ap_sidecar)
        l_p103 = LedgerV0616(p103_r, anc)
        add(
            "H-168d_approved_anchor_missing_sidecar_fails_closed_no_recreate",
            expect_err(
                lambda: l_p103.resume_from_recovery(signers["approver"], True),
                substr="APPROVED_ANCHOR_MISSING_APPROVAL_SIDECAR",
            )
            and not os.path.exists(ap_sidecar),
        )
        write_atomic_replace(ap_sidecar, saved_ap)

        # H-168e/f/g/h: `_run_tx()` fault injection & `reconcile_in_flight_tx()`
        tx_p = os.path.join(td, "tx_faults.jsonl")
        register_new_ledger(tx_p, anc)
        l_tx = LedgerV0616(tx_p, anc)

        # e: Crash AFTER_TX_INTENT (before file append)
        expect_err(
            lambda: l_tx.transition(
                "c1",
                "H1",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="AFTER_TX_INTENT",
            ),
            exc_types=(FaultInjectedError,),
        )
        blocked_e = expect_err(
            lambda: l_tx.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]),
            substr="UNCOMMITTED_TX_INTENT",
        )
        rec_e = l_tx.reconcile_in_flight_tx()
        add(
            "H-168e_tx_crash_before_append_rolls_back",
            blocked_e
            and rec_e["status"] == "ROLLED_BACK_UNAPPENDED_INTENT"
            and l_tx.verify_ledger_integrity()["event_count"] == 0,
        )

        # f: Crash AFTER_EVENT_APPENDED (before anchor head update)
        expect_err(
            lambda: l_tx.transition(
                "c1",
                "H1",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="AFTER_EVENT_APPENDED",
            ),
            exc_types=(FaultInjectedError,),
        )
        blocked_f = expect_err(
            lambda: l_tx.verify_ledger_integrity(), substr="UNCOMMITTED_TX_INTENT"
        )
        rec_f = l_tx.reconcile_in_flight_tx()
        add(
            "H-168f_tx_crash_after_append_commits_anchor",
            blocked_f
            and rec_f["status"] == "COMMITTED_APPENDED_INTENT"
            and l_tx.verify_ledger_integrity()["event_count"] == 1,
        )

        # g: Crash AFTER_ANCHOR_HEAD_UPDATED (before clearing intent)
        expect_err(
            lambda: l_tx.transition(
                "c2",
                "H2",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="AFTER_ANCHOR_HEAD_UPDATED",
            ),
            exc_types=(FaultInjectedError,),
        )
        rec_g = l_tx.reconcile_in_flight_tx()
        add(
            "H-168g_tx_crash_after_anchor_clears_intent",
            rec_g["status"] == "COMMITTED_APPENDED_INTENT"
            and l_tx.verify_ledger_integrity()["event_count"] == 2,
        )

        # h: Crash DURING_APPEND_PARTIAL_WRITE -> fails closed into quarantine recovery!
        expect_err(
            lambda: l_tx.transition(
                "c3",
                "H3",
                "CREATE",
                "INIT",
                signer=signers["orchestrator"],
                fault_at="DURING_APPEND_PARTIAL_WRITE",
            ),
            exc_types=(FaultInjectedError,),
        )
        corrupt_blocked = expect_err(
            lambda: l_tx.reconcile_in_flight_tx(),
            substr="TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY",
        )
        tx_q, tx_r = tx_p + ".q", tx_p + ".rec"
        mf_tx = quarantine_and_recover_segment(tx_p, tx_q, tx_r, anc)
        l_tx_rec = LedgerV0616(tx_r, anc)
        l_tx_rec.resume_from_recovery(signers["approver"], True)
        add(
            "H-168h_tx_partial_write_quarantined_and_recovered",
            corrupt_blocked
            and mf_tx["valid_events_recovered"] == 2
            and l_tx_rec.verify_ledger_integrity()["event_count"] == 2,
        )

        # H-171a: 4-process barrier-synchronized serialized multi-writer test
        mp_led_p = os.path.join(td, "mp_shared.jsonl")
        register_new_ledger(mp_led_p, anc)
        ts_recs = ts.to_dict()["principals"]
        anc_priv = signers["anchor"].private_key_hex()
        orch_priv = signers["orchestrator"].private_key_hex()
        obs_priv = signers["observer"].private_key_hex()

        bar4 = multiprocessing.Barrier(4)
        q4 = multiprocessing.Queue()
        procs = [
            multiprocessing.Process(
                target=_mp_distinct_writer,
                args=(i, mp_led_p, anc_p, td, ts_recs, anc_priv, orch_priv, obs_priv, bar4, q4),
            )
            for i in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
        mp_outs = [q4.get(timeout=5) for _ in range(4)]
        mp_integ = LedgerV0616(mp_led_p, anc).verify_ledger_integrity()
        add(
            "H-171a_multiprocess_4_writers_serialized_8_events_zero_forks",
            all(status == "OK" for status, _ in mp_outs)
            and mp_integ["verified"] is True
            and mp_integ["event_count"] == 8,
        )

        # H-171b: 4-process barrier race on CREATE H-RACE -> EXACTLY 1 WIN, 3 EXPECTED_LOSS!
        race_p = os.path.join(td, "mp_race.jsonl")
        register_new_ledger(race_p, anc)
        bar_r = multiprocessing.Barrier(4)
        q_r = multiprocessing.Queue()
        r_procs = [
            multiprocessing.Process(
                target=_mp_race_same_h_writer,
                args=(i, race_p, anc_p, td, ts_recs, anc_priv, orch_priv, bar_r, q_r),
            )
            for i in range(4)
        ]
        for p in r_procs:
            p.start()
        for p in r_procs:
            p.join(timeout=30)
        race_outs = [q_r.get(timeout=5) for _ in range(4)]
        race_integ = LedgerV0616(race_p, anc).verify_ledger_integrity()
        add(
            "H-171b_multiprocess_race_same_h_exactly_one_wins",
            race_outs.count("WIN") == 1
            and race_outs.count("EXPECTED_LOSS") == 3
            and race_integ["event_count"] == 1,
        )

        # H-171c: Non-blocking KernelFileLock exclusion
        kl_p = os.path.join(td, "ktest.lock")
        with KernelFileLock(kl_p, timeout_sec=1.0):
            busy_rejected = expect_err(
                lambda: KernelFileLock(kl_p, timeout_sec=0.03).__enter__(), substr="LOCK_BUSY"
            )
        add("H-171c_kernel_lock_exclusion_and_persistence", busy_rejected and os.path.exists(kl_p))

        # H-171d (P1-08): Concurrent writer process vs quarantine_and_recover_segment serialized by MultiKernelFileLock
        wr_rec_src = os.path.join(td, "mp_writer_vs_rec.jsonl")
        register_new_ledger(wr_rec_src, anc)
        LedgerV0616(wr_rec_src, anc).transition(
            "c-init", "H-INIT", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        wr_rec_q, wr_rec_r = wr_rec_src + ".q", wr_rec_src + ".r"
        bar_wr = multiprocessing.Barrier(2)
        q_wr = multiprocessing.Queue()
        p_rec_proc = multiprocessing.Process(
            target=_mp_recovery_racer,
            args=(wr_rec_src, wr_rec_q, wr_rec_r, anc_p, td, ts_recs, anc_priv, bar_wr, q_wr),
        )
        p_wrt_proc = multiprocessing.Process(
            target=_mp_writer_vs_recovery_racer,
            args=(wr_rec_src, anc_p, td, ts_recs, anc_priv, orch_priv, bar_wr, q_wr),
        )
        p_rec_proc.start()
        p_wrt_proc.start()
        p_rec_proc.join(timeout=30)
        p_wrt_proc.join(timeout=30)
        wr_outs = dict([q_wr.get(timeout=5), q_wr.get(timeout=5)])
        rec_led_audit = LedgerV0616(wr_rec_r, anc).verify_ledger_integrity()
        # Either writer ran strictly BEFORE recovery (recovered count == 2) OR strictly AFTER quarantine (writer blocked, recovered count == 1)!
        consistent_wr_vs_rec = (
            ("REC_OK" in wr_outs)
            and (
                (
                    "WRITE_WON_FIRST" in wr_outs
                    and wr_outs["REC_OK"] == 2
                    and rec_led_audit["event_count"] == 2
                )
                or (
                    "WRITE_BLOCKED_AFTER_QUARANTINE" in wr_outs
                    and wr_outs["REC_OK"] == 1
                    and rec_led_audit["event_count"] == 1
                )
            )
            and rec_led_audit["verified"] is True
        )
        add("H-171d_concurrent_writer_and_recovery_serialized", consistent_wr_vs_rec)

        # ===================================================================
        # 5. H-169: Closed Manifest, Path Collision, Root & Ancestor Symlinks
        # ===================================================================
        valid_mf = json.load(open(manifest_sidecar_path(r_p), encoding="utf-8"))
        validate_manifest_v0616(valid_mf, r_p, td)

        mf_bad_lvd1 = dict(valid_mf, last_valid_event_digest="not-a-hex")
        mf_bad_lvd2 = dict(valid_mf, last_valid_event_digest="GENESIS", valid_events_recovered=1)
        mf_bad_lvd3 = dict(valid_mf, last_valid_event_digest=h64, valid_events_recovered=0)
        add(
            "H-169a_invalid_last_valid_event_digest_cross_checks",
            expect_err(lambda: validate_manifest_v0616(mf_bad_lvd1, r_p, td))
            and expect_err(
                lambda: validate_manifest_v0616(mf_bad_lvd2, r_p, td),
                substr="NONZERO_COUNT_REQUIRES_HEX64_HEAD",
            )
            and expect_err(
                lambda: validate_manifest_v0616(mf_bad_lvd3, r_p, td),
                substr="ZERO_COUNT_REQUIRES_GENESIS",
            ),
        )

        mf_col1 = dict(valid_mf, quarantine_path=valid_mf["original_path"])
        mf_col2 = dict(valid_mf, quarantine_path=valid_mf["recovered_path"])
        mf_col3 = dict(valid_mf, original_path=valid_mf["recovered_path"])
        add(
            "H-169b_pairwise_path_collisions_rejected",
            expect_err(
                lambda: validate_manifest_v0616(mf_col1, r_p, td), substr="PATH_COLLISION_DETECTED"
            )
            and expect_err(
                lambda: validate_manifest_v0616(mf_col2, r_p, td), substr="PATH_COLLISION_DETECTED"
            )
            and expect_err(
                lambda: validate_manifest_v0616(mf_col3, r_p, td), substr="PATH_COLLISION_DETECTED"
            ),
        )

        outside_dir = tempfile.mkdtemp()
        try:
            mf_out = dict(valid_mf, quarantine_path=os.path.join(outside_dir, "out.q"))
            add(
                "H-169c_path_outside_allowed_root_rejected",
                expect_err(
                    lambda: validate_manifest_v0616(mf_out, r_p, td),
                    substr="PATH_OUTSIDE_ALLOWED_ROOT",
                ),
            )
        finally:
            shutil.rmtree(outside_dir, ignore_errors=True)

        # Intermediate directory symlink check (deterministic mock + OS symlink if permitted)
        mid_dir = os.path.join(td, "mid_sym_dir")
        os.makedirs(mid_dir, exist_ok=True)
        nested_target = os.path.join(mid_dir, "child", "led.jsonl")
        orig_islink = os.path.islink
        with mock.patch(
            "os.path.islink",
            side_effect=lambda p: (
                True if os.path.normcase(p) == os.path.normcase(mid_dir) else orig_islink(p)
            ),
        ):
            sym_mid_blocked = expect_err(
                lambda: assert_safe_path_no_symlinks(nested_target, td, "nested"),
                substr="SYMLINK_COMPONENT_REJECTED",
            )
        add("H-169d_intermediate_directory_symlink_rejected", sym_mid_blocked)

        unreg_p = os.path.join(td, "unregistered.jsonl")
        open(unreg_p, "wb").write(b"{}\n")
        add(
            "H-169e_unregistered_source_recovery_blocked",
            expect_err(
                lambda: quarantine_and_recover_segment(
                    unreg_p, unreg_p + ".q", unreg_p + ".r", anc
                ),
                substr="SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR",
            ),
        )

        # H-169f: Retention NOT_RETAINED waiver rules
        nr_src = os.path.join(td, "nr_src.jsonl")
        register_new_ledger(nr_src, anc)
        LedgerV0616(nr_src, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(nr_src, b'{"cut')
        no_waiver_blocked = expect_err(
            lambda: quarantine_and_recover_segment(
                nr_src, nr_src + ".q", nr_src + ".r", anc, original_retention_policy="NOT_RETAINED"
            ),
            substr="WAIVER_REQUIRED_WHEN_NOT_RETAINED",
        )
        quarantine_and_recover_segment(
            nr_src,
            nr_src + ".q",
            nr_src + ".r",
            anc,
            original_retention_policy="NOT_RETAINED",
            retention_waiver_reason="ephemeral-disk-evacuation-policy-01",
        )
        os.unlink(nr_src)  # Allowed ONLY because NOT_RETAINED + explicit waiver!
        LedgerV0616(nr_src + ".r", anc).resume_from_recovery(signers["approver"], True)
        add(
            "H-169f_retention_waiver_rules_enforced",
            no_waiver_blocked
            and LedgerV0616(nr_src + ".r", anc).verify_ledger_integrity()["verified"] is True,
        )

        # ===================================================================
        # 6. H-172: Full Public API & Semantic Replay Homologation
        # ===================================================================
        api_p = os.path.join(td, "api_homolog.jsonl")
        register_new_ledger(api_p, anc)
        l_api = LedgerV0616(api_p, anc)
        l_api.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
        l_api.transition("c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"])
        l_api.transition("c3", "H3", "CREATE", "INIT", signer=signers["orchestrator"])

        # H-172a: register_evidence negative tests
        l_api.register_evidence("e-sup-1", "H1", "SUPPORT", "obs-1", signer=signers["observer"])
        add(
            "H-172a_register_evidence_negatives",
            expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-role", "H1", "SUPPORT", "x", signer=signers["adjudicator"]
                ),
                substr="UNAUTHORIZED_ROLE",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-sup-1", "H1", "SUPPORT", "dup", signer=signers["observer"]
                ),
                substr="DUPLICATE",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-pol", "H1", "MAYBE", "x", signer=signers["observer"]
                ),
                substr="INVALID_POLARITY",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-ns",
                    "H1",
                    "SUPPORT",
                    "x",
                    signer=signers["observer"],
                    evidence_namespace="GOLD",
                ),
                substr="UNAUTHORIZED_NAMESPACE",
            )
            and expect_err(
                lambda: l_api.register_evidence(
                    "e-bad-raw", "H1", "SUPPORT", 12345, signer=signers["observer"]
                ),
                substr="RAW_CONTENT_MUST_BE_STR",
            ),
        )

        # H-172b & H-172c: adjudicate_evidence negatives + SUPERSEDED replacement flow
        l_api.register_evidence(
            "e-con-1", "H1", "CONTRADICT", "old-sensor-glitch", signer=signers["observer"]
        )
        l_api.register_evidence("e-other-h2", "H2", "SUPPORT", "h2-obs", signer=signers["observer"])
        l_api.adjudicate_evidence(
            "adj-sup-1", "e-sup-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
        )

        # While e-con-1 is PENDING, M4 receipt must evaluate all_pass == False
        rc_blocked = l_api.issue_m4_receipt("rc-blocked", "H1", signer=signers["m4_gate"])

        adj_negs_ok = (
            expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-role", "e-con-1", "QUALIFIED", "REJECTED", signer=signers["observer"]
                ),
                substr="UNAUTHORIZED_ROLE",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-miss", "ghost", "QUALIFIED", "REJECTED", signer=signers["adjudicator"]
                ),
                substr="MISSING_EVIDENCE_REFERENCE",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-unq1", "e-con-1", "UNQUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
                ),
                substr="INCONSISTENT_QUAL_ADJ_PAIR",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-unq2", "e-con-1", "UNQUALIFIED", "REJECTED", signer=signers["adjudicator"]
                ),
                substr="INCONSISTENT_QUAL_ADJ_PAIR",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-back", "e-sup-1", "UNQUALIFIED", "PENDING", signer=signers["adjudicator"]
                ),
                substr="FORBIDDEN_ADJ_TRANSITION",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-sup-none",
                    "e-con-1",
                    "QUALIFIED",
                    "SUPERSEDED",
                    signer=signers["adjudicator"],
                ),
                substr="SUPERSEDED_REQUIRES_VALID_REPLACEMENT",
            )
            and expect_err(
                lambda: l_api.adjudicate_evidence(
                    "a-sup-wrongh",
                    "e-con-1",
                    "QUALIFIED",
                    "SUPERSEDED",
                    signer=signers["adjudicator"],
                    superseded_by_evidence_id="e-other-h2",
                ),
                substr="SUPERSEDED_REPLACEMENT_HYPOTHESIS_MISMATCH",
            )
        )
        add("H-172b_adjudicate_evidence_negatives", adj_negs_ok and rc_blocked["all_pass"] is False)

        # Valid SUPERSEDED replacement unblocks M4!
        l_api.adjudicate_evidence(
            "adj-con-sup",
            "e-con-1",
            "QUALIFIED",
            "SUPERSEDED",
            signer=signers["adjudicator"],
            superseded_by_evidence_id="e-sup-1",
        )
        # Rej -> Acc forbidden check on H2
        l_api.adjudicate_evidence(
            "adj-h2-rej", "e-other-h2", "QUALIFIED", "REJECTED", signer=signers["adjudicator"]
        )
        rej_to_acc_blocked = expect_err(
            lambda: l_api.adjudicate_evidence(
                "adj-h2-acc", "e-other-h2", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
            ),
            substr="FORBIDDEN_ADJ_TRANSITION",
        )
        rc_unblocked = l_api.issue_m4_receipt("rc-unblocked", "H1", signer=signers["m4_gate"])
        add(
            "H-172c_superseded_flow_and_rej_to_acc_block",
            rej_to_acc_blocked and rc_unblocked["all_pass"] is True,
        )

        # H-172d: M4 receipt negatives & staleness after UPDATE_EVIDENCE
        tampered_map = {
            "e1": {
                "polarity": "SUPPORT",
                "qualification_status": "QUALIFIED",
                "adjudication_status": "ACCEPTED",
                "evidence_namespace": "EMPIRICAL_UNVERIFIED",
                "content_integrity": "DIGEST_MATCH",
                "raw_content": "tampered",
                "content_digest": sha256_bytes(b"original"),
            }
        }
        l_api.transition("u-stale", "H1", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
        m4_negs_ok = (
            expect_err(
                lambda: l_api.issue_m4_receipt("rc-role", "H1", signer=signers["observer"]),
                substr="UNAUTHORIZED_ROLE",
            )
            and expect_err(
                lambda: l_api.issue_m4_receipt("rc-unblocked", "H1", signer=signers["m4_gate"]),
                substr="DUPLICATE",
            )
            and expect_err(
                lambda: compute_m4_pass(tampered_map, ["e1"]),
                substr="RAW_CONTENT_DIGEST_VERIFICATION_FAILED",
            )
            and expect_err(
                lambda: compute_m4_pass(tampered_map, ["e1", "e1"]),
                substr="DUPLICATE_EVIDENCE_IDS_IN_M4_LIST",
            )
            and expect_err(
                lambda: l_api.transition(
                    "res-stale",
                    "H1",
                    "RESOLVE",
                    "DONE",
                    signer=signers["m4_gate"],
                    receipt_id="rc-unblocked",
                ),
                substr="INVALID_OR_STALE_RECEIPT",
            )
        )
        add("H-172d_m4_receipt_negatives_and_state_staleness", m4_negs_ok)

        # H-172e: Dependency cycle detection & ARCHIVE bidirectional blocking
        l_api.register_dependency("dep-12", "H1", "H2", signer=signers["operator"])
        l_api.register_dependency("dep-23", "H2", "H3", signer=signers["operator"])
        dep_ok = (
            expect_err(
                lambda: l_api.register_dependency(
                    "dep-self", "H1", "H1", signer=signers["operator"]
                ),
                substr="DEPENDENCY_CYCLE_REJECTED",
            )
            and expect_err(
                lambda: l_api.register_dependency(
                    "dep-cyc", "H3", "H1", signer=signers["operator"]
                ),
                substr="DEPENDENCY_CYCLE_REJECTED",
            )
            and expect_err(
                lambda: l_api.close_dependency("dep-miss", "H1", "H3", signer=signers["operator"]),
                substr="CLOSING_NONEXISTENT_DEPENDENCY",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h1", "H1", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="PENDING_DEPENDENTS_BLOCK_ARCHIVE",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h2", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="PENDING_DEPENDENTS_BLOCK_ARCHIVE",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h3", "H3", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="OPEN_UPSTREAM_DEPENDENCY_BLOCKS_ARCHIVE",
            )
        )
        l_api.close_dependency("dep-c23", "H2", "H3", signer=signers["operator"])
        l_api.transition("arch-h3-ok", "H3", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
        add("H-172e_dependency_cycles_and_bidirectional_archive_block", dep_ok)

        # H-172f: Mandatory investigation lifecycle
        l_api.close_dependency("dep-c12", "H1", "H2", signer=signers["operator"])
        l_api.open_mandatory_inv("inv-o1", "INV-01", "H2", signer=signers["operator"])
        inv_ok = (
            expect_err(
                lambda: l_api.open_mandatory_inv(
                    "inv-dup", "INV-01", "H2", signer=signers["operator"]
                ),
                substr="INVESTIGATION_ALREADY_OPEN",
            )
            and expect_err(
                lambda: l_api.close_mandatory_inv(
                    "inv-wrongh", "INV-01", "H1", signer=signers["operator"]
                ),
                substr="CLOSING_NONEXISTENT_OR_MISMATCHED_INVESTIGATION",
            )
            and expect_err(
                lambda: l_api.transition(
                    "arch-h2-inv", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"]
                ),
                substr="MANDATORY_INVESTIGATION_OPEN",
            )
        )
        l_api.close_mandatory_inv("inv-c1", "INV-01", "H2", signer=signers["adjudicator"])
        l_api.transition("arch-h2-ok", "H2", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
        add("H-172f_mandatory_investigation_lifecycle", inv_ok)

        # H-172g: Episode sequence CREATE (ep1) -> ARCHIVE -> REACTIVATE (ep2) -> RESOLVE -> REOPEN (ep3)
        l_api.transition(
            "react-h2",
            "H2",
            "REACTIVATE",
            "REACTIVATE_NEW_EVIDENCE",
            signer=signers["orchestrator"],
        )
        l_api.register_evidence("e-h2-win", "H2", "SUPPORT", "h2-good", signer=signers["observer"])
        l_api.adjudicate_evidence(
            "adj-h2-win", "e-h2-win", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
        )
        l_api.issue_m4_receipt("rc-h2", "H2", signer=signers["m4_gate"])
        l_api.transition(
            "res-h2", "H2", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-h2"
        )
        reop_ev = l_api.transition(
            "reop-h2", "H2", "REOPEN", "REOPEN_CHALLENGE", signer=signers["orchestrator"]
        )
        add(
            "H-172g_episode_sequence_ep1_ep2_ep3",
            reop_ev["episode_id"] == "H2-ep3"
            and l_api.verify_ledger_integrity()["verified"] is True,
        )

        # H-172h: Direct replay rejection of blank lines, missing newline, bad digest, bad sig, & cross-hypothesis ref
        bl_p = os.path.join(td, "blank.jsonl")
        open(bl_p, "wb").write(b"\n")
        nn_p = os.path.join(td, "nonl.jsonl")
        first_ev_raw = open(api_p, "rb").read().splitlines(keepends=False)[0]
        open(nn_p, "wb").write(first_ev_raw)
        bad_dig_ev = json.loads(first_ev_raw.decode("utf-8"))
        bad_dig_ev["reason_code"] = "PRUNE"  # mutates body without updating event_digest
        bad_sig_ev = json.loads(first_ev_raw.decode("utf-8"))
        bad_sig_ev["actor_signature_ed25519"] = "11" * 64
        bad_sig_ev.pop("event_digest", None)
        bad_sig_ev["event_digest"] = sha256_json(bad_sig_ev)

        # Cross-hypothesis evidence reference in transition
        proj_xh, _ = replay_v0616(api_p, ts)
        cur_v1 = proj_xh.latest_version["H1"]
        prev_sd1 = proj_xh.versions[("H1", cur_v1)]["state_digest"]
        sv_xh = {
            "hypothesis_id": "H1",
            "episode_id": f"H1-ep{proj_xh.ep_counter['H1']}",
            "state_version": cur_v1 + 1,
            "previous_state_digest": prev_sd1,
            "epistemic_status": "ACTIVE",
            "evidence_ids": ["e-other-h2"],  # belongs to H2, NOT H1!
            "policy_version": POLICY_VERSION,
        }
        sv_xh["state_digest"] = sha256_json(sv_xh)
        ev_xh = sign_and_finalize_event(
            {
                "event_id": "xh-violation",
                "event_kind": "HYPOTHESIS_TRANSITION",
                "hypothesis_id": "H1",
                "episode_id": sv_xh["episode_id"],
                "from_state_version": cur_v1,
                "to_state_version": cur_v1 + 1,
                "to_state_digest": sv_xh["state_digest"],
                "state_version_record": sv_xh,
                "transition_type": "UPDATE_EVIDENCE",
                "reason_code": "SNAP",
                "receipt_id": None,
                "receipt_digest": None,
                "evidence_ids": ["e-other-h2"],
                "policy_version": POLICY_VERSION,
            },
            proj_xh.head_digest(),
            signers["orchestrator"],
        )

        add(
            "H-172h_replay_rejects_blank_line_missing_nl_bad_digest_forged_sig_and_cross_h_ref",
            expect_err(lambda: replay_v0616(bl_p, ts), substr="EMPTY_LINE_FORBIDDEN")
            and expect_err(lambda: replay_v0616(nn_p, ts), substr="MISSING_TRAILING_NEWLINE")
            and expect_err(
                lambda: apply_event_semantic(ProjectionV0616(), bad_dig_ev, "GENESIS", ts),
                substr="BAD_EVENT_DIGEST",
            )
            and expect_err(
                lambda: apply_event_semantic(ProjectionV0616(), bad_sig_ev, "GENESIS", ts),
                substr="ED25519_SIGNATURE_INVALID",
            )
            and expect_err(
                lambda: apply_event_semantic(
                    copy.deepcopy(proj_xh), ev_xh, proj_xh.head_digest(), ts
                ),
                substr="EVIDENCE_HYPOTHESIS_BINDING_VIOLATION",
            ),
        )

    # =======================================================================
    # Persist Durable Sample Run & Verification Bundle on Disk (No Temp Loss!)
    # =======================================================================
    sample_dir = os.path.join(evidence_dir, "sample-persisted-run")
    if os.path.exists(sample_dir):
        shutil.rmtree(sample_dir)
    os.makedirs(sample_dir, exist_ok=True)

    p_anc = os.path.join(sample_dir, "anchor_registry.json")
    anc_persist = AnchorAuthorityService(
        p_anc, ts, authority_signer=signers["anchor"], allowed_root=sample_dir
    )
    anc_persist.initialize_empty_registry()
    with open(
        os.path.join(sample_dir, "trust_store_public_keys.json"), "w", encoding="utf-8"
    ) as tf:
        json.dump(ts.to_dict(), tf, indent=2, sort_keys=True)

    p_orig = os.path.join(sample_dir, "primary_ledger.jsonl")
    register_new_ledger(p_orig, anc_persist, ledger_id="led-persisted-primary")
    l_p = LedgerV0616(p_orig, anc_persist)
    l_p.transition("c1", "H-PERSIST", "CREATE", "INIT", signer=signers["orchestrator"])
    l_p.register_evidence(
        "ev-p1", "H-PERSIST", "SUPPORT", "persisted-observation", signer=signers["observer"]
    )
    write_append_fsync(p_orig, b'{"corrupted_crash_tail')

    p_quar = os.path.join(sample_dir, "primary_ledger.quarantine.jsonl")
    p_rec = os.path.join(sample_dir, "recovered_ledger.jsonl")
    quarantine_and_recover_segment(
        p_orig, p_quar, p_rec, anc_persist, recovered_ledger_id="led-persisted-recovered"
    )
    l_p_rec = LedgerV0616(p_rec, anc_persist)
    l_p_rec.resume_from_recovery(signers["approver"], True)
    l_p_rec.adjudicate_evidence(
        "adj-p1", "ev-p1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    l_p_rec.issue_m4_receipt("rc-p1", "H-PERSIST", signer=signers["m4_gate"])
    l_p_rec.transition(
        "res-p1", "H-PERSIST", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-p1"
    )
    persisted_audit = l_p_rec.verify_ledger_integrity()
    add(
        "PERSISTED_BUNDLE_END_TO_END_AUDIT",
        persisted_audit["verified"] is True and persisted_audit["event_count"] == 5,
    )

    passed = sum(1 for c in checks if c["status"] == "PASSED")
    report = {
        "schema": "aaca-v0616-test-execution-report",
        "policy_version": POLICY_VERSION,
        "timestamp_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "python_version": platform.python_version(),
        "os_platform": platform.platform(),
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
        "authority_scope": cl_mod.AUTHORITY_SCOPE,
        "anchor_deployment_scope": cl_mod.ANCHOR_DEPLOYMENT_SCOPE,
        "epistemic_boundary": "LEDGER_INTEGRITY_VERIFIED_IN_SCOPE_ONLY | NOT_EXTERNAL_PKI_OR_REMOTE_ANCHOR | NOT_PREREGISTERED | NOT_FROZEN | AGI_NOT_DEMONSTRATED",
        "persisted_sample_audit": persisted_audit,
        "checks": checks,
    }
    report_path = os.path.join(evidence_dir, "test-execution-report-v0.6.16.json")
    write_atomic_replace(report_path, json.dumps(report, indent=2, sort_keys=True).encode("utf-8"))
    return report


def write_sha256_manifest(v0616_root: str) -> str:
    entries = []
    for root, _, files in os.walk(v0616_root):
        if "__pycache__" in root:
            continue
        for fn in sorted(files):
            if fn == "MANIFEST.sha256" or fn.endswith(".lock"):
                continue
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, v0616_root).replace("\\", "/")
            entries.append(f"{sha256_file(full)}  {rel}")
    entries.sort(key=lambda line: line.split("  ", 1)[1])
    mf_path = os.path.join(v0616_root, "MANIFEST.sha256")
    write_atomic_replace(mf_path, ("\n".join(entries) + "\n").encode("utf-8"))
    return mf_path


# ---------------------------------------------------------------------------
# Pytest Entrypoints — Homologation Suite (45 checks) + Consumer/Audit Tests
# ---------------------------------------------------------------------------


def test_ledger_v0616_comprehensive_suite(tmp_path: Path) -> None:
    """Executa integralmente a suíte homologada de 45 checks (H-165..H-172) em diretório isolado."""
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)
    report = run_comprehensive_suite(str(ev_dir))
    failed = [c for c in report["checks"] if c["status"] != "PASSED"]
    assert report["all_passed"] is True, f"Checks falharam: {failed}"
    assert report["passed"] == 45
    assert report["total"] == 45


def _build_signers_and_trust_store():
    from arkhe_runtime.ledger_v0616 import AuthorityTrustStore, PrincipalSigner

    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-01", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-01", "recovery_approver"),
        "observer": PrincipalSigner.generate("sensor-observer-01", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-01", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-01", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-01", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-01", "operator"),
    }
    ts = AuthorityTrustStore()
    for signer in signers.values():
        ts.register_principal(
            principal_id=signer.principal_id,
            public_key_hex=signer.public_key_hex(),
            roles=[signer.role],
            active=True,
        )
    return signers, ts


def test_arkhe_runtime_ledger_v0616_consumer_e2e_lifecycle(tmp_path: Path) -> None:
    """Teste consumidor/integração ponta a ponta: falha imediatamente sem a implementação."""
    import importlib.util

    from arkhe_runtime.ledger_v0616 import (
        AnchorAuthorityService,
        LedgerV0616,
        is_hex64,
        quarantine_and_recover_segment,
        register_new_ledger,
        validate_identifier,
        write_append_fsync,
    )

    # Contrato F0.1: SAFE_ID_RE e HEX64_RE devem rejeitar '\n' final (em arkhe_runtime e orch_m1_m4_recovery_v0617)
    valid_hex64 = "a" * 64
    assert validate_identifier("obs-1") == "obs-1"
    with pytest.raises(IntegrityError):
        validate_identifier("obs-1\n")
    assert cl_mod.SAFE_ID_RE.match("obs-1\n") is None
    assert cl_mod.SAFE_ID_RE.fullmatch("obs-1\n") is None
    assert is_hex64(valid_hex64) is True
    assert is_hex64(valid_hex64 + "\n") is False
    assert cl_mod.HEX64_RE.match(valid_hex64 + "\n") is None
    assert cl_mod.HEX64_RE.fullmatch(valid_hex64 + "\n") is None

    orch_path = Path(__file__).resolve().parents[3] / "scripts" / "orch_m1_m4_recovery_v0617.py"
    orch_spec = importlib.util.spec_from_file_location("orch_m1_m4_recovery_v0617_probe", orch_path)
    assert orch_spec is not None and orch_spec.loader is not None
    orch_mod = importlib.util.module_from_spec(orch_spec)
    orch_spec.loader.exec_module(orch_mod)
    assert orch_mod.validate_identifier("obs-1") == "obs-1"
    with pytest.raises(orch_mod.IntegrityError):
        orch_mod.validate_identifier("obs-1\n")
    assert orch_mod.SAFE_ID_RE.match("obs-1\n") is None
    assert orch_mod.SAFE_ID_RE.fullmatch("obs-1\n") is None
    assert orch_mod.is_hex64(valid_hex64) is True
    assert orch_mod.is_hex64(valid_hex64 + "\n") is False
    assert orch_mod.HEX64_RE.match(valid_hex64 + "\n") is None
    assert orch_mod.HEX64_RE.fullmatch(valid_hex64 + "\n") is None

    signers, ts = _build_signers_and_trust_store()
    assert isinstance(signers["anchor"], PrincipalSignerProtocol)
    assert isinstance(ts, AuthorityTrustStoreProtocol)

    root = str(tmp_path)
    anchor_path = os.path.join(root, "anchor_registry.json")
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=signers["anchor"], allowed_root=root
    )
    assert isinstance(anc, AnchorAuthorityServiceProtocol)
    anc.initialize_empty_registry()

    orig_path = os.path.join(root, "primary.jsonl")
    register_new_ledger(orig_path, anc, ledger_id="led-consumer-primary")
    ledger = LedgerV0616(orig_path, anc)
    assert isinstance(ledger, LedgerV0616Protocol)

    ledger.transition("c1", "H-CONSUMER", "CREATE", "INIT", signer=signers["orchestrator"])
    ledger.register_evidence("ev-1", "H-CONSUMER", "SUPPORT", "obs-1", signer=signers["observer"])
    write_append_fsync(orig_path, b'{"corrupted_tail')

    quar_path = os.path.join(root, "primary.quarantine.jsonl")
    rec_path = os.path.join(root, "recovered.jsonl")
    manifest = quarantine_and_recover_segment(
        orig_path, quar_path, rec_path, anc, recovered_ledger_id="led-consumer-rec"
    )
    assert manifest["valid_events_recovered"] == 2
    assert manifest["tail_integrity_failed"] is True

    rec_ledger = LedgerV0616(rec_path, anc)
    res = rec_ledger.resume_from_recovery(signers["approver"], True)
    assert res["approved"] is True
    assert res["approval_digest"]

    rec_ledger.adjudicate_evidence(
        "adj-1", "ev-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    rec_ledger.issue_m4_receipt("rc-1", "H-CONSUMER", signer=signers["m4_gate"])
    rec_ledger.transition(
        "res-1", "H-CONSUMER", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-1"
    )

    audit = rec_ledger.verify_ledger_integrity()
    assert audit["verified"] is True
    assert audit["anchor_status"] == "APPROVED"
    assert audit["event_count"] == 5


@pytest.mark.parametrize("bad_value", [math.nan, math.inf, -math.inf])
def test_canonical_json_rejects_nan_and_infinity(bad_value: float) -> None:
    """Ajuste 1 da auditoria estática: canonical_json deve rejeitar NaN/Infinity com allow_nan=False."""
    from arkhe_runtime.ledger_v0616 import canonical_json

    with pytest.raises(ValueError):
        canonical_json({"metric": bad_value})


def test_resume_from_recovery_branch_b_accepts_journal_recorded_with_published_approval(
    tmp_path: Path,
) -> None:
    """Ajuste 2 da auditoria estática: Ramo B aceita JOURNAL_RECORDED quando .recovery_approved.json já foi gravado."""
    from arkhe_runtime.ledger_v0616 import (
        AnchorAuthorityService,
        LedgerV0616,
        approval_op_journal_path,
        approval_record_path,
        quarantine_and_recover_segment,
        register_new_ledger,
        write_append_fsync,
    )
    from arkhe_runtime.ledger_v0616 import ledger_v0616 as ledger_mod

    assert {"JOURNAL_RECORDED", "APPROVAL_PUBLISHED"} == BRANCH_B_RESUMABLE_APPROVAL_PHASES

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc = AnchorAuthorityService(
        os.path.join(root, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anc.initialize_empty_registry()

    src_path = os.path.join(root, "crash_between_publish_and_journal.jsonl")
    register_new_ledger(src_path, anc)
    LedgerV0616(src_path, anc).transition(
        "c1", "H-BRB", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"broken')

    rec_path = src_path + ".rec"
    quarantine_and_recover_segment(src_path, src_path + ".q", rec_path, anc)

    ap_op_p = approval_op_journal_path(rec_path)
    ap_p = approval_record_path(rec_path)
    real_replace = ledger_mod.write_atomic_replace

    def fail_on_approval_published_journal(target_path: str, data: bytes) -> None:
        if target_path == ap_op_p and b'"APPROVAL_PUBLISHED"' in data:
            raise FaultInjectedError("CRASH_BETWEEN_AP_PUBLISH_AND_JOURNAL_UPDATE")
        real_replace(target_path, data)

    with mock.patch.object(
        ledger_mod, "write_atomic_replace", side_effect=fail_on_approval_published_journal
    ):
        with pytest.raises(FaultInjectedError, match="CRASH_BETWEEN_AP_PUBLISH_AND_JOURNAL_UPDATE"):
            LedgerV0616(rec_path, anc).resume_from_recovery(signers["approver"], True)

    # Estado em disco após o crash: sidecar de aprovação existe, mas o journal ainda está em JOURNAL_RECORDED.
    assert os.path.isfile(ap_p)
    with open(ap_op_p, encoding="utf-8") as jf:
        jdoc = json.load(jf)
    assert jdoc["schema"] == APPROVAL_OP_SCHEMA
    assert jdoc["phase"] == "JOURNAL_RECORDED"

    # Retomada com nova instância deve concluir sem erro!
    resumed = LedgerV0616(rec_path, anc)
    res = resumed.resume_from_recovery(signers["approver"], True)
    assert res["approved"] is True
    assert res["approval_digest"]
    resumed.transition("c2", "H-BRB-2", "CREATE", "POST_RECOVERY", signer=signers["orchestrator"])
    audit = resumed.verify_ledger_integrity()
    assert audit["verified"] is True
    assert audit["event_count"] == 2


def test_quarantine_and_recover_segment_has_no_redundant_if_true_ast() -> None:
    """Ajuste 3 da auditoria estática: remover wrapper redundante `if True:` em quarantine_and_recover_segment."""
    from arkhe_runtime.ledger_v0616 import quarantine_and_recover_segment

    src = inspect.getsource(quarantine_and_recover_segment)
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Constant)
            and node.test.value is True
        ):
            pytest.fail(
                "Wrapper redundante `if True:` ainda presente em quarantine_and_recover_segment"
            )


def test_h173_quarantine_rejects_replaced_or_truncated_source_below_anchor(
    tmp_path: Path,
) -> None:
    """H-173 (P0-01): quarantine_and_recover_segment valida matriz completa contra current_* antes de quarentena/journal."""
    assert {"REGISTERED_CLEAN", "CLEAN_VERIFIED", "APPROVED"} == QUARANTINE_ALLOWED_SOURCE_STATUSES
    assert {"RESERVED", "PENDING", "QUARANTINED_SUPERSEDED"} == QUARANTINE_BLOCKED_SOURCE_STATUSES
    assert hasattr(SourceRecoveryPreconditionResult, "__dataclass_fields__")

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc = AnchorAuthorityService(
        os.path.join(root, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anc.initialize_empty_registry()

    src_path = os.path.join(root, "h173_src.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-h173-src")
    led = LedgerV0616(src_path, anc)
    led.transition("c1", "H-173-A", "CREATE", "INIT", signer=signers["orchestrator"])
    led.register_evidence("ev-1", "H-173-A", "SUPPORT", "obs-1", signer=signers["observer"])

    with open(src_path, "rb") as f:
        anchored_bytes = f.read()
    anchored_lines = anchored_bytes.splitlines(keepends=True)
    assert len(anchored_lines) == 2

    q_path = os.path.join(root, "h173_src.q.jsonl")
    r_path = os.path.join(root, "h173_src.rec.jsonl")

    # 1) Truncamento abaixo de current_event_count (com cauda corrompida) -> rejeitado antes de criar journal/quarentena
    write_atomic_replace(src_path, anchored_lines[0] + b'{"corrupted_tail')
    with pytest.raises(IntegrityError, match=SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR):
        quarantine_and_recover_segment(src_path, q_path, r_path, anc)
    assert not os.path.exists(recovery_op_journal_path(r_path))
    assert not os.path.exists(q_path)
    assert not os.path.exists(r_path)

    # 2) Substituição total do arquivo de origem por outros 2 eventos válidos + cauda corrompida -> rejeitado
    alt_path = os.path.join(root, "h173_alt.jsonl")
    register_new_ledger(alt_path, anc, ledger_id="led-h173-alt")
    alt_led = LedgerV0616(alt_path, anc)
    alt_led.transition("alt-c1", "H-ALT", "CREATE", "INIT", signer=signers["orchestrator"])
    alt_led.register_evidence("alt-ev-1", "H-ALT", "SUPPORT", "alt-obs", signer=signers["observer"])
    with open(alt_path, "rb") as f:
        alt_bytes = f.read()
    write_atomic_replace(src_path, alt_bytes + b'{"corrupted_tail')
    with pytest.raises(IntegrityError, match=SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR):
        quarantine_and_recover_segment(src_path, q_path, r_path, anc)
    assert not os.path.exists(recovery_op_journal_path(r_path))
    assert not os.path.exists(q_path)
    assert not os.path.exists(r_path)

    # 3) Mutação não ancorada sem cauda corrompida (evento válido injetado externamente) -> rejeitado
    src_entry = anc.get_entry(src_path)
    assert src_entry is not None
    extra_ev = sign_and_finalize_event(
        {
            "event_id": "injected-unanchored",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "investigation_id": "inv-injected-173",
            "hypothesis_id": "H-173-A",
            "policy_version": POLICY_VERSION,
        },
        src_entry["current_head_digest"],
        signers["operator"],
    )
    write_atomic_replace(src_path, anchored_bytes + canonical_bytes(extra_ev) + b"\n")
    with pytest.raises(IntegrityError, match=SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR):
        quarantine_and_recover_segment(src_path, q_path, r_path, anc)
    assert not os.path.exists(recovery_op_journal_path(r_path))
    assert not os.path.exists(q_path)

    # 4) Origem em estado RESERVED bloqueada explicitamente
    res_path = os.path.join(root, "h173_reserved.jsonl")
    reserve_new_ledger(res_path, anc, ledger_id="led-h173-res")
    with pytest.raises(IntegrityError, match="SOURCE_LEDGER_STATUS_BLOCKED_FOR_QUARANTINE"):
        quarantine_and_recover_segment(res_path, res_path + ".q", res_path + ".r", anc)

    # 5) Caminho positivo com cauda corrompida preservando os 2 eventos ancorados -> PENDING
    write_atomic_replace(src_path, anchored_bytes + b'{"corrupted_tail')
    mf = quarantine_and_recover_segment(src_path, q_path, r_path, anc)
    assert mf["valid_events_recovered"] == 2
    assert mf["tail_integrity_failed"] is True
    assert anc.get_entry(r_path)["status"] == "PENDING"
    assert anc.get_entry(src_path)["status"] == "QUARANTINED_SUPERSEDED"

    # 6) Origem em estado PENDING e QUARANTINED_SUPERSEDED bloqueadas explicitamente
    with pytest.raises(IntegrityError, match="SOURCE_LEDGER_STATUS_BLOCKED_FOR_QUARANTINE"):
        quarantine_and_recover_segment(r_path, r_path + ".q2", r_path + ".r2", anc)
    with pytest.raises(IntegrityError, match="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED"):
        quarantine_and_recover_segment(src_path, src_path + ".q2", src_path + ".r2", anc)


def test_h174_approved_resume_rejects_post_approval_tail_mismatch(tmp_path: Path) -> None:
    """H-174 (P0-04): ramo APPROVED de resume_from_recovery exige replay/head/contagem/SHA-256 contra current_* do anchor."""
    from arkhe_runtime.ledger_v0616 import approval_op_journal_path

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc = AnchorAuthorityService(
        os.path.join(root, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anc.initialize_empty_registry()

    src_path = os.path.join(root, "h174_src.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-h174-src")
    LedgerV0616(src_path, anc).transition(
        "c1", "H-174-A", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"corrupted_tail')

    q_path = os.path.join(root, "h174_src.q.jsonl")
    rec_path = os.path.join(root, "h174_src.rec.jsonl")
    quarantine_and_recover_segment(src_path, q_path, rec_path, anc)

    # Induz crash após commit APPROVED no anchor, mantendo .pending_recovery e .approval_op.json em disco
    with pytest.raises(FaultInjectedError, match="AFTER_ANCHOR_APPROVED"):
        LedgerV0616(rec_path, anc).resume_from_recovery(
            signers["approver"], True, fault_at="AFTER_ANCHOR_APPROVED"
        )

    mk_p = pending_marker_path(rec_path)
    ap_op_p = approval_op_journal_path(rec_path)
    assert os.path.isfile(mk_p)
    assert os.path.isfile(ap_op_p)

    anchor_entry = anc.get_entry(rec_path)
    assert anchor_entry is not None
    assert anchor_entry["status"] == "APPROVED"

    with open(rec_path, "rb") as f:
        approved_bytes = f.read()

    # Injeta evento assinado válido após o snapshot aprovado sem avançar o anchor:
    # o prefixo [:snap_n] continua idêntico a recovered_sha256, mas current_* diverge!
    rogue_tail_ev = sign_and_finalize_event(
        {
            "event_id": "post-approval-unanchored",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "investigation_id": "inv-rogue-174-1",
            "hypothesis_id": "H-174-A",
            "policy_version": POLICY_VERSION,
        },
        anchor_entry["current_head_digest"],
        signers["operator"],
    )
    write_append_fsync(rec_path, canonical_bytes(rogue_tail_ev) + b"\n")

    with pytest.raises(IntegrityError, match=APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH):
        LedgerV0616(rec_path, anc).resume_from_recovery(signers["approver"], True)

    # Limpeza NÃO pode ocorrer quando a validação fail-closed falha
    assert os.path.isfile(mk_p)
    assert os.path.isfile(ap_op_p)

    # Restaurando exatamente os bytes ancorados, a retomada idempotente conclui e limpa os sidecars
    write_atomic_replace(rec_path, approved_bytes)
    res = LedgerV0616(rec_path, anc).resume_from_recovery(signers["approver"], True)
    assert res["status"] == "IDEMPOTENT_RESUME_COMPLETED"
    assert not os.path.exists(mk_p)
    assert not os.path.exists(ap_op_p)

    # Após transação legítima pós-aprovação, nova divergência de cauda também falha fechado
    rec_led = LedgerV0616(rec_path, anc)
    rec_led.transition("c2", "H-174-B", "CREATE", "INIT", signer=signers["orchestrator"])
    ent_after_tx = anc.get_entry(rec_path)
    assert ent_after_tx is not None
    assert ent_after_tx["current_event_count"] == 2
    rogue_tail_ev2 = sign_and_finalize_event(
        {
            "event_id": "post-tx-unanchored",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "investigation_id": "inv-rogue-174-2",
            "hypothesis_id": "H-174-B",
            "policy_version": POLICY_VERSION,
        },
        ent_after_tx["current_head_digest"],
        signers["operator"],
    )
    write_append_fsync(rec_path, canonical_bytes(rogue_tail_ev2) + b"\n")
    with pytest.raises(IntegrityError, match=APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH):
        rec_led.resume_from_recovery(signers["approver"], True)


class _InMemoryMonotonicWitness:
    """Testemunha monotônica em memória para validação anti-rollback (H-176 / P0-02)."""

    def __init__(self, initial_epoch: int = 0) -> None:
        self._min_epoch = initial_epoch
        self.history: list[tuple[int, str]] = []

    def read_min_epoch(self) -> int:
        return self._min_epoch

    def advance_epoch(self, new_epoch: int, registry_digest: str) -> None:
        if new_epoch < self._min_epoch:
            raise IntegrityError("WITNESS_NON_MONOTONIC_ADVANCE")
        self._min_epoch = new_epoch
        self.history.append((new_epoch, registry_digest))


def test_h175_commit_head_advance_rejects_forged_unsigned_event(tmp_path: Path) -> None:
    """P0-03 (H-175): commit_head_advance() rejeita eventos forjados, sem assinatura, digest inválido ou sha inválido."""
    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anchor_path = os.path.join(root, "anchor_registry.json")
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=signers["anchor"], allowed_root=root
    )
    anc.initialize_empty_registry()

    led_path = os.path.join(root, "h175.jsonl")
    entry0 = register_new_ledger(led_path, anc, ledger_id="led-h175")
    prev_head = entry0["current_head_digest"]
    prev_count = entry0["current_event_count"]
    prev_sha = entry0["current_file_sha256"]
    valid_next_sha = "a" * 64

    # 1. Evento forjado sem assinatura nem campos mínimos
    forged_unsigned = {
        "event_id": "forged-01",
        "event_kind": "HYPOTHESIS_TRANSITION",
        "policy_version": POLICY_VERSION,
        "previous_event_digest": prev_head,
        "event_digest": "b" * 64,
    }
    with pytest.raises(IntegrityError, match="BAD_EVENT_DIGEST"):
        anc.commit_head_advance(
            ledger_path=led_path,
            expected_prev_head=prev_head,
            expected_prev_count=prev_count,
            expected_prev_file_sha=prev_sha,
            new_event=forged_unsigned,
            new_file_sha256=valid_next_sha,
        )

    # 2. Evento com event_digest recalculado, porém sem assinatura Ed25519 válida
    unsigned_with_valid_digest = {
        "event_id": "forged-02",
        "event_kind": "MANDATORY_INVESTIGATION_OPENED",
        "investigation_id": "INV-FORGED",
        "hypothesis_id": "H-FORGED",
        "policy_version": POLICY_VERSION,
        "previous_event_digest": prev_head,
        "actor_principal_id": signers["operator"].principal_id,
        "actor_role": signers["operator"].role,
        "actor_signature_ed25519": "00" * 64,
    }
    unsigned_with_valid_digest["event_digest"] = sha256_json(unsigned_with_valid_digest)
    with pytest.raises(AdjudicationError, match="ED25519_SIGNATURE_INVALID"):
        anc.commit_head_advance(
            ledger_path=led_path,
            expected_prev_head=prev_head,
            expected_prev_count=prev_count,
            expected_prev_file_sha=prev_sha,
            new_event=unsigned_with_valid_digest,
            new_file_sha256=valid_next_sha,
        )

    # 3. Evento assinado com policy_version inválida
    bad_policy_ev = sign_and_finalize_event(
        {
            "event_id": "bad-pol-01",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "investigation_id": "INV-1",
            "hypothesis_id": "H-1",
            "policy_version": "ocrh-policy-forged",
        },
        prev_head,
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="POLICY_VERSION_MISMATCH"):
        anc.commit_head_advance(
            ledger_path=led_path,
            expected_prev_head=prev_head,
            expected_prev_count=prev_count,
            expected_prev_file_sha=prev_sha,
            new_event=bad_policy_ev,
            new_file_sha256=valid_next_sha,
        )

    # 4a. Evento assinado com chaves obrigatórias ausentes (EVENT_ALLOWED_KEYS_BY_KIND)
    malformed_signed = sign_and_finalize_event(
        {
            "event_id": "malformed-01",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "policy_version": POLICY_VERSION,
        },
        prev_head,
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="MISSING_EVENT_KEYS"):
        anc.commit_head_advance(
            ledger_path=led_path,
            expected_prev_head=prev_head,
            expected_prev_count=prev_count,
            expected_prev_file_sha=prev_sha,
            new_event=malformed_signed,
            new_file_sha256=valid_next_sha,
        )

    # 4b. Evento assinado com chave extra não autorizada (EVENT_ALLOWED_KEYS_BY_KIND)
    extra_key_signed = sign_and_finalize_event(
        {
            "event_id": "extra-key-01",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "investigation_id": "INV-EXTRA-01",
            "hypothesis_id": "H-EXTRA",
            "policy_version": POLICY_VERSION,
            "injected_extra_field": "forged",
        },
        prev_head,
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="UNEXPECTED_EVENT_KEYS"):
        anc.commit_head_advance(
            ledger_path=led_path,
            expected_prev_head=prev_head,
            expected_prev_count=prev_count,
            expected_prev_file_sha=prev_sha,
            new_event=extra_key_signed,
            new_file_sha256=valid_next_sha,
        )

    # 4c. Evento assinado com todas as chaves, porém identificador inválido
    bad_ident_signed = sign_and_finalize_event(
        {
            "event_id": "bad-ident-01",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "investigation_id": "",
            "hypothesis_id": "H-BAD",
            "policy_version": POLICY_VERSION,
        },
        prev_head,
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
        anc.commit_head_advance(
            ledger_path=led_path,
            expected_prev_head=prev_head,
            expected_prev_count=prev_count,
            expected_prev_file_sha=prev_sha,
            new_event=bad_ident_signed,
            new_file_sha256=valid_next_sha,
        )

    # 5. new_file_sha256 inválido (não hex64)
    valid_ev = sign_and_finalize_event(
        {
            "event_id": "inv-ok-01",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "investigation_id": "INV-OK-01",
            "hypothesis_id": "H-OK",
            "policy_version": POLICY_VERSION,
        },
        prev_head,
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="INVALID_NEW_FILE_SHA256"):
        anc.commit_head_advance(
            ledger_path=led_path,
            expected_prev_head=prev_head,
            expected_prev_count=prev_count,
            expected_prev_file_sha=prev_sha,
            new_event=valid_ev,
            new_file_sha256="not-a-hex64",
        )

    # O estado da âncora deve permanecer intacto após todas as rejeições
    unchanged = anc.get_entry(led_path)
    assert unchanged is not None
    assert unchanged["current_head_digest"] == prev_head
    assert unchanged["current_event_count"] == 0
    assert unchanged["current_file_sha256"] == prev_sha

    # 6. Evento validamente assinado com new_file_sha256 hex64 avança o head
    advanced = anc.commit_head_advance(
        ledger_path=led_path,
        expected_prev_head=prev_head,
        expected_prev_count=prev_count,
        expected_prev_file_sha=prev_sha,
        new_event=valid_ev,
        new_file_sha256=valid_next_sha,
    )
    assert advanced["current_head_digest"] == valid_ev["event_digest"]
    assert advanced["current_event_count"] == 1
    assert advanced["current_file_sha256"] == valid_next_sha


def test_h176_anchor_rollback_rejected_by_monotonic_witness(tmp_path: Path) -> None:
    """P0-02 (H-176): testemunha monotônica bloqueia rollback do registro de âncoras e exige testemunha em NCA_001_CONTROLLED."""
    from arkhe_runtime.ledger_v0616 import (
        ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
        NCA_001_CONTROLLED_PROFILE,
        AntiRollbackPolicy,
        MonotonicEpochWitnessProtocol,
    )

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)

    # Sem testemunha: perfil NCA_001_CONTROLLED e política EXTERNAL_WITNESS_REQUIRED falham fechado
    with pytest.raises(
        IntegrityError, match="ANCHOR_EXTERNAL_WITNESS_REQUIRED_FOR_NCA_001_CONTROLLED"
    ):
        AnchorAuthorityService(
            os.path.join(root, "nca_no_witness.json"),
            ts,
            authority_signer=signers["anchor"],
            allowed_root=root,
            deployment_profile=NCA_001_CONTROLLED_PROFILE,
        )

    with pytest.raises(IntegrityError, match="ANCHOR_EXTERNAL_WITNESS_REQUIRED"):
        AnchorAuthorityService(
            os.path.join(root, "req_no_witness.json"),
            ts,
            authority_signer=signers["anchor"],
            allowed_root=root,
            anti_rollback_policy=AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED,
        )

    # Sem testemunha em modo local dev: deployment_scope restrito explicitamente
    local_anchor_path = os.path.join(root, "local_dev_anchor.json")
    local_anc = AnchorAuthorityService(
        local_anchor_path,
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    assert local_anc.deployment_scope == ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY
    assert local_anc.anti_rollback_policy == AntiRollbackPolicy.LOCAL_DEV_ONLY_RESTRICTED
    local_doc = local_anc.initialize_empty_registry()
    assert local_doc["deployment_scope"] == "LOCAL_DEV_ONLY_NO_EXTERNAL_WITNESS"

    # Com testemunha monotônica em perfil NCA_001_CONTROLLED: rollback do arquivo assinado falha fechado
    witness = _InMemoryMonotonicWitness()
    assert isinstance(witness, MonotonicEpochWitnessProtocol)
    anchor_path = os.path.join(root, "witnessed_anchor.json")
    anc = AnchorAuthorityService(
        anchor_path,
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    assert anc.anti_rollback_policy == AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED
    anc.initialize_empty_registry()
    assert witness.read_min_epoch() == 1

    led_path = os.path.join(root, "h176.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-h176")
    ledger = LedgerV0616(led_path, anc)
    ledger.transition("c1", "H-176", "CREATE", "INIT", signer=signers["orchestrator"])

    # Salva snapshot assinado válido do registro na época N
    doc_before = anc.load_verified_unlocked()
    epoch_before = doc_before["registry_epoch"]
    assert witness.read_min_epoch() == epoch_before
    stale_anchor_bytes = Path(anchor_path).read_bytes()

    # Avança o ledger e a âncora para época N+1
    ledger.register_evidence("ev-176", "H-176", "SUPPORT", "obs-176", signer=signers["observer"])
    doc_after = anc.load_verified_unlocked()
    assert doc_after["registry_epoch"] == epoch_before + 1
    assert witness.read_min_epoch() == epoch_before + 1

    # Atacante restaura o arquivo de âncora assinado antigo (época N < witness_min_epoch N+1)
    write_atomic_replace(anchor_path, stale_anchor_bytes)

    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        anc.load_verified_unlocked()
    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        anc.get_entry(led_path)
    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        ledger.verify_ledger_integrity()


def test_h184_mutate_under_lock_fails_closed_when_registry_missing(tmp_path: Path) -> None:
    """P1-08 (H-184): _mutate_under_lock() falha fechado quando o arquivo de âncora está ausente (sem recriação silenciosa)."""
    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anchor_path = os.path.join(root, "missing_anchor.json")
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=signers["anchor"], allowed_root=root
    )

    # 1. Sem initialize_empty_registry(): qualquer mutação falha fechado e NÃO cria o arquivo
    led_path = os.path.join(root, "h184.jsonl")
    with pytest.raises(IntegrityError, match="ANCHOR_UNAVAILABLE_FAIL_CLOSED"):
        anc.reserve_ledger(led_path, ledger_id="led-h184")
    assert not os.path.exists(anchor_path)

    # 2. Após inicialização e uso, se o arquivo desaparecer, mutação subsequente falha fechado sem recriar
    anc.initialize_empty_registry()
    register_new_ledger(led_path, anc, ledger_id="led-h184")
    ledger = LedgerV0616(led_path, anc)
    ledger.transition("c1", "H-184", "CREATE", "INIT", signer=signers["orchestrator"])

    os.unlink(anchor_path)
    assert not os.path.exists(anchor_path)

    with pytest.raises(IntegrityError, match="ANCHOR_UNAVAILABLE_FAIL_CLOSED"):
        anc.reserve_ledger(os.path.join(root, "h184_other.jsonl"), ledger_id="led-h184-2")
    assert not os.path.exists(anchor_path)

    with pytest.raises(IntegrityError, match="ANCHOR_UNAVAILABLE_FAIL_CLOSED"):
        ledger.register_evidence("ev-184", "H-184", "SUPPORT", "obs", signer=signers["observer"])
    assert not os.path.exists(anchor_path)


def test_h177_reconcile_tx_requires_full_triple_and_closed_intent_schema(tmp_path: Path) -> None:
    """P1-01 & P1-02: reconcile_in_flight_tx exige triplo completo no Caso 1 e schema fechado no .tx_intent.json."""
    from arkhe_runtime.ledger_v0616 import (
        TX_INTENT_KEYS,
        tx_intent_journal_path,
        validate_tx_intent_v0617,
    )

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc_p = os.path.join(root, "anchor_registry.json")
    anc = AnchorAuthorityService(anc_p, ts, authority_signer=signers["anchor"], allowed_root=root)
    anc.initialize_empty_registry()

    led_p = os.path.join(root, "tx_p101_p102.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-h177")
    led = LedgerV0616(led_p, anc)
    led.transition("c1", "H-177", "CREATE", "INIT", signer=signers["orchestrator"])

    # Crash AFTER_TX_INTENT (before append)
    with pytest.raises(FaultInjectedError):
        led.transition(
            "c2",
            "H-177-B",
            "CREATE",
            "INIT",
            signer=signers["orchestrator"],
            fault_at="AFTER_TX_INTENT",
        )

    tx_p = tx_intent_journal_path(led_p)
    assert os.path.isfile(tx_p)
    saved_intent_bytes = open(tx_p, "rb").read()
    valid_intent = json.loads(saved_intent_bytes.decode("utf-8"))
    assert set(valid_intent.keys()) == TX_INTENT_KEYS
    validate_tx_intent_v0617(valid_intent)

    # P1-02a: JSON corrompido -> IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED"), nunca JSONDecodeError
    write_atomic_replace(tx_p, b"{corrupt-json-intent")
    with pytest.raises(IntegrityError, match="TX_INTENT_CORRUPT_FAIL_CLOSED"):
        led.reconcile_in_flight_tx()
    assert os.path.lexists(tx_p)

    # P1-02b: Chave extra no schema fechado -> IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED")
    extra_key_intent = copy.deepcopy(valid_intent)
    extra_key_intent["unexpected_extra"] = 1
    write_atomic_replace(tx_p, canonical_bytes(extra_key_intent))
    with pytest.raises(IntegrityError, match="TX_INTENT_CORRUPT_FAIL_CLOSED"):
        led.reconcile_in_flight_tx()

    # P1-02c: Tipo inválido (bool como int) e hex64 inválido -> IntegrityError("TX_INTENT_CORRUPT_FAIL_CLOSED")
    bad_type_intent = copy.deepcopy(valid_intent)
    bad_type_intent["prev_event_count"] = True
    write_atomic_replace(tx_p, canonical_bytes(bad_type_intent))
    with pytest.raises(IntegrityError, match="TX_INTENT_CORRUPT_FAIL_CLOSED"):
        led.reconcile_in_flight_tx()

    bad_hex_intent = copy.deepcopy(valid_intent)
    bad_hex_intent["new_file_sha256"] = "not-a-hex64"
    write_atomic_replace(tx_p, canonical_bytes(bad_hex_intent))
    with pytest.raises(IntegrityError, match="TX_INTENT_CORRUPT_FAIL_CLOSED"):
        led.reconcile_in_flight_tx()

    # P1-02d: Symlink no .tx_intent.json -> SYMLINK_COMPONENT_REJECTED
    decoy = os.path.join(root, "decoy_intent.json")
    write_atomic_replace(decoy, saved_intent_bytes)
    os.unlink(tx_p)
    os.symlink(decoy, tx_p)
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        led.reconcile_in_flight_tx()
    os.unlink(tx_p)
    write_atomic_replace(tx_p, saved_intent_bytes)

    # P1-01: Caso 1 deve exigir triplo completo (current_head_digest, current_event_count, current_file_sha256).
    # Diverge apenas current_file_sha256 mantendo current_head_digest == prev_head_digest!
    saved_anc_bytes = open(anc_p, "rb").read()
    anc_doc = anc.load_verified_unlocked()
    key = anc._canon_key(led_p)

    bad_sha_entries = copy.deepcopy(anc_doc["entries"])
    bad_sha_entries[key]["current_file_sha256"] = "aa" * 32
    write_atomic_replace(
        anc_p,
        canonical_bytes(anc._sign_registry_doc(anc_doc["registry_epoch"] + 1, bad_sha_entries)),
    )
    with pytest.raises(IntegrityError, match="TX_DIVERGENT_STATE_REQUIRES_QUARANTINE_RECOVERY"):
        led.reconcile_in_flight_tx()
    assert os.path.isfile(tx_p)

    # Diverge apenas current_event_count mantendo current_head_digest == prev_head_digest!
    bad_cnt_entries = copy.deepcopy(anc_doc["entries"])
    bad_cnt_entries[key]["current_event_count"] = valid_intent["prev_event_count"] + 1
    write_atomic_replace(
        anc_p,
        canonical_bytes(anc._sign_registry_doc(anc_doc["registry_epoch"] + 1, bad_cnt_entries)),
    )
    with pytest.raises(IntegrityError, match="TX_DIVERGENT_STATE_REQUIRES_QUARANTINE_RECOVERY"):
        led.reconcile_in_flight_tx()
    assert os.path.isfile(tx_p)

    # Controle positivo: restaura âncora coerente -> rollback limpo do intent não anexado
    write_atomic_replace(anc_p, saved_anc_bytes)
    res = led.reconcile_in_flight_tx()
    assert res["status"] == "ROLLED_BACK_UNAPPENDED_INTENT"
    assert not os.path.exists(tx_p)
    assert led.verify_ledger_integrity()["event_count"] == 1


def test_h178_recovery_resume_enforces_phase_artifact_matrix(tmp_path: Path) -> None:
    """P1-03: quarantine_and_recover_segment valida .recovery_op.json em schema fechado e impõe matriz fase<->artefatos."""
    from arkhe_runtime.ledger_v0616 import (
        RECOVERY_OP_KEYS,
        RECOVERY_OP_PHASES,
        validate_recovery_op_v0617,
    )

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc_p = os.path.join(root, "anchor_registry.json")
    anc = AnchorAuthorityService(anc_p, ts, authority_signer=signers["anchor"], allowed_root=root)
    anc.initialize_empty_registry()

    src_p = os.path.join(root, "p103_src.jsonl")
    register_new_ledger(src_p, anc, ledger_id="led-p103-src")
    LedgerV0616(src_p, anc).transition(
        "c1", "H-178", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_p, b'{"corrupt_tail')

    q_p, r_p = src_p + ".q", src_p + ".rec"
    with pytest.raises(FaultInjectedError):
        quarantine_and_recover_segment(src_p, q_p, r_p, anc, fault_at="AFTER_RECOVERED_PUBLISHED")

    op_p = recovery_op_journal_path(r_p)
    saved_jdoc = json.loads(open(op_p, encoding="utf-8").read())
    assert set(saved_jdoc.keys()) == RECOVERY_OP_KEYS
    assert saved_jdoc["phase"] == "RECOVERED_PUBLISHED"
    assert saved_jdoc["phase"] in RECOVERY_OP_PHASES
    validate_recovery_op_v0617(saved_jdoc)

    # 1. JSON corrompido em .recovery_op.json -> RECOVERY_OP_CORRUPT_FAIL_CLOSED
    write_atomic_replace(op_p, b"{bad-json")
    with pytest.raises(IntegrityError, match="RECOVERY_OP_CORRUPT_FAIL_CLOSED"):
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)

    # 2. Chave extra / fase desconhecida -> RECOVERY_OP_CORRUPT_FAIL_CLOSED
    bad_extra = {**saved_jdoc, "rogue": True}
    write_atomic_replace(op_p, canonical_bytes(bad_extra))
    with pytest.raises(IntegrityError, match="RECOVERY_OP_CORRUPT_FAIL_CLOSED"):
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)

    bad_phase = {**saved_jdoc, "phase": "NON_EXISTENT_PHASE"}
    write_atomic_replace(op_p, canonical_bytes(bad_phase))
    with pytest.raises(IntegrityError, match="RECOVERY_OP_CORRUPT_FAIL_CLOSED"):
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)

    # 3. Combinações impossíveis na matriz (phase, quar_abs, rec_abs, mf_p, mk_p, anchor_entry):
    # 3a. phase=STARTED mas rec_abs já existe em disco
    impossible_started = {**saved_jdoc, "phase": "STARTED"}
    write_atomic_replace(op_p, canonical_bytes(impossible_started))
    with pytest.raises(IntegrityError, match="IMPOSSIBLE_PHASE_ARTIFACT_MATRIX"):
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)

    # 3b. phase=ANCHOR_COMMITTED mas âncora ainda não foi commitada (e mf_p/mk_p não existem)
    impossible_committed = {**saved_jdoc, "phase": "ANCHOR_COMMITTED"}
    write_atomic_replace(op_p, canonical_bytes(impossible_committed))
    with pytest.raises(IntegrityError, match="IMPOSSIBLE_PHASE_ARTIFACT_MATRIX"):
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)

    # 3c. phase=QUARANTINE_PUBLISHED mas quar_abs ausente
    saved_q_bytes = open(q_p, "rb").read()
    os.unlink(q_p)
    write_atomic_replace(op_p, canonical_bytes({**saved_jdoc, "phase": "QUARANTINE_PUBLISHED"}))
    with pytest.raises(IntegrityError, match="IMPOSSIBLE_PHASE_ARTIFACT_MATRIX"):
        quarantine_and_recover_segment(src_p, q_p, r_p, anc)
    write_atomic_replace(q_p, saved_q_bytes)

    # 3d. phase=PENDING_PUBLISHED em recuperação limpa (tail_failed=False) -> impossível!
    clean_src = os.path.join(root, "p103_clean_src.jsonl")
    register_new_ledger(clean_src, anc, ledger_id="led-p103-clean")
    LedgerV0616(clean_src, anc).transition(
        "c1", "H-178-CLEAN", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    cq, cr = clean_src + ".q", clean_src + ".rec"
    with pytest.raises(FaultInjectedError):
        quarantine_and_recover_segment(clean_src, cq, cr, anc, fault_at="AFTER_MANIFEST_PUBLISHED")
    c_op = recovery_op_journal_path(cr)
    c_jdoc = json.loads(open(c_op, encoding="utf-8").read())
    write_atomic_replace(c_op, canonical_bytes({**c_jdoc, "phase": "PENDING_PUBLISHED"}))
    with pytest.raises(IntegrityError, match="IMPOSSIBLE_PHASE_ARTIFACT_MATRIX"):
        quarantine_and_recover_segment(clean_src, cq, cr, anc)

    # 4. Controle positivo: restaurar jdoc legítimo em RECOVERED_PUBLISHED -> retoma por fase e conclui!
    write_atomic_replace(op_p, canonical_bytes(saved_jdoc))
    mf = quarantine_and_recover_segment(src_p, q_p, r_p, anc)
    assert mf["valid_events_recovered"] == 1
    assert mf["tail_integrity_failed"] is True
    assert not os.path.exists(op_p)


def test_h179_commit_recovery_outcome_enforces_full_binding_and_closed_superseded(
    tmp_path: Path,
) -> None:
    """P1-04 & P1-05: commit_recovery_outcome valida manifest/digest e vinculação integral; QUARANTINED_SUPERSEDED impõe variantes fechadas."""
    from arkhe_runtime.ledger_v0616 import (
        QUARANTINED_SUPERSEDED_VARIANTS,
        classify_quarantined_superseded_variant_v0617,
    )

    assert QUARANTINED_SUPERSEDED_VARIANTS == frozenset(
        {"REGISTERED_CLEAN_ORIGIN", "RECOVERED_ORIGIN"}
    )

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc_p = os.path.join(root, "anchor_registry.json")
    anc = AnchorAuthorityService(anc_p, ts, authority_signer=signers["anchor"], allowed_root=root)
    anc.initialize_empty_registry()

    src_p = os.path.join(root, "p104_src.jsonl")
    register_new_ledger(src_p, anc, ledger_id="led-p104-src")
    LedgerV0616(src_p, anc).transition(
        "c1", "H-179", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_p, b'{"corrupt')

    q_p, r_p = src_p + ".q", src_p + ".rec"
    mf = quarantine_and_recover_segment(src_p, q_p, r_p, anc, recovered_ledger_id="led-p104-rec")
    mf_sha = sha256_json(mf)

    # P1-04a: Chamada direta com manifest_sha256 errado falha fechado dentro da autoridade
    with pytest.raises(IntegrityError, match="MANIFEST_SHA256_MISMATCH_IN_AUTHORITY"):
        anc.commit_recovery_outcome(src_p, r_p, mf, "00" * 32)

    # P1-04b: Chamada direta com manifest estruturalmente inválido falha via validate_manifest_v0616
    bad_mf = copy.deepcopy(mf)
    bad_mf["verified_by_recovery_procedure"] = False
    with pytest.raises(IntegrityError, match="MANIFEST_VERIFICATION_FLAGS_MUST_BE_TRUE"):
        anc.commit_recovery_outcome(src_p, r_p, bad_mf, sha256_json(bad_mf))

    # P1-04c: Controle positivo — reentrada idempotente com vinculação integral retorna entrada existente
    idemp = anc.commit_recovery_outcome(src_p, r_p, mf, mf_sha)
    assert idemp["ledger_id"] == "led-p104-rec"
    assert idemp["status"] == "PENDING"

    # P1-04d: Reentrada idempotente com ledger_id divergente na âncora -> falha fechado!
    saved_anc = open(anc_p, "rb").read()
    doc = anc.load_verified_unlocked()
    rec_key = anc._canon_key(r_p)
    src_key = anc._canon_key(src_p)

    tampered_lid = copy.deepcopy(doc["entries"])
    tampered_lid[rec_key]["ledger_id"] = "led-other-id"
    write_atomic_replace(
        anc_p, canonical_bytes(anc._sign_registry_doc(doc["registry_epoch"] + 1, tampered_lid))
    )
    with pytest.raises(IntegrityError, match="IDEMPOTENT_RECOVERY_BINDING_MISMATCH"):
        anc.commit_recovery_outcome(src_p, r_p, mf, mf_sha)

    # P1-04e: Reentrada idempotente com origem NÃO QUARANTINED_SUPERSEDED -> falha fechado!
    tampered_src = copy.deepcopy(doc["entries"])
    tampered_src[src_key]["status"] = "REGISTERED_CLEAN"
    write_atomic_replace(
        anc_p, canonical_bytes(anc._sign_registry_doc(doc["registry_epoch"] + 1, tampered_src))
    )
    with pytest.raises(IntegrityError, match="IDEMPOTENT_RECOVERY_BINDING_MISMATCH"):
        anc.commit_recovery_outcome(src_p, r_p, mf, mf_sha)

    write_atomic_replace(anc_p, saved_anc)

    # P1-05: Variantes fechadas de QUARANTINED_SUPERSEDED
    clean_q_entry = anc.get_entry(src_p)
    assert clean_q_entry is not None
    assert clean_q_entry["status"] == "QUARANTINED_SUPERSEDED"
    validate_anchor_entry_v0616(clean_q_entry, src_key)
    assert (
        classify_quarantined_superseded_variant_v0617(clean_q_entry, src_key)
        == "REGISTERED_CLEAN_ORIGIN"
    )

    # Variante 2 válida (origem recuperada APPROVED -> QUARANTINED_SUPERSEDED)
    LedgerV0616(r_p, anc).resume_from_recovery(signers["approver"], True)
    write_append_fsync(r_p, b'{"corrupt_again')
    quarantine_and_recover_segment(r_p, r_p + ".q2", r_p + ".rec2", anc)
    rec_q_entry = anc.get_entry(r_p)
    assert rec_q_entry is not None
    assert rec_q_entry["status"] == "QUARANTINED_SUPERSEDED"
    validate_anchor_entry_v0616(rec_q_entry, rec_key)
    assert classify_quarantined_superseded_variant_v0617(rec_q_entry, rec_key) == "RECOVERED_ORIGIN"

    # Híbrido inválido 1: origem REGISTERED_CLEAN com approval_digest não-nulo
    hybrid_clean_with_ap = copy.deepcopy(clean_q_entry)
    hybrid_clean_with_ap["approval_digest"] = "11" * 32
    with pytest.raises(
        IntegrityError, match="FORBIDDEN_APPROVAL_DIGEST_ON_CLEAN_ORIGIN_QUARANTINED"
    ):
        validate_anchor_entry_v0616(hybrid_clean_with_ap, src_key)

    # Híbrido inválido 2: campos de recuperação parcialmente preenchidos
    hybrid_partial = copy.deepcopy(clean_q_entry)
    hybrid_partial["recovery_op_id"] = "recop-hybrid-01"
    with pytest.raises(IntegrityError, match="HYBRID_QUARANTINED_SUPERSEDED_FIELDS"):
        validate_anchor_entry_v0616(hybrid_partial, src_key)

    # Híbrido inválido 3: origem recuperada com expected_original_path relativo
    hybrid_bad_path = copy.deepcopy(rec_q_entry)
    hybrid_bad_path["expected_original_path"] = "relative/path.jsonl"
    with pytest.raises(IntegrityError, match="INVALID_EXPECTED_PATH_ON_QUARANTINED"):
        validate_anchor_entry_v0616(hybrid_bad_path, rec_key)


def test_h180_approved_resume_validates_residual_approval_op_before_unlink(tmp_path: Path) -> None:
    """P1-07: resume_from_recovery (ramo A) valida .approval_op.json residual antes de chamar unlink_and_sync."""
    from arkhe_runtime.ledger_v0616 import (
        APPROVAL_OP_KEYS,
        approval_op_journal_path,
        validate_approval_op_v0617,
    )

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc_p = os.path.join(root, "anchor_registry.json")
    anc = AnchorAuthorityService(anc_p, ts, authority_signer=signers["anchor"], allowed_root=root)
    anc.initialize_empty_registry()

    src_p = os.path.join(root, "p107_src.jsonl")
    register_new_ledger(src_p, anc, ledger_id="led-p107-src")
    LedgerV0616(src_p, anc).transition(
        "c1", "H-180", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_p, b'{"corrupt')

    q_p, r_p = src_p + ".q", src_p + ".rec"
    quarantine_and_recover_segment(src_p, q_p, r_p, anc)

    rec_led = LedgerV0616(r_p, anc)
    # Crash AFTER_ANCHOR_APPROVED: âncora está APPROVED e .approval_op.json residual permanece em disco
    with pytest.raises(FaultInjectedError):
        rec_led.resume_from_recovery(signers["approver"], True, fault_at="AFTER_ANCHOR_APPROVED")

    ap_op_p = approval_op_journal_path(r_p)
    assert os.path.isfile(ap_op_p)
    saved_ap_op_bytes = open(ap_op_p, "rb").read()
    valid_ap_op = json.loads(saved_ap_op_bytes.decode("utf-8"))
    assert set(valid_ap_op.keys()) == APPROVAL_OP_KEYS
    validate_approval_op_v0617(valid_ap_op)

    # 1. JSON corrompido -> falha fechado e NÃO remove .approval_op.json
    write_atomic_replace(ap_op_p, b"{corrupt-approval-op")
    with pytest.raises(IntegrityError, match="APPROVAL_OP_CORRUPT_FAIL_CLOSED"):
        rec_led.resume_from_recovery(signers["approver"], True)
    assert os.path.lexists(ap_op_p)

    # 2. Chave extra no schema fechado -> falha fechado e NÃO remove .approval_op.json
    write_atomic_replace(ap_op_p, canonical_bytes({**valid_ap_op, "extra_field": 1}))
    with pytest.raises(IntegrityError, match="APPROVAL_OP_CORRUPT_FAIL_CLOSED"):
        rec_led.resume_from_recovery(signers["approver"], True)
    assert os.path.lexists(ap_op_p)

    # 3. approval_digest divergente -> falha fechado e NÃO remove .approval_op.json
    write_atomic_replace(ap_op_p, canonical_bytes({**valid_ap_op, "approval_digest": "ff" * 32}))
    with pytest.raises(IntegrityError, match="RESIDUAL_APPROVAL_OP_BINDING_MISMATCH"):
        rec_led.resume_from_recovery(signers["approver"], True)
    assert os.path.lexists(ap_op_p)

    # 4. manifest_sha256 divergente -> falha fechado e NÃO remove .approval_op.json
    write_atomic_replace(ap_op_p, canonical_bytes({**valid_ap_op, "manifest_sha256": "ee" * 32}))
    with pytest.raises(IntegrityError, match="RESIDUAL_APPROVAL_OP_BINDING_MISMATCH"):
        rec_led.resume_from_recovery(signers["approver"], True)
    assert os.path.lexists(ap_op_p)

    # 5. Symlink em .approval_op.json -> falha fechado e NÃO remove o symlink
    decoy = os.path.join(root, "decoy_ap_op.json")
    write_atomic_replace(decoy, saved_ap_op_bytes)
    os.unlink(ap_op_p)
    os.symlink(decoy, ap_op_p)
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        rec_led.resume_from_recovery(signers["approver"], True)
    assert os.path.islink(ap_op_p)
    os.unlink(ap_op_p)

    # 6. Controle positivo: restaurar .approval_op.json válido -> ramo A conclui e remove o journal
    write_atomic_replace(ap_op_p, saved_ap_op_bytes)
    res = rec_led.resume_from_recovery(signers["approver"], True)
    assert res["status"] == "IDEMPOTENT_RESUME_COMPLETED"
    assert not os.path.exists(ap_op_p)
    assert rec_led.verify_ledger_integrity()["verified"] is True


def test_h181_verify_integrity_read_only_vs_writable_state_separation(tmp_path: Path) -> None:
    """H-181 (P1-06): separa verify_integrity_read_only() vs verify_writable_state() nos 6 estados válidos."""
    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc = AnchorAuthorityService(
        os.path.join(root, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anc.initialize_empty_registry()

    # 1. RESERVED -> read_only OK (writable=False), writable_state falha fechado
    res_p = os.path.join(root, "reserved.jsonl")
    reserve_new_ledger(res_p, anc, ledger_id="led-h181-reserved")
    l_res = LedgerV0616(res_p, anc)
    assert isinstance(l_res, LedgerV0616Protocol)

    ro_res = l_res.verify_integrity_read_only()
    assert ro_res["verified"] is True
    assert ro_res["anchor_status"] == "RESERVED"
    assert ro_res["writable"] is False
    assert ro_res["event_count"] == 0
    assert ro_res["head_digest"] == "GENESIS"
    with pytest.raises(IntegrityError, match="ANCHOR_RESERVED_NOT_INITIALIZED"):
        l_res.verify_writable_state()

    # 2. REGISTERED_CLEAN -> ambos retornam verified=True e writable=True
    activate_reserved_ledger(res_p, anc)
    l_res.transition("c1", "H-181", "CREATE", "INIT", signer=signers["orchestrator"])
    ro_clean = l_res.verify_integrity_read_only()
    wr_clean = l_res.verify_writable_state()
    assert ro_clean["verified"] is True
    assert ro_clean["anchor_status"] == "REGISTERED_CLEAN"
    assert ro_clean["writable"] is True
    assert ro_clean["event_count"] == 1
    assert ro_clean["head_digest"] == wr_clean["head_digest"]
    assert wr_clean["writable"] is True

    # 3. CLEAN_VERIFIED -> ambos retornam verified=True e writable=True; origem -> QUARANTINED_SUPERSEDED
    cv_q = os.path.join(root, "cv.quar.jsonl")
    cv_r = os.path.join(root, "cv.rec.jsonl")
    quarantine_and_recover_segment(res_p, cv_q, cv_r, anc, recovered_ledger_id="led-h181-cv")

    # 4. QUARANTINED_SUPERSEDED -> read_only OK (writable=False), writable_state falha fechado
    ro_quar = l_res.verify_integrity_read_only()
    assert ro_quar["verified"] is True
    assert ro_quar["anchor_status"] == "QUARANTINED_SUPERSEDED"
    assert ro_quar["writable"] is False
    assert ro_quar["event_count"] == 1
    assert ro_quar["head_digest"] == ro_clean["head_digest"]
    with pytest.raises(IntegrityError, match="LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE"):
        l_res.verify_writable_state()

    l_cv = LedgerV0616(cv_r, anc)
    ro_cv = l_cv.verify_integrity_read_only()
    wr_cv = l_cv.verify_writable_state()
    assert ro_cv["verified"] is True
    assert ro_cv["anchor_status"] == "CLEAN_VERIFIED"
    assert ro_cv["writable"] is True
    assert ro_cv["event_count"] == 1
    assert wr_cv["anchor_status"] == "CLEAN_VERIFIED"

    # 5. PENDING -> read_only OK (writable=False), writable_state & verify_ledger_integrity falham fechado
    pd_src = os.path.join(root, "pending_src.jsonl")
    register_new_ledger(pd_src, anc, ledger_id="led-h181-pd-src")
    l_pd_src = LedgerV0616(pd_src, anc)
    ev1 = l_pd_src.transition("c1", "H-PD", "CREATE", "INIT", signer=signers["orchestrator"])
    write_append_fsync(pd_src, b'{"corrupt_tail')
    pd_q = os.path.join(root, "pending.quar.jsonl")
    pd_r = os.path.join(root, "pending.rec.jsonl")
    quarantine_and_recover_segment(pd_src, pd_q, pd_r, anc, recovered_ledger_id="led-h181-pd-rec")

    # Origem com cauda corrompida em QUARANTINED_SUPERSEDED continua auditável em read_only!
    ro_pd_src = l_pd_src.verify_integrity_read_only()
    assert ro_pd_src["verified"] is True
    assert ro_pd_src["anchor_status"] == "QUARANTINED_SUPERSEDED"
    assert ro_pd_src["writable"] is False
    assert ro_pd_src["event_count"] == 1
    assert ro_pd_src["head_digest"] == ev1["event_digest"]

    l_pd = LedgerV0616(pd_r, anc)
    ro_pd = l_pd.verify_integrity_read_only()
    assert ro_pd["verified"] is True
    assert ro_pd["anchor_status"] == "PENDING"
    assert ro_pd["writable"] is False
    assert ro_pd["event_count"] == 1
    assert ro_pd["head_digest"] == ev1["event_digest"]
    with pytest.raises(IntegrityError, match="ANCHOR_PENDING_NOT_WRITABLE"):
        l_pd.verify_writable_state()
    with pytest.raises(IntegrityError, match="ANCHOR_PENDING_NOT_WRITABLE"):
        l_pd.verify_ledger_integrity()

    # Adulteração do marcador .pending_recovery em PENDING deve falhar fechado no read_only!
    mk_p = pending_marker_path(pd_r)
    saved_mk = Path(mk_p).read_bytes()
    Path(mk_p).write_bytes(b"0" * 64)
    with pytest.raises(IntegrityError, match="MARKER_MANIFEST_HASH_MISMATCH"):
        l_pd.verify_integrity_read_only()
    Path(mk_p).write_bytes(saved_mk)

    # 6. APPROVED -> ambos retornam verified=True e writable=True
    l_pd.resume_from_recovery(signers["approver"], True)
    ro_ap = l_pd.verify_integrity_read_only()
    wr_ap = l_pd.verify_writable_state()
    assert ro_ap["verified"] is True
    assert ro_ap["anchor_status"] == "APPROVED"
    assert ro_ap["writable"] is True
    assert ro_ap["event_count"] == 1
    assert ro_ap["head_digest"] == ev1["event_digest"]
    assert wr_ap["writable"] is True
    assert l_pd.verify_ledger_integrity() == wr_ap


def test_h182_strict_json_loads_rejects_duplicate_keys_nan_and_extra_event_keys(
    tmp_path: Path,
) -> None:
    """H-182 (F0.1): strict_json_loads rejeita chaves duplicadas/NaN/Infinity, chaves extras em eventos, symlinks e NFS."""
    from arkhe_runtime.ledger_v0616 import (
        EVENT_ALLOWED_KEYS_BY_KIND,
        StrictJsonLoaderProtocol,
        strict_json_loads,
        write_atomic_exclusive_link,
    )
    from arkhe_runtime.ledger_v0616 import (
        domain_semantics_v0616 as ds_mod,
    )
    from arkhe_runtime.ledger_v0616 import (
        ledger_v0616 as ledger_mod,
    )

    assert isinstance(strict_json_loads, StrictJsonLoaderProtocol)
    assert strict_json_loads('{"ok": 1, "nested": {"x": true}}') == {
        "ok": 1,
        "nested": {"x": True},
    }

    # 1. Chaves duplicadas (topo e aninhadas)
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        strict_json_loads('{"k": 1, "k": 2}')
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        strict_json_loads('{"outer": {"dup": "a", "dup": "b"}}')

    # 2. Constantes não-JSON (NaN / Infinity / -Infinity)
    for bad_token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(IntegrityError, match="NON_JSON_CONSTANT_REJECTED"):
            strict_json_loads(f'{{"metric": {bad_token}}}')

    # 3. Replay JSONL rejeita chaves duplicadas e NaN no arquivo em disco
    signers, ts = _build_signers_and_trust_store()
    dup_jsonl = tmp_path / "dup.jsonl"
    dup_jsonl.write_text('{"event_id":"e1","event_id":"e2"}\n', encoding="utf-8")
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        replay_v0616(str(dup_jsonl), ts)

    nan_jsonl = tmp_path / "nan.jsonl"
    nan_jsonl.write_text('{"event_id":"e1","score":NaN}\n', encoding="utf-8")
    with pytest.raises(IntegrityError, match="NON_JSON_CONSTANT_REJECTED"):
        replay_v0616(str(nan_jsonl), ts)

    # 4. Conjunto fechado de chaves por event_kind em apply_event_semantic()
    assert set(EVENT_ALLOWED_KEYS_BY_KIND.keys()) == set(ds_mod.KNOWN_EVENT_KINDS)
    extra_dep_core = {
        "event_id": "dep-extra-01",
        "event_kind": "DEPENDENCY_REGISTERED",
        "depends_on": "H1",
        "dependent": "H2",
        "policy_version": POLICY_VERSION,
        "injected_extra_field": "forged",
    }
    signed_extra_ev = sign_and_finalize_event(extra_dep_core, "GENESIS", signers["operator"])
    with pytest.raises(IntegrityError, match="UNEXPECTED_EVENT_KEYS"):
        apply_event_semantic(ProjectionV0616(), signed_extra_ev, "GENESIS", ts)

    # 5. Guarda anti-symlink em write_atomic_exclusive_link() e write_atomic_replace()
    real_target = tmp_path / "real_target.txt"
    real_target.write_bytes(b"original")
    sym_target = tmp_path / "symlink_target.txt"
    os.symlink(str(real_target), str(sym_target))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_atomic_exclusive_link(str(sym_target), b"blocked")
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_atomic_replace(str(sym_target), b"blocked")
    assert real_target.read_bytes() == b"original"

    # 6. Guarda anti-NFS fail-closed em KernelFileLock
    nfs_lock = tmp_path / "nfs_test.lock"
    for fs_name in ("nfs", "nfs4"):
        with mock.patch.object(cl_mod, "_detect_filesystem_type", return_value=fs_name):
            with pytest.raises(IntegrityError, match="NFS_UNSUPPORTED_FAIL_CLOSED"):
                with KernelFileLock(str(nfs_lock), timeout_sec=0.1):
                    pass

    # 7. Guarda AST: zero chamadas brutas `json.loads` / `json.load` em domain_semantics e ledger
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
                pytest.fail(
                    f"Chamada bruta json.{node.func.attr} proibida encontrada em {mod.__name__}"
                )


def test_authority_trust_store_protocol_signature_parity() -> None:
    """Verifica paridade exata via inspect.signature entre AuthorityTrustStoreProtocol e AuthorityTrustStore."""
    for method_name in ("register_principal", "trust_store_digest", "verify_action_signature"):
        proto_params = list(
            inspect.signature(getattr(AuthorityTrustStoreProtocol, method_name)).parameters.keys()
        )
        impl_params = list(
            inspect.signature(getattr(AuthorityTrustStore, method_name)).parameters.keys()
        )
        assert proto_params == impl_params, (
            f"Divergência de assinatura em {method_name}: protocolo={proto_params} != impl={impl_params}"
        )

    assert list(
        inspect.signature(AuthorityTrustStoreProtocol.verify_action_signature).parameters.keys()
    ) == [
        "self",
        "operation",
        "principal_id",
        "claimed_role",
        "domain_tag",
        "signed_payload",
        "signature_hex",
    ]

    for method_name in (
        "verify_integrity_read_only",
        "verify_writable_state",
        "verify_ledger_integrity",
    ):
        proto_params = list(
            inspect.signature(getattr(LedgerV0616Protocol, method_name)).parameters.keys()
        )
        impl_params = list(inspect.signature(getattr(LedgerV0616, method_name)).parameters.keys())
        assert proto_params == impl_params


def test_strict_json_loads_rejects_oversized_payload_fail_closed(tmp_path: Path) -> None:
    """Anti-DoS (F0.1): strict_json_loads rejeita payloads acima de max_bytes em modo fail-closed."""
    from arkhe_runtime.ledger_v0616 import (
        DEFAULT_MAX_JSON_BYTES,
        DEFAULT_MAX_JSON_DEPTH,
        SerializationContractProtocol,
        StrictJsonLoaderProtocol,
        strict_json_loads,
    )

    assert DEFAULT_MAX_JSON_BYTES == 1_048_576
    assert DEFAULT_MAX_JSON_DEPTH == 32
    assert cl_mod.DEFAULT_MAX_JSON_BYTES == DEFAULT_MAX_JSON_BYTES
    assert cl_mod.DEFAULT_MAX_JSON_DEPTH == DEFAULT_MAX_JSON_DEPTH
    assert isinstance(strict_json_loads, StrictJsonLoaderProtocol)

    # Paridade de assinatura com os protocolos públicos
    impl_params = list(inspect.signature(strict_json_loads).parameters.keys())
    assert impl_params == ["raw", "max_bytes", "max_depth"]
    assert list(inspect.signature(StrictJsonLoaderProtocol.__call__).parameters.keys()) == [
        "self",
        *impl_params,
    ]
    assert list(
        inspect.signature(SerializationContractProtocol.strict_json_loads).parameters.keys()
    ) == ["self", *impl_params]

    # Fronteira exata (== max_bytes) aceita para str, bytes e bytearray
    exact_payload = '{"k":"' + ("a" * 24) + '"}'  # 32 bytes exatos
    assert len(exact_payload.encode("utf-8")) == 32
    expected_obj = {"k": "a" * 24}
    assert strict_json_loads(exact_payload, max_bytes=32) == expected_obj
    assert strict_json_loads(exact_payload.encode("utf-8"), max_bytes=32) == expected_obj
    assert strict_json_loads(bytearray(exact_payload.encode("utf-8")), max_bytes=32) == expected_obj

    # max_bytes + 1 rejeitado fail-closed (str, bytes e bytearray)
    oversized_small = '{"k":"' + ("a" * 25) + '"}'  # 33 bytes
    with pytest.raises(IntegrityError, match="JSON_PAYLOAD_TOO_LARGE"):
        strict_json_loads(oversized_small, max_bytes=32)
    with pytest.raises(IntegrityError, match="JSON_PAYLOAD_TOO_LARGE"):
        strict_json_loads(oversized_small.encode("utf-8"), max_bytes=32)
    with pytest.raises(IntegrityError, match="JSON_PAYLOAD_TOO_LARGE"):
        strict_json_loads(bytearray(oversized_small.encode("utf-8")), max_bytes=32)

    # String UTF-8 multibyte com len(str) <= max_bytes mas len(utf8) > max_bytes
    multibyte_payload = '{"k":"' + ("é" * 10) + '"}'  # 18 chars, 28 bytes UTF-8
    assert len(multibyte_payload) == 18
    assert len(multibyte_payload.encode("utf-8")) == 28
    assert strict_json_loads(multibyte_payload, max_bytes=28) == {"k": "é" * 10}
    with pytest.raises(IntegrityError, match="JSON_PAYLOAD_TOO_LARGE"):
        strict_json_loads(multibyte_payload, max_bytes=27)

    # Limite padrão (DEFAULT_MAX_JSON_BYTES + 1) rejeitado sem parâmetros explícitos
    default_oversized = '{"x":"' + ("z" * (DEFAULT_MAX_JSON_BYTES - 7)) + '"}'
    assert len(default_oversized.encode("utf-8")) == DEFAULT_MAX_JSON_BYTES + 1
    with pytest.raises(IntegrityError, match="JSON_PAYLOAD_TOO_LARGE"):
        strict_json_loads(default_oversized)

    # Parâmetro max_bytes inválido falha fechado
    for bad_limit in (0, -1, True, False, "64"):
        with pytest.raises(IntegrityError, match="INVALID_JSON_MAX_BYTES"):
            strict_json_loads("{}", max_bytes=bad_limit)  # type: ignore[arg-type]

    # Consumidor real: replay_v0616 rejeita linha JSONL acima do limite padrão em disco
    _, ts = _build_signers_and_trust_store()
    oversized_jsonl = tmp_path / "oversized.jsonl"
    oversized_jsonl.write_text(default_oversized + "\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match="JSON_PAYLOAD_TOO_LARGE"):
        replay_v0616(str(oversized_jsonl), ts)


def test_strict_json_loads_rejects_deeply_nested_payload_fail_closed(tmp_path: Path) -> None:
    """Anti-DoS (F0.1): strict_json_loads rejeita aninhamento acima de max_depth sem RecursionError."""
    from arkhe_runtime.ledger_v0616 import (
        DEFAULT_MAX_JSON_DEPTH,
        strict_json_loads,
    )

    def _nested_dict(levels: int) -> str:
        return ('{"a":' * levels) + "1" + ("}" * levels)

    def _nested_list(levels: int) -> str:
        return ("[" * levels) + "1" + ("]" * levels)

    # Fronteira exata (== max_depth) aceita para objetos e listas
    assert strict_json_loads(_nested_dict(4), max_depth=4) == {"a": {"a": {"a": {"a": 1}}}}
    assert strict_json_loads(_nested_list(4), max_depth=4) == [[[[1]]]]
    assert strict_json_loads(_nested_list(DEFAULT_MAX_JSON_DEPTH)) is not None

    # max_depth + 1 rejeitado fail-closed (customizado e padrão)
    with pytest.raises(IntegrityError, match="JSON_MAX_DEPTH_EXCEEDED"):
        strict_json_loads(_nested_dict(5), max_depth=4)
    with pytest.raises(IntegrityError, match="JSON_MAX_DEPTH_EXCEEDED"):
        strict_json_loads(_nested_list(5), max_depth=4)
    with pytest.raises(IntegrityError, match="JSON_MAX_DEPTH_EXCEEDED"):
        strict_json_loads(_nested_dict(DEFAULT_MAX_JSON_DEPTH + 1))
    with pytest.raises(IntegrityError, match="JSON_MAX_DEPTH_EXCEEDED"):
        strict_json_loads(_nested_list(DEFAULT_MAX_JSON_DEPTH + 1))

    # Delimitadores dentro de strings JSON (incluindo escapes \" e \\) não inflam profundidade
    escaped_expected = {"text": '{{[[[[\\""[[[{{{]]]}}}'}
    escaped_str_payload = json.dumps(escaped_expected)
    assert strict_json_loads(escaped_str_payload, max_depth=1) == escaped_expected

    # Payload extremamente aninhado (5000 níveis) falha fechado com IntegrityError sem RecursionError
    extreme_nested = _nested_list(5000)
    with pytest.raises(IntegrityError, match="JSON_MAX_DEPTH_EXCEEDED"):
        strict_json_loads(extreme_nested)

    # Parâmetro max_depth inválido falha fechado
    for bad_depth in (0, -5, True, False, "32"):
        with pytest.raises(IntegrityError, match="INVALID_JSON_MAX_DEPTH"):
            strict_json_loads("{}", max_depth=bad_depth)  # type: ignore[arg-type]

    # Consumidor real: replay_v0616 rejeita linha JSONL profundamente aninhada em disco
    _, ts = _build_signers_and_trust_store()
    nested_jsonl = tmp_path / "deeply_nested.jsonl"
    nested_jsonl.write_text(_nested_dict(DEFAULT_MAX_JSON_DEPTH + 1) + "\n", encoding="utf-8")
    with pytest.raises(IntegrityError, match="JSON_MAX_DEPTH_EXCEEDED"):
        replay_v0616(str(nested_jsonl), ts)


def test_segment_rotation_preserves_causal_chain_and_bounds_per_write_latency(
    tmp_path: Path,
) -> None:
    """Guardrail #1: valida rotação em 120 eventos (K=32), cadeia íntegra e razão last10/first10 < 1.35."""
    work_dir = str(tmp_path / "seg_rot_perf")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _build_signers_and_trust_store()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    led_p = os.path.join(work_dir, "ledger_rotated.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-rot-perf-120")
    led = LedgerV0616(
        led_p,
        anc,
        max_events_per_segment=32,
        auto_rotate_segments=True,
    )

    total_events = 120
    latencies_ms: list[float] = []

    # Evento 0: cria evidência na hipótese H-CROSS no segmento 0 para validar continuidade entre segmentos
    t0 = time.perf_counter()
    led.register_evidence(
        eid="EV-CROSS-0",
        h_id="H-CROSS",
        polarity="SUPPORT",
        raw_content="evidencia-segmento-0",
        signer=signers["observer"],
        event_id="ev-rot-0",
    )
    latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    for idx in range(1, total_events):
        t_start = time.perf_counter()
        if idx == 40:
            # No segmento 1 (após rotação em 32), adjudica evidência registrada no segmento 0
            led.adjudicate_evidence(
                event_id=f"ev-rot-{idx}",
                eid="EV-CROSS-0",
                qualification_status="QUALIFIED",
                adjudication_status="ACCEPTED",
                signer=signers["adjudicator"],
            )
        else:
            led.transition(
                event_id=f"ev-rot-{idx}",
                h_id=f"H-ROT-{idx}",
                ttype="CREATE",
                reason_code="INIT",
                signer=signers["orchestrator"],
            )
        latencies_ms.append((time.perf_counter() - t_start) * 1000.0)

    assert len(latencies_ms) == total_events
    # Verifica rotação determinística em K=32: segmentos arquivados 0, 1, 2 e segmento ativo 3 (24 eventos)
    for seg_id in (0, 1, 2):
        assert os.path.isfile(archived_segment_path(led_p, seg_id))
    assert len(led._active_segment_event_index) == 24

    # Verifica cadeia completa em instância fria (sem cache em memória)
    cold_led = LedgerV0616(led_p, anc, max_events_per_segment=32, auto_rotate_segments=True)
    chain = cold_led.verify_chain()
    assert chain["verified"] is True
    assert chain["ledger_id"] == "led-rot-perf-120"
    assert chain["segment_count"] == 4
    assert chain["active_segment_id"] == 3
    assert chain["active_segment_event_count"] == 24
    assert chain["total_event_count"] == total_events
    checkpoints = chain["checkpoints"]
    assert len(checkpoints) == 3
    assert [cp["segment_id"] for cp in checkpoints] == [1, 2, 3]
    assert [cp["base_sequence"] for cp in checkpoints] == [32, 64, 96]
    assert (
        checkpoints[0]["anchor_epoch"]
        < checkpoints[1]["anchor_epoch"]
        < checkpoints[2]["anchor_epoch"]
    )

    # Verifica estabilidade de latência (O(1) amortizado; sem regressão quadrática O(N²))
    first10 = statistics.median(latencies_ms[:10])
    last10 = statistics.median(latencies_ms[-10:])
    ratio = last10 / first10
    assert ratio < 1.35, (
        f"Razão de latência last10/first10 excedeu o limite: {ratio:.3f} >= 1.35 "
        f"(first10={first10:.3f}ms, last10={last10:.3f}ms)"
    )

    # Verifica também chamada explícita a rotate_segment() em ledger sem auto-rotação
    manual_p = os.path.join(work_dir, "ledger_manual_rot.jsonl")
    register_new_ledger(manual_p, anc, ledger_id="led-manual-rot")
    manual_led = LedgerV0616(manual_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    for idx in range(4):
        manual_led.transition(
            f"man-{idx}", f"H-MAN-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
    cp_manual = manual_led.rotate_segment()
    assert isinstance(cp_manual, SegmentCheckpoint)
    assert cp_manual.segment_id == 1
    assert cp_manual.base_sequence == 4
    manual_led.transition("man-4", "H-MAN-4", "CREATE", "INIT", signer=signers["orchestrator"])
    manual_chain = LedgerV0616(manual_p, anc, max_events_per_segment=4).verify_chain()
    assert manual_chain["verified"] is True
    assert manual_chain["total_event_count"] == 5
    assert manual_chain["segment_count"] == 2


def test_tampered_segment_checkpoint_fails_closed_on_replay(tmp_path: Path) -> None:
    """Guardrail #1: adulteração ou rollback em `SegmentCheckpoint` falha fechado no replay e em `verify_chain()`."""
    work_dir = str(tmp_path / "seg_rot_tamper")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _build_signers_and_trust_store()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    led_p = os.path.join(work_dir, "ledger_tamper.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-rot-tamper")
    led = LedgerV0616(led_p, anc, max_events_per_segment=8, auto_rotate_segments=True)

    for idx in range(20):
        led.transition(
            event_id=f"ev-tmp-{idx}",
            h_id=f"H-TMP-{idx}",
            ttype="CREATE",
            reason_code="INIT",
            signer=signers["orchestrator"],
        )

    assert led.verify_chain()["segment_count"] == 3
    original_active_bytes = Path(led_p).read_bytes()
    orig_lines = original_active_bytes.splitlines(keepends=True)
    orig_header = json.loads(orig_lines[0].decode("utf-8"))
    tail_bytes = b"".join(orig_lines[1:])

    # 1. Adulteração de `state_digest` no cabeçalho -> V0617_SEGMENT_CHAIN_MISMATCH
    tampered_state = copy.deepcopy(orig_header)
    tampered_state["state_digest"] = ("0" if orig_header["state_digest"][0] != "0" else "1") + (
        orig_header["state_digest"][1:]
    )
    Path(led_p).write_bytes((canonical_json(tampered_state) + "\n").encode("utf-8") + tail_bytes)
    fresh = LedgerV0616(led_p, anc, max_events_per_segment=8, auto_rotate_segments=True)
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        fresh.verify_writable_state()
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        fresh.verify_chain()

    # 2. Adulteração de `prev_segment_head_digest` no cabeçalho -> V0617_SEGMENT_CHAIN_MISMATCH
    tampered_head = copy.deepcopy(orig_header)
    tampered_head["prev_segment_head_digest"] = "a" * 64
    Path(led_p).write_bytes((canonical_json(tampered_head) + "\n").encode("utf-8") + tail_bytes)
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        fresh.verify_writable_state()
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        fresh.verify_chain()

    # 3. Adulteração de assinatura Ed25519 no cabeçalho -> V0617_SEGMENT_CHAIN_MISMATCH
    tampered_sig = copy.deepcopy(orig_header)
    sig_hex = orig_header["signature_ed25519"]
    tampered_sig["signature_ed25519"] = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
    Path(led_p).write_bytes((canonical_json(tampered_sig) + "\n").encode("utf-8") + tail_bytes)
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        fresh.verify_writable_state()
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_CHAIN_MISMATCH):
        fresh.verify_chain()

    # 4. Rollback real: substitui o segmento ativo (seg 2) pelo segmento arquivado anterior (seg 1, validamente assinado) -> V0617_SEGMENT_ROLLBACK
    seg1_bytes = Path(archived_segment_path(led_p, 1)).read_bytes()
    Path(led_p).write_bytes(seg1_bytes)
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_ROLLBACK):
        fresh.verify_writable_state()
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_ROLLBACK):
        fresh.verify_chain()

    # 5. Rollback de `anchor_epoch` inválido (0) no cabeçalho -> V0617_SEGMENT_ROLLBACK
    tampered_epoch = copy.deepcopy(orig_header)
    tampered_epoch["anchor_epoch"] = 0
    Path(led_p).write_bytes((canonical_json(tampered_epoch) + "\n").encode("utf-8") + tail_bytes)
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_ROLLBACK):
        fresh.verify_writable_state()
    with pytest.raises(IntegrityError, match=V0617_SEGMENT_ROLLBACK):
        fresh.verify_chain()

    # Restaura arquivo original e confirma que integridade volta a passar
    Path(led_p).write_bytes(original_active_bytes)
    assert fresh.verify_chain()["verified"] is True


def test_quarantine_and_recover_rotated_segment_with_torn_tail_and_approved_resume(
    tmp_path: Path,
) -> None:
    """Guardrail #1: quarentena, recuperação, auditoria read-only e retomada APPROVED de segmento rotacionado com SegmentCheckpoint e cauda corrompida."""
    work_dir = str(tmp_path / "rot_quarantine_resume")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _build_signers_and_trust_store()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    # Caso 1: segmento rotacionado com eventos pós-checkpoint + cauda truncada
    orig_p = os.path.join(work_dir, "rotated_primary.jsonl")
    register_new_ledger(orig_p, anc, ledger_id="led-rot-orig")
    led = LedgerV0616(orig_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    for idx in range(4):
        led.transition(f"r0-{idx}", f"H-R0-{idx}", "CREATE", "INIT", signer=signers["orchestrator"])
    cp = led.rotate_segment()
    assert cp.segment_id == 1
    assert cp.base_sequence == 4

    led.register_evidence(
        "ev-rot-1", "H-R0-0", "SUPPORT", "obs-seg-1", signer=signers["observer"], event_id="r1-0"
    )
    led.adjudicate_evidence(
        "r1-1", "ev-rot-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    pre_corrupt_audit = led.verify_ledger_integrity()
    assert pre_corrupt_audit["event_count"] == 6
    expected_head = pre_corrupt_audit["head_digest"]

    # Injeta cauda truncada (torn tail) no segmento ativo rotacionado
    write_append_fsync(orig_p, b'{"corrupted_torn_tail_after_checkpoint')

    quar_p = os.path.join(work_dir, "rotated_primary.quarantine.jsonl")
    rec_p = os.path.join(work_dir, "rotated_recovered.jsonl")
    manifest = quarantine_and_recover_segment(
        orig_p, quar_p, rec_p, anc, recovered_ledger_id="led-rot-recovered"
    )
    assert manifest["tail_integrity_failed"] is True
    assert manifest["valid_events_recovered"] == 6
    assert manifest["last_valid_event_digest"] == expected_head

    # Verifica que a linha 0 preservada no segmento recuperado é o cabeçalho SegmentCheckpoint
    rec_lines = Path(rec_p).read_bytes().splitlines(keepends=True)
    assert len(rec_lines) == 3  # 1 linha de SegmentCheckpoint + 2 eventos do segmento ativo
    header_obj = json.loads(rec_lines[0].decode("utf-8"))
    assert header_obj["record_kind"] == "SEGMENT_CHECKPOINT"
    assert header_obj["base_sequence"] == 4

    # Auditoria somente-leitura no estado PENDING deve validar SegmentCheckpoint e total_count=6
    rec_led = LedgerV0616(rec_p, anc)
    pending_audit = rec_led.verify_integrity_read_only()
    assert pending_audit["verified"] is True
    assert pending_audit["anchor_status"] == "PENDING"
    assert pending_audit["writable"] is False
    assert pending_audit["event_count"] == 6
    assert pending_audit["head_digest"] == expected_head

    # Aprovação via resume_from_recovery (Branch B: PENDING -> APPROVED)
    approval = rec_led.resume_from_recovery(signers["approver"], True)
    assert approval["approved"] is True
    assert approval["snapshot_event_count"] == 6

    # Retomada idempotente no estado APPROVED (Branch A)
    idem = rec_led.resume_from_recovery(signers["approver"], True)
    assert idem["status"] == "IDEMPOTENT_RESUME_COMPLETED"
    assert idem["approval_digest"] == approval["approval_digest"]

    # Escrita subsequente no ledger recuperado e auditorias read-only + writable
    rec_led.issue_m4_receipt("rc-rot-1", "H-R0-0", signer=signers["m4_gate"], event_id="r1-2")
    ro_after = rec_led.verify_integrity_read_only()
    wr_after = rec_led.verify_writable_state()
    assert ro_after["verified"] is True
    assert ro_after["anchor_status"] == "APPROVED"
    assert ro_after["event_count"] == 7
    assert wr_after["verified"] is True
    assert wr_after["event_count"] == 7

    # Caso 2: segmento recém-rotacionado (0 eventos pós-checkpoint) + cauda truncada
    orig2_p = os.path.join(work_dir, "rotated_empty_post_cp.jsonl")
    register_new_ledger(orig2_p, anc, ledger_id="led-rot-orig-2")
    led2 = LedgerV0616(orig2_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    for idx in range(4):
        led2.transition(
            f"z0-{idx}", f"H-Z0-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
    cp2 = led2.rotate_segment()
    assert cp2.base_sequence == 4
    write_append_fsync(orig2_p, b'{"torn_tail_zero_post_cp')

    quar2_p = os.path.join(work_dir, "rotated_empty_post_cp.quarantine.jsonl")
    rec2_p = os.path.join(work_dir, "rotated_empty_post_cp.recovered.jsonl")
    mf2 = quarantine_and_recover_segment(
        orig2_p, quar2_p, rec2_p, anc, recovered_ledger_id="led-rot-rec-2"
    )
    assert mf2["tail_integrity_failed"] is True
    assert mf2["valid_events_recovered"] == 4
    assert mf2["last_valid_event_digest"] == cp2.prev_segment_head_digest

    rec2_led = LedgerV0616(rec2_p, anc)
    assert rec2_led.verify_integrity_read_only()["event_count"] == 4
    rec2_led.resume_from_recovery(signers["approver"], True)
    assert rec2_led.resume_from_recovery(signers["approver"], True)["status"] == (
        "IDEMPOTENT_RESUME_COMPLETED"
    )
    rec2_led.transition("z1-0", "H-Z1-0", "CREATE", "INIT", signer=signers["orchestrator"])
    assert rec2_led.verify_writable_state()["event_count"] == 5


def test_recovered_rotated_segment_verify_chain_and_subsequent_rotation(tmp_path: Path) -> None:
    """Guardrail 1 (teste consumidor): valida `base_segment_id` contígua pós-recuperação em `verify_chain()`,
    rotação subsequente com crash-recovery nos 3 pontos de falha e rejeição fail-closed de lacunas reais."""
    work_dir = str(tmp_path)
    signers, ts = make_standard_pki()
    anc_p = os.path.join(work_dir, "anchor_rot_chain.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    # Caso 1 (APPROVED): rotação -> cauda corrompida -> quarentena/recuperação -> aprovação
    # -> verify_chain() -> register_evidence() -> rotate_segment() (com crash-recovery)
    # -> verify_writable_state() -> verify_integrity_read_only() -> verify_chain() -> register_evidence()
    src_p = os.path.join(work_dir, "rot_chain_src.jsonl")
    register_new_ledger(src_p, anc, ledger_id="led-rot-chain-src")
    src_led = LedgerV0616(src_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    for idx in range(2):
        src_led.transition(
            f"s0-{idx}", f"H-RC-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
    cp1 = src_led.rotate_segment()
    assert cp1.segment_id == 1
    assert cp1.ledger_id == "led-rot-chain-src"
    src_led.register_evidence(
        "ev-rc-pre-1", "H-RC-0", "SUPPORT", "raw-pre-1", signer=signers["observer"]
    )
    write_append_fsync(src_p, b'{"corrupt_tail_rot_chain')

    quar_p = os.path.join(work_dir, "rot_chain.quarantine.jsonl")
    rec_p = os.path.join(work_dir, "rot_chain.recovered.jsonl")
    mf = quarantine_and_recover_segment(
        src_p, quar_p, rec_p, anc, recovered_ledger_id="led-rot-chain-rec"
    )
    assert mf["tail_integrity_failed"] is True
    assert mf["source_ledger_id"] == "led-rot-chain-src"
    assert mf["recovered_ledger_id"] == "led-rot-chain-rec"

    rec_led = LedgerV0616(rec_p, anc, max_events_per_segment=8, auto_rotate_segments=False)
    rec_led.resume_from_recovery(signers["approver"], approved=True)

    # verify_chain() imediatamente após aprovação DEVE aceitar SegmentCheckpoint re-ancorado (base_segment_id=0)
    chain_before_rot = rec_led.verify_chain()
    assert chain_before_rot["verified"] is True
    assert chain_before_rot["ledger_id"] == "led-rot-chain-rec"
    assert chain_before_rot["segment_count"] == 1
    assert chain_before_rot["active_segment_id"] == 0
    assert chain_before_rot["total_event_count"] == 3
    assert len(chain_before_rot["checkpoints"]) == 1
    assert chain_before_rot["checkpoints"][0]["segment_id"] == 0
    assert chain_before_rot["checkpoints"][0]["ledger_id"] == "led-rot-chain-rec"

    # Escrita pós-recuperação no segmento base=0
    rec_led.register_evidence(
        "ev-rc-post-1", "H-RC-0", "SUPPORT", "raw-post-1", signer=signers["observer"]
    )

    # Crash-recovery nas 3 fronteiras de rotação durante a primeira rotação pós-recuperação (0 -> 1)
    with pytest.raises(FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_ROTATION_INTENT"):
        rec_led.rotate_segment(fault_at="AFTER_ROTATION_INTENT")
    res_rot_1 = rec_led.reconcile_in_flight_tx()
    assert res_rot_1["status"] == "ROLLED_BACK_ROTATION_INTENT"
    assert rec_led.verify_chain()["active_segment_id"] == 0

    with pytest.raises(FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_ARCHIVE_WRITTEN"):
        rec_led.rotate_segment(fault_at="AFTER_ARCHIVE_WRITTEN")
    res_rot_2 = rec_led.reconcile_in_flight_tx()
    assert res_rot_2["status"] == "ROLLED_BACK_ROTATION_INTENT"
    assert not os.path.exists(archived_segment_path(rec_p, 0))
    assert rec_led.verify_chain()["active_segment_id"] == 0

    with pytest.raises(
        FaultInjectedError, match="FAULT_INJECTED_AT:AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR"
    ):
        rec_led.rotate_segment(fault_at="AFTER_ACTIVE_REPLACED_BEFORE_ANCHOR")
    res_rot_3 = rec_led.reconcile_in_flight_tx()
    assert res_rot_3["status"] == "COMMITTED_ROTATION_INTENT"
    assert res_rot_3["segment_id"] == 1

    # Verificações completas pós-rotação (base_segment_id=0, arquivado .seg.000000.jsonl, ativo=1)
    seg0_arch = archived_segment_path(rec_p, 0)
    assert os.path.isfile(seg0_arch)

    wr_after = rec_led.verify_writable_state()
    ro_after = rec_led.verify_integrity_read_only()
    chain_after = rec_led.verify_chain()
    assert wr_after["verified"] is True and wr_after["event_count"] == 4
    assert ro_after["verified"] is True and ro_after["event_count"] == 4
    assert chain_after["verified"] is True
    assert chain_after["segment_count"] == 2
    assert chain_after["active_segment_id"] == 1
    assert chain_after["total_event_count"] == 4
    assert len(chain_after["checkpoints"]) == 2
    assert chain_after["checkpoints"][0]["segment_id"] == 0
    assert chain_after["checkpoints"][0]["ledger_id"] == "led-rot-chain-rec"
    assert chain_after["checkpoints"][1]["segment_id"] == 1
    assert chain_after["checkpoints"][1]["ledger_id"] == "led-rot-chain-rec"
    assert chain_after["checkpoints"][1]["prev_segment_file_sha256"] == sha256_file(seg0_arch)

    # Nova escrita no segmento 1 e segunda rotação pós-recuperação (1 -> 2)
    rec_led.register_evidence(
        "ev-rc-post-2", "H-RC-1", "SUPPORT", "raw-post-2", signer=signers["observer"]
    )
    cp2 = rec_led.rotate_segment()
    assert cp2.segment_id == 2
    assert cp2.ledger_id == "led-rot-chain-rec"
    chain_seg2 = rec_led.verify_chain()
    assert chain_seg2["verified"] is True
    assert chain_seg2["segment_count"] == 3
    assert chain_seg2["active_segment_id"] == 2
    assert chain_seg2["total_event_count"] == 5

    # Negativo fail-closed 1: lacuna real na sequência (base_segment_id=0 e base_segment_id+2=2, sem 1)
    seg1_arch = archived_segment_path(rec_p, 1)
    seg2_gap = archived_segment_path(rec_p, 2)
    os.rename(seg1_arch, seg2_gap)
    try:
        with pytest.raises(IntegrityError, match="ARCHIVED_SEGMENT_SEQUENCE_GAP"):
            rec_led.verify_chain()
        with pytest.raises(IntegrityError, match="ARCHIVED_SEGMENT_SEQUENCE_GAP"):
            rec_led.verify_writable_state()
    finally:
        os.rename(seg2_gap, seg1_arch)

    # Negativo fail-closed 2: remoção do primeiro segmento arquivado (.seg.000000.jsonl)
    seg0_backup = seg0_arch + ".bak"
    os.rename(seg0_arch, seg0_backup)
    try:
        with pytest.raises(IntegrityError, match="ARCHIVED_SEGMENT_SEQUENCE_GAP"):
            rec_led.verify_chain()
        with pytest.raises(IntegrityError, match="ARCHIVED_SEGMENT_SEQUENCE_GAP"):
            rec_led.verify_writable_state()
    finally:
        os.rename(seg0_backup, seg0_arch)

    assert rec_led.verify_chain()["verified"] is True

    # Caso 2 (CLEAN_VERIFIED): recuperação limpa de segmento rotacionado -> verify_chain() -> rotação
    clean_src_p = os.path.join(work_dir, "rot_clean_src.jsonl")
    register_new_ledger(clean_src_p, anc, ledger_id="led-rot-clean-src")
    clean_src_led = LedgerV0616(
        clean_src_p, anc, max_events_per_segment=4, auto_rotate_segments=False
    )
    clean_src_led.transition("cl-0", "H-CL-0", "CREATE", "INIT", signer=signers["orchestrator"])
    clean_src_led.rotate_segment()
    clean_src_led.register_evidence(
        "ev-cl-1", "H-CL-0", "SUPPORT", "raw-cl-1", signer=signers["observer"]
    )
    clean_rec_p = os.path.join(work_dir, "rot_clean.recovered.jsonl")
    mf_clean = quarantine_and_recover_segment(
        clean_src_p,
        os.path.join(work_dir, "rot_clean.quarantine.jsonl"),
        clean_rec_p,
        anc,
        recovered_ledger_id="led-rot-clean-rec",
    )
    assert mf_clean["tail_integrity_failed"] is False

    clean_rec_led = LedgerV0616(
        clean_rec_p, anc, max_events_per_segment=4, auto_rotate_segments=False
    )
    assert clean_rec_led.verify_chain()["active_segment_id"] == 0
    clean_rec_led.register_evidence(
        "ev-cl-2", "H-CL-0", "SUPPORT", "raw-cl-2", signer=signers["observer"]
    )
    cp_clean_next = clean_rec_led.rotate_segment()
    assert cp_clean_next.segment_id == 1
    assert cp_clean_next.ledger_id == "led-rot-clean-rec"
    assert clean_rec_led.verify_writable_state()["verified"] is True
    assert clean_rec_led.verify_integrity_read_only()["verified"] is True
    clean_chain = clean_rec_led.verify_chain()
    assert clean_chain["verified"] is True
    assert clean_chain["segment_count"] == 2
    assert clean_chain["active_segment_id"] == 1


def test_recovered_rotated_segment_never_bricks_on_rotation(tmp_path: Path) -> None:
    """Guardrail #1 (Rank 2): segmento rotacionado recuperado re-ancora em segment_id=0, passa verify_chain() e nunca gera ARCHIVED_SEGMENT_SEQUENCE_GAP ao rotacionar; rotação sem base 0 falha fechado com V0617_ROTATION_REQUIRES_RESEGMENTATION."""
    from arkhe_runtime.ledger_v0616.contracts import V0617_ROTATION_REQUIRES_RESEGMENTATION
    from arkhe_runtime.ledger_v0616.ledger_v0616 import (
        archived_segment_path,
        rotation_intent_journal_path,
    )

    work_dir = str(tmp_path / "rot_reanchor_rank2")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _build_signers_and_trust_store()
    anc_p = os.path.join(work_dir, "anchor.json")
    anc = AnchorAuthorityService(
        anc_p, ts, authority_signer=signers["anchor"], allowed_root=work_dir
    )
    anc.initialize_empty_registry()

    # 1. Cria ledger primário, rotaciona para segment_id=1, grava eventos e injeta cauda truncada
    orig_p = os.path.join(work_dir, "primary.jsonl")
    register_new_ledger(orig_p, anc, ledger_id="led-rank2-orig")
    led = LedgerV0616(orig_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    for idx in range(4):
        led.transition(f"p0-{idx}", f"H-P0-{idx}", "CREATE", "INIT", signer=signers["orchestrator"])
    cp_orig = led.rotate_segment()
    assert cp_orig.segment_id == 1
    assert cp_orig.base_sequence == 4

    led.transition("p1-0", "H-P1-0", "CREATE", "INIT", signer=signers["orchestrator"])
    led.transition("p1-1", "H-P1-1", "CREATE", "INIT", signer=signers["orchestrator"])
    write_append_fsync(orig_p, b'{"corrupt_torn_tail_rank2')

    # 2. Recupera segmento rotacionado: cabeçalho DEVE ser re-ancorado para segment_id=0 e ledger_id=recovered
    quar_p = os.path.join(work_dir, "primary.quarantine.jsonl")
    rec_p = os.path.join(work_dir, "recovered.jsonl")
    manifest = quarantine_and_recover_segment(
        orig_p, quar_p, rec_p, anc, recovered_ledger_id="led-rank2-recovered"
    )
    assert manifest["valid_events_recovered"] == 6

    rec_lines = Path(rec_p).read_bytes().splitlines(keepends=True)
    header_obj = json.loads(rec_lines[0].decode("utf-8"))
    assert header_obj["record_kind"] == "SEGMENT_CHECKPOINT"
    assert header_obj["segment_id"] == 0
    assert header_obj["ledger_id"] == "led-rank2-recovered"
    assert header_obj["base_sequence"] == 4
    assert header_obj["prev_segment_file_sha256"] == cp_orig.prev_segment_file_sha256

    rec_led = LedgerV0616(rec_p, anc, max_events_per_segment=3, auto_rotate_segments=True)
    rec_led.resume_from_recovery(signers["approver"], True)

    # 3. verify_chain() DEVE passar no ledger recuperado ANTES da rotação (sem SEGMENT_0_MUST_NOT_HAVE_CHECKPOINT / CHECKPOINT_LEDGER_ID_MISMATCH)
    chain_before = rec_led.verify_chain()
    assert chain_before["verified"] is True
    assert chain_before["segment_count"] == 1
    assert chain_before["active_segment_id"] == 0
    assert chain_before["total_event_count"] == 6

    # 4. Rotação manual cria .seg.000000.jsonl e segment_id=1 sem ARCHIVED_SEGMENT_SEQUENCE_GAP
    cp_after_rot1 = rec_led.rotate_segment()
    assert cp_after_rot1.segment_id == 1
    assert cp_after_rot1.ledger_id == "led-rank2-recovered"
    assert cp_after_rot1.base_sequence == 6
    assert os.path.isfile(archived_segment_path(rec_p, 0))

    chain_after_rot1 = rec_led.verify_chain()
    assert chain_after_rot1["verified"] is True
    assert chain_after_rot1["segment_count"] == 2
    assert chain_after_rot1["active_segment_id"] == 1
    assert chain_after_rot1["total_event_count"] == 6

    # 5. Auto-rotação subsequente (auto_rotate_segments=True) continua operando normalmente até segment_id=2
    for idx in range(4):
        rec_led.transition(
            f"r2-{idx}", f"H-R2-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
    assert os.path.isfile(archived_segment_path(rec_p, 1))
    chain_after_rot2 = rec_led.verify_chain()
    assert chain_after_rot2["verified"] is True
    assert chain_after_rot2["segment_count"] == 3
    assert chain_after_rot2["active_segment_id"] == 2
    assert chain_after_rot2["total_event_count"] == 10

    # 6. Defesa em profundidade fail-closed: tentar rotacionar segmento com segment_id > 0 sem base 0 arquivada
    # DEVE falhar fechado com V0617_ROTATION_REQUIRES_RESEGMENTATION ANTES de gravar .rotation_intent.json ou .seg.000001.jsonl
    legacy_p = os.path.join(work_dir, "legacy_no_base0.jsonl")
    register_new_ledger(legacy_p, anc, ledger_id="led-rank2-legacy")
    legacy_led = LedgerV0616(legacy_p, anc, max_events_per_segment=4, auto_rotate_segments=False)
    legacy_led.transition("lg-0", "H-LG-0", "CREATE", "INIT", signer=signers["orchestrator"])
    ent, proj, raw_bytes, _ = legacy_led._verify_writable_and_replay_unlocked(allow_cache=False)
    with pytest.raises(IntegrityError, match=V0617_ROTATION_REQUIRES_RESEGMENTATION):
        legacy_led._rotate_segment_unlocked(ent, proj, raw_bytes, cp_orig)
    assert not os.path.lexists(rotation_intent_journal_path(legacy_p))
    assert not os.path.lexists(archived_segment_path(legacy_p, 1))
    assert legacy_led.verify_chain()["verified"] is True


def test_verify_chain_rejects_missing_or_forged_approval_and_sidecar_drift(tmp_path: Path) -> None:
    """Guardrail #1: verify_chain() aplica matriz fail-closed de estados e sidecars (H-130/H-157/H-165/I-1) e aceita PENDING re-ancorado."""
    from arkhe_runtime.ledger_v0616.ledger_v0616 import APPROVAL_SIGN_DOMAIN

    work_dir = str(tmp_path / "verify_chain_sidecar_matrix")
    os.makedirs(work_dir, exist_ok=True)
    signers, ts = _build_signers_and_trust_store()
    approver2 = PrincipalSigner.generate("human-approver-02", "recovery_approver")
    ts.register_principal(
        principal_id=approver2.principal_id,
        public_key_hex=approver2.public_key_hex(),
        roles=[approver2.role],
        active=True,
    )
    anc = AnchorAuthorityService(
        os.path.join(work_dir, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=work_dir,
    )
    anc.initialize_empty_registry()

    # 1. RESERVED: falha fechado (com sidecar espúrio -> H-157; sem sidecar -> I-1)
    res_p = os.path.join(work_dir, "reserved.jsonl")
    reserve_new_ledger(res_p, anc, ledger_id="led-vc-reserved")
    l_res = LedgerV0616(res_p, anc)
    res_mk = pending_marker_path(res_p)
    Path(res_mk).write_text("0" * 64 + "\n", encoding="utf-8")
    try:
        with pytest.raises(IntegrityError, match="UNEXPECTED_SIDECAR_ON_RESERVED"):
            l_res.verify_chain()
    finally:
        os.unlink(res_mk)
    with pytest.raises(IntegrityError, match="ANCHOR_RESERVED_NOT_INITIALIZED"):
        l_res.verify_chain()

    # 2. REGISTERED_CLEAN: proíbe qualquer sidecar indevido (H-157)
    activate_reserved_ledger(res_p, anc)
    l_res.transition("vc-rc-1", "H-VC-RC-1", "CREATE", "INIT", signer=signers["orchestrator"])
    assert l_res.verify_chain()["verified"] is True
    for unexpected_path in (
        pending_marker_path(res_p),
        manifest_sidecar_path(res_p),
        approval_record_path(res_p),
    ):
        Path(unexpected_path).write_text("unexpected-sidecar\n", encoding="utf-8")
        try:
            with pytest.raises(IntegrityError, match="UNEXPECTED_SIDECAR_ON_REGISTERED_CLEAN"):
                l_res.verify_chain()
        finally:
            os.unlink(unexpected_path)
    assert l_res.verify_chain()["verified"] is True

    # 3. CLEAN_VERIFIED: proíbe pending_marker / approval_record espúrios (H-157); origem vira QUARANTINED_SUPERSEDED (I-1)
    cv_q = os.path.join(work_dir, "cv.quar.jsonl")
    cv_r = os.path.join(work_dir, "cv.rec.jsonl")
    quarantine_and_recover_segment(res_p, cv_q, cv_r, anc, recovered_ledger_id="led-vc-cv")

    with pytest.raises(IntegrityError, match="LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE"):
        l_res.verify_chain()

    l_cv = LedgerV0616(cv_r, anc)
    assert l_cv.verify_chain()["verified"] is True
    for drift_path in (
        pending_marker_path(cv_r),
        approval_record_path(cv_r),
    ):
        Path(drift_path).write_text("drift\n", encoding="utf-8")
        try:
            with pytest.raises(IntegrityError, match="CLEAN_VERIFIED_SIDECAR_INCONSISTENT"):
                l_cv.verify_chain()
        finally:
            os.unlink(drift_path)
    assert l_cv.verify_chain()["verified"] is True

    # 4. PENDING re-ancorado após recuperação de segmento rotacionado
    rot_src = os.path.join(work_dir, "rot_src.jsonl")
    register_new_ledger(rot_src, anc, ledger_id="led-vc-rot-src")
    l_rot = LedgerV0616(rot_src, anc, max_events_per_segment=3, auto_rotate_segments=False)
    for idx in range(3):
        l_rot.transition(
            f"vc-r0-{idx}", f"H-VC-R0-{idx}", "CREATE", "INIT", signer=signers["orchestrator"]
        )
    cp_rot = l_rot.rotate_segment()
    assert cp_rot.segment_id == 1
    l_rot.transition("vc-r1-0", "H-VC-R1-0", "CREATE", "INIT", signer=signers["orchestrator"])
    write_append_fsync(rot_src, b'{"corrupt_tail_vc')

    rot_q = os.path.join(work_dir, "rot.quar.jsonl")
    rot_r = os.path.join(work_dir, "rot.rec.jsonl")
    quarantine_and_recover_segment(rot_src, rot_q, rot_r, anc, recovered_ledger_id="led-vc-rot-rec")
    assert anc.get_entry(rot_r)["status"] == "PENDING"

    l_pd = LedgerV0616(rot_r, anc)
    pd_chain = l_pd.verify_chain()
    assert pd_chain["verified"] is True
    assert pd_chain["segment_count"] == 1
    assert pd_chain["active_segment_id"] == 0
    assert pd_chain["total_event_count"] == 4

    # 4a. PENDING sem pending_marker -> H-157
    pd_mk = pending_marker_path(rot_r)
    pd_mf = manifest_sidecar_path(rot_r)
    pd_ap = approval_record_path(rot_r)
    saved_mk = Path(pd_mk).read_bytes()
    saved_mf = Path(pd_mf).read_bytes()

    os.unlink(pd_mk)
    with pytest.raises(IntegrityError, match="PENDING_SIDECAR_INCONSISTENT"):
        l_pd.verify_chain()

    # 4b. PENDING com pending_marker adulterado -> H-130
    Path(pd_mk).write_bytes(b"f" * 64 + b"\n")
    with pytest.raises(IntegrityError, match="MARKER_MANIFEST_HASH_MISMATCH"):
        l_pd.verify_chain()
    Path(pd_mk).write_bytes(saved_mk)

    # 4c. PENDING sem manifest_sidecar -> H-157
    os.unlink(pd_mf)
    with pytest.raises(IntegrityError, match="PENDING_SIDECAR_INCONSISTENT"):
        l_pd.verify_chain()
    Path(pd_mf).write_bytes(saved_mf)

    # 4d. PENDING com approval_record órfão -> H-157
    Path(pd_ap).write_text("{}", encoding="utf-8")
    try:
        with pytest.raises(IntegrityError, match="PENDING_SIDECAR_INCONSISTENT"):
            l_pd.verify_chain()
    finally:
        os.unlink(pd_ap)

    # 5. APPROVED: approval_record deletado (H-157), assinatura/payload forjados, digest divergente (H-165) e pending_marker residual (H-157)
    l_pd.resume_from_recovery(signers["approver"], True)
    assert anc.get_entry(rot_r)["status"] == "APPROVED"
    assert l_pd.verify_chain()["verified"] is True

    saved_ap = Path(pd_ap).read_bytes()
    # 5a. approval_record deletado -> H-157
    os.unlink(pd_ap)
    with pytest.raises(IntegrityError, match="APPROVED_SIDECAR_INCONSISTENT"):
        l_pd.verify_chain()

    # 5b. approval_record adulterado (assinatura Ed25519 inválida / forjada)
    forged_ap = json.loads(saved_ap.decode("utf-8"))
    forged_ap["signature_ed25519"] = "00" * 64
    Path(pd_ap).write_bytes(canonical_bytes(forged_ap))
    with pytest.raises(IntegrityError):
        l_pd.verify_chain()

    # 5c. approval_record assinado validamente por approver2 mas com approval_digest diferente da âncora -> H-165
    resigned_body = {
        k: v
        for k, v in json.loads(saved_ap.decode("utf-8")).items()
        if k not in {"approval_digest", "signature_ed25519"}
    }
    resigned_body["approver_principal_id"] = approver2.principal_id
    resigned_digest = sha256_json(resigned_body)
    signed_payload = {**resigned_body, "approval_digest": resigned_digest}
    resigned_ap = {
        **signed_payload,
        "signature_ed25519": approver2.sign_obj(APPROVAL_SIGN_DOMAIN, signed_payload),
    }
    Path(pd_ap).write_bytes(canonical_bytes(resigned_ap))
    with pytest.raises(IntegrityError, match="ANCHOR_APPROVAL_DIGEST_MISMATCH"):
        l_pd.verify_chain()

    # 5d. Restaura approval_record legítimo e testa pending_marker residual -> H-157
    Path(pd_ap).write_bytes(saved_ap)
    Path(pd_mk).write_bytes(saved_mk)
    try:
        with pytest.raises(IntegrityError, match="APPROVED_SIDECAR_INCONSISTENT"):
            l_pd.verify_chain()
    finally:
        os.unlink(pd_mk)

    # Baseline APPROVED restaurado volta a passar
    assert l_pd.verify_chain()["verified"] is True


def test_consumer_rejects_trailing_newline_in_ledger_v0616_and_orch_v0617() -> None:
    """Regressão fail-closed: ledger_v0616 e orch_m1_m4_recovery_v0617 rejeitam '\\n' final."""
    import importlib.util

    valid_hex64 = "a" * 64

    # 1. arkhe_runtime.ledger_v0616.crypto_and_locks_v0616
    assert cl_mod.validate_identifier("obs-1", "principal_id") == "obs-1"
    assert cl_mod.SAFE_ID_RE.match("obs-1\n") is None
    assert cl_mod.SAFE_ID_RE.fullmatch("obs-1\n") is None
    with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
        cl_mod.validate_identifier("obs-1\n", "principal_id")
    with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
        PrincipalSigner.generate("obs-1\n", "observer")

    assert cl_mod.is_hex64(valid_hex64) is True
    assert cl_mod.is_hex64(valid_hex64 + "\n") is False
    assert cl_mod.HEX64_RE.match(valid_hex64 + "\n") is None
    ts_v0616 = AuthorityTrustStore()
    with pytest.raises(IntegrityError, match="INVALID_ED25519_PUBKEY_HEX"):
        ts_v0616.register_principal("obs-1", valid_hex64 + "\n", ["observer"])

    # 2. scripts/orch_m1_m4_recovery_v0617.py (módulo autônomo em scripts/)
    repo_root = Path(__file__).resolve().parents[3]
    orch_path = repo_root / "scripts" / "orch_m1_m4_recovery_v0617.py"
    spec = importlib.util.spec_from_file_location("orch_m1_m4_recovery_v0617", orch_path)
    assert spec is not None and spec.loader is not None
    orch_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(orch_mod)

    assert orch_mod.validate_identifier("obs-1", "principal_id") == "obs-1"
    assert orch_mod.SAFE_ID_RE.match("obs-1\n") is None
    assert orch_mod.SAFE_ID_RE.fullmatch("obs-1\n") is None
    with pytest.raises(orch_mod.IntegrityError, match="INVALID_IDENTIFIER"):
        orch_mod.validate_identifier("obs-1\n", "principal_id")
    with pytest.raises(orch_mod.IntegrityError, match="INVALID_IDENTIFIER"):
        orch_mod.PrincipalSigner.generate("obs-1\n", "observer")

    assert orch_mod.is_hex64(valid_hex64) is True
    assert orch_mod.is_hex64(valid_hex64 + "\n") is False
    assert orch_mod.HEX64_RE.match(valid_hex64 + "\n") is None
    ts_v0617 = orch_mod.AuthorityTrustStore()
    with pytest.raises(orch_mod.IntegrityError, match="INVALID_ED25519_PUBKEY_HEX"):
        ts_v0617.register_principal("obs-1", valid_hex64 + "\n", ["observer"])


if __name__ == "__main__":
    base_dir = os.path.dirname(os.path.abspath(__file__))
    ev_dir = os.path.join(base_dir, "evidence")
    os.makedirs(ev_dir, exist_ok=True)
    rep = run_comprehensive_suite(ev_dir)
    mf_file = write_sha256_manifest(base_dir)
    print(
        json.dumps(
            {
                "schema": rep["schema"],
                "policy_version": rep["policy_version"],
                "passed": rep["passed"],
                "total": rep["total"],
                "all_passed": rep["all_passed"],
                "persisted_sample_audit": rep["persisted_sample_audit"],
                "manifest_sha256_file": mf_file,
            },
            indent=2,
        )
    )
    if not rep["all_passed"]:
        for c in rep["checks"]:
            if c["status"] != "PASSED":
                print("FAILED:", c, file=sys.stderr)
        raise SystemExit(1)

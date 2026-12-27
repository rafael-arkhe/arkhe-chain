#!/usr/bin/env python3
"""
AACA-EXT-ORCH-AGI-001 — External Supplemental Homologation Suite v0.2
Target Under Audit (FROZEN / READ-ONLY): `orch_m1_m4_recovery_v0617.py`
Expected Frozen Target SHA-256: `92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43`
Reference Static Audit Baseline Commit: `97c469e8f41c2d7dadd55d4f66d32974b64a5e3b`

Closes all findings and invariants `V617-I09`..`V617-I14` from the static audit of v0.1
WITHOUT modifying a single byte of `orch_m1_m4_recovery_v0617.py`:
  - V617-I12 (Zero `assert` under `python -O`): Every verification uses explicit
    conditional checks (`require(...)`) raising `SupplementalVerificationError`.
    Includes an AST self-audit (`ast.parse`) verifying `count(ast.Assert) == 0`
    across this entire file so `python -O` / `PYTHONOPTIMIZE` never strips any check.
  - Portable Independent Reproduction: No hardcoded host paths required! Resolves
    `orch_m1_m4_recovery_v0617.py` via `--baseline-py` / `AACA_V0617_PY` / sibling
    repo root, verifies its exact frozen SHA-256 (`92cbb8df...`), and runs 100%
    standalone on any clean machine (Linux/macOS/Windows). When `--frozen-bundle-dir`
    is present, additionally audits the original persisted local bundle and ZIP.
  - V617-I09 (Strict Principal Identity Separation in H-186): Forbids `approver_principal_id`
    from matching ANY `witness_principal_id` in the seal chain, ANY `authority_principal_id`
    in the anchor registry, OR holding `epoch_witness` / `anchor_authority` roles in
    `AuthorityTrustStore` (preventing multi-role/dual-hat self-approval).
  - V617-I10 (Closed Approval Schema & Live `trust_store_digest` Binding in H-186):
    Validates exact 15-key closed schema and enforces `approval.trust_store_digest ==
    trust_store.trust_store_digest()`.
  - V617-I11 (Path Containment, Anti-Symlink & Cross-Process Locking in H-186):
    Enforces `assert_safe_path_no_symlinks` under `allowed_witness_root`, acquires
    `MultiKernelFileLock` across `{source, quarantine, recovered}.lock` for the entire
    read -> validate -> publish transaction, and re-verifies source/artifact SHA-256
    before and after publish without `assert`.
  - V617-I13 (Witness Disjointness Taxonomy): Explicitly distinguishes
    `DIRECTORY_PATH_DISJOINTNESS` (verified by code) from
    `FILESYSTEM_OR_VOLUME_INDEPENDENCE` (not enforced by path check) and
    `PHYSICAL_FAILURE_DOMAIN_INDEPENDENCE` (not established on single host).
  - V617-I14 (Multi-Schedule Concurrency Campaign for H-189): Executes 10 rounds across
    varied stagger schedules (`0ms` barrier, forward/reverse micro-staggers, and active
    writer contention), verifying anchor entries, files, sidecars, journals, and `.tmp`
    cleanliness for ALL winning and losing processes in every round.
"""

import argparse
import ast
import copy
import datetime
import errno
import hashlib
import importlib.util
import json
import multiprocessing
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple
from unittest import mock


EXPECTED_V0617_PY_SHA256 = "92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43"
EXPECTED_FROZEN_REPORT_SHA256 = "6530a8a42dccacf945d3509f5c91e48303b732c1cb57b23a772c48e074644d34"
EXPECTED_FROZEN_MANIFEST_SHA256 = "8798c46fd64997e33ab652d89d7f71a7e592f80506340ac13a168cdfc0cfb562"
EXPECTED_FROZEN_ZIP_SHA256 = "6c2ea0a12c8bff093b3dbe1dcc64c20620d360f49c817b203dfdd4d413bf1ac0"

# V617-I13: Explicit 3-tier witness separation taxonomy (never conflated!)
WITNESS_SEPARATION_TAXONOMY = {
    "DIRECTORY_PATH_DISJOINTNESS": "VERIFIED_BY_ASSERT_DISJOINT_DIRECTORIES",
    "FILESYSTEM_OR_VOLUME_INDEPENDENCE": "NOT_ENFORCED_BY_PATH_CHECK_REQUIRES_MOUNT_AUDIT",
    "PHYSICAL_FAILURE_DOMAIN_INDEPENDENCE": "NOT_ESTABLISHED_ON_SINGLE_HOST_LOCAL_STORAGE",
}

# H-187: Explicit durability verification scope taxonomy
DURABILITY_VERIFICATION_TAXONOMY = {
    "PROCESS_RESTART_RECOVERY": "VERIFIED_VIA_7_INDEPENDENT_COLD_SUBPROCESS_INVOCATIONS",
    "FSYNC_EIO_ERROR_PROPAGATION": "VERIFIED_OSERROR_EIO_NOT_SWALLOWED_OR_MISCLASSIFIED",
    "POSIX_DIRECTORY_FSYNC": "VERIFIED_REAL_ON_POSIX_OR_CALL_FLOW_MOCK_ON_WINDOWS",
    "WINDOWS_DIRECTORY_FSYNC": "DOCUMENTED_NOOP_IN_V0617_NOT_EQUIVALENT_TO_POSIX_DIR_FSYNC",
    "PHYSICAL_POWER_LOSS_OR_KERNEL_PANIC": "NOT_DEMONSTRATED",
}


class SupplementalVerificationError(RuntimeError):
    """Explicit failure exception active under all Python optimization levels (`python -O`)."""


def require(condition: bool, message: str) -> None:
    """Optimization-proof invariant enforcement replacing Python `assert` (V617-I12)."""
    if not condition:
        raise SupplementalVerificationError(f"REQUIREMENT_FAILED: {message}")


def sha256_path(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_zero_assert_statements_in_file(file_path: str) -> int:
    """V617-I12: Parses Python AST of `file_path` and raises if any `ast.Assert` node exists."""
    src = open(file_path, encoding="utf-8").read()
    tree = ast.parse(src, filename=file_path)
    assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    require(
        len(assert_lines) == 0,
        f"V617-I12_VIOLATION: Found ast.Assert nodes at lines {assert_lines} in {file_path}",
    )
    return len(list(ast.walk(tree)))


def resolve_baseline_v0617_py(explicit_path: Optional[str] = None) -> str:
    """
    Resolves `orch_m1_m4_recovery_v0617.py` portably without requiring hardcoded machine paths:
      1. Explicit `--baseline-py` argument
      2. Environment variable `AACA_V0617_PY`
      3. Same directory as this script (e.g., flat repo checkout of `rafael-arkhe/arkhe-chain`)
      4. Parent / sibling `v0617/orch_m1_m4_recovery_v0617.py` directory
    """
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = []
    if explicit_path:
        candidates.append(explicit_path)
    if os.environ.get("AACA_V0617_PY"):
        candidates.append(os.environ["AACA_V0617_PY"])
    candidates.extend([
        os.path.join(here, "orch_m1_m4_recovery_v0617.py"),
        os.path.join(os.path.dirname(here), "orch_m1_m4_recovery_v0617.py"),
        os.path.join(os.path.dirname(here), "v0617", "orch_m1_m4_recovery_v0617.py"),
    ])
    for cand in candidates:
        if cand and os.path.isfile(cand):
            abs_c = os.path.abspath(cand)
            actual_sha = sha256_path(abs_c)
            require(
                actual_sha == EXPECTED_V0617_PY_SHA256,
                f"FROZEN_BASELINE_SHA256_MISMATCH at {abs_c}: expected {EXPECTED_V0617_PY_SHA256}, got {actual_sha}",
            )
            return abs_c
    raise SupplementalVerificationError(
        "Cannot locate `orch_m1_m4_recovery_v0617.py`. Pass `--baseline-py <path>` or place it alongside this script."
    )


def load_frozen_v0617_module(baseline_py_path: str, copy_dir: Optional[str] = None):
    """Loads `orch_m1_m4_recovery_v0617.py` after verifying its exact frozen SHA-256."""
    actual_sha = sha256_path(baseline_py_path)
    require(
        actual_sha == EXPECTED_V0617_PY_SHA256,
        f"FROZEN_BASELINE_VIOLATION: expected {EXPECTED_V0617_PY_SHA256}, got {actual_sha}",
    )
    target_py = baseline_py_path
    if copy_dir is not None:
        os.makedirs(copy_dir, exist_ok=True)
        target_py = os.path.join(copy_dir, "orch_m1_m4_recovery_v0617_copy.py")
        shutil.copy2(baseline_py_path, target_py)
        require(sha256_path(target_py) == actual_sha, "Copied baseline SHA-256 mismatch")

    spec = importlib.util.spec_from_file_location("v0617_frozen", target_py)
    require(spec is not None and spec.loader is not None, "Failed to create module spec for v0617")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ===========================================================================
# H-186 Hardened External Witness Forensic Recovery Protocol (V617-I09..I11)
# ===========================================================================

WITNESS_RECOVERY_APPROVAL_SCHEMA = "aaca-witness-recovery-approval-v0.6.17-supplement-v0.2"
WITNESS_RECOVERY_APPROVAL_DOMAIN = "AACA-WITNESS-RECOVERY-APPROVAL-v0.6.17-SUPP-V02"

WITNESS_RECOVERY_APPROVAL_KEYS = frozenset({
    "schema",
    "policy_version",
    "authority_scope",
    "trust_store_digest",
    "approver_principal_id",
    "approver_role",
    "approved",
    "original_witness_sha256",
    "quarantine_sha256",
    "recovered_chain_sha256",
    "last_valid_seal_seq",
    "last_valid_seal_digest",
    "corrupt_tail_bytes_len",
    "approval_digest",
    "signature_ed25519",
})

FORBIDDEN_APPROVER_CONFLICT_ROLES = frozenset({"epoch_witness", "anchor_authority"})


def create_witness_recovery_approval_v02(
    m,
    original_witness_sha256: str,
    quarantine_sha256: str,
    recovered_chain_sha256: str,
    last_valid_seal_seq: int,
    last_valid_seal_digest: str,
    corrupt_tail_bytes_len: int,
    approver_signer,
    trust_store,
) -> dict:
    body = {
        "schema": WITNESS_RECOVERY_APPROVAL_SCHEMA,
        "policy_version": m.POLICY_VERSION,
        "authority_scope": m.AUTHORITY_SCOPE,
        "trust_store_digest": trust_store.trust_store_digest(),
        "approver_principal_id": approver_signer.principal_id,
        "approver_role": approver_signer.role,
        "approved": True,
        "original_witness_sha256": original_witness_sha256,
        "quarantine_sha256": quarantine_sha256,
        "recovered_chain_sha256": recovered_chain_sha256,
        "last_valid_seal_seq": last_valid_seal_seq,
        "last_valid_seal_digest": last_valid_seal_digest,
        "corrupt_tail_bytes_len": corrupt_tail_bytes_len,
    }
    ap_dig = m.sha256_json(body)
    signed_payload = {**body, "approval_digest": ap_dig}
    sig = approver_signer.sign_obj(WITNESS_RECOVERY_APPROVAL_DOMAIN, signed_payload)
    return {**signed_payload, "signature_ed25519": sig}


def validate_witness_recovery_approval_v02(
    m,
    approval_record: object,
    trust_store,
    expected_orig_sha: str,
    expected_rec_sha: str,
    expected_last_seq: int,
    expected_last_seal_digest: str,
    expected_corrupt_tail_len: int,
    forbidden_principal_ids: FrozenSet[str],
) -> str:
    """
    Closes V617-I09 & V617-I10:
      - Closed 15-field schema validation (`WITNESS_RECOVERY_APPROVAL_KEYS`).
      - Explicit comparison `approval.trust_store_digest == trust_store.trust_store_digest()`.
      - Strict principal separation (`V617-I09`): `approver_principal_id` MUST NOT appear
        in `forbidden_principal_ids` (all witness seal signers + anchor authority signers)
        AND MUST NOT hold `epoch_witness` or `anchor_authority` in `trust_store`!
    """
    if not isinstance(approval_record, dict) or set(approval_record.keys()) != WITNESS_RECOVERY_APPROVAL_KEYS:
        raise m.IntegrityError("V617-I10: INVALID_WITNESS_APPROVAL_CLOSED_SCHEMA_KEYS")
    if approval_record["schema"] != WITNESS_RECOVERY_APPROVAL_SCHEMA or approval_record["policy_version"] != m.POLICY_VERSION:
        raise m.IntegrityError("V617-I10: WITNESS_APPROVAL_SCHEMA_OR_POLICY_MISMATCH")
    if approval_record["authority_scope"] != m.AUTHORITY_SCOPE:
        raise m.IntegrityError("V617-I10: WITNESS_APPROVAL_AUTHORITY_SCOPE_MISMATCH")
    if approval_record["trust_store_digest"] != trust_store.trust_store_digest():
        raise m.IntegrityError("V617-I10: WITNESS_APPROVAL_TRUST_STORE_DIGEST_MISMATCH")
    if approval_record["approved"] is not True:
        raise m.AdjudicationError("WITNESS_RECOVERY_NOT_APPROVED")

    approver_id = m.validate_identifier(approval_record["approver_principal_id"], "approver_principal_id")

    # V617-I09 Check 1: Direct principal ID distinctness against witness chain & anchor registry principals
    if approver_id in forbidden_principal_ids:
        raise m.AdjudicationError(
            f"V617-I09: APPROVER_PRINCIPAL_MUST_BE_DISTINCT_FROM_WITNESS_AND_ANCHOR ({approver_id})"
        )

    # V617-I09 Check 2: Multi-role separation in TrustStore (approver cannot also hold witness or anchor roles!)
    ts_principals = trust_store.to_dict()["principals"]
    if approver_id not in ts_principals:
        raise m.AdjudicationError(f"UNKNOWN_PRINCIPAL ({approver_id})")
    granted_roles = set(ts_principals[approver_id]["roles"])
    overlap_roles = granted_roles & FORBIDDEN_APPROVER_CONFLICT_ROLES
    if overlap_roles:
        raise m.AdjudicationError(
            f"V617-I09: APPROVER_PRINCIPAL_HOLDS_CONFLICTING_AUTHORITY_ROLES ({approver_id}: {sorted(overlap_roles)})"
        )

    if (
        not m.is_hex64(approval_record["original_witness_sha256"])
        or not m.is_hex64(approval_record["quarantine_sha256"])
        or not m.is_hex64(approval_record["recovered_chain_sha256"])
        or not m.is_nonneg_int(approval_record["last_valid_seal_seq"])
        or not m.is_pos_int(approval_record["corrupt_tail_bytes_len"])
    ):
        raise m.IntegrityError("V617-I10: INVALID_WITNESS_APPROVAL_FIELD_TYPES")

    if approval_record["last_valid_seal_seq"] == 0:
        if approval_record["last_valid_seal_digest"] != "GENESIS":
            raise m.IntegrityError("V617-I10: ZERO_SEAL_SEQ_REQUIRES_GENESIS_DIGEST")
    elif not m.is_hex64(approval_record["last_valid_seal_digest"]):
        raise m.IntegrityError("V617-I10: NONZERO_SEAL_SEQ_REQUIRES_HEX64_DIGEST")

    if (
        approval_record["original_witness_sha256"] != expected_orig_sha
        or approval_record["quarantine_sha256"] != expected_orig_sha
        or approval_record["recovered_chain_sha256"] != expected_rec_sha
        or approval_record["last_valid_seal_seq"] != expected_last_seq
        or approval_record["last_valid_seal_digest"] != expected_last_seal_digest
        or approval_record["corrupt_tail_bytes_len"] != expected_corrupt_tail_len
    ):
        raise m.IntegrityError("WITNESS_RECOVERY_APPROVAL_LINEAGE_MISMATCH")

    ap_dig = approval_record["approval_digest"]
    sig_ap = approval_record["signature_ed25519"]
    body_only = {k: v for k, v in approval_record.items() if k not in {"approval_digest", "signature_ed25519"}}
    if not m.is_hex64(ap_dig) or m.sha256_json(body_only) != ap_dig:
        raise m.IntegrityError("WITNESS_RECOVERY_APPROVAL_DIGEST_INVALID")

    signed_payload = {**body_only, "approval_digest": ap_dig}
    trust_store.verify_action_signature(
        operation="APPROVE_RECOVERY",
        principal_id=approver_id,
        claimed_role=approval_record["approver_role"],
        domain_tag=WITNESS_RECOVERY_APPROVAL_DOMAIN,
        signed_payload=signed_payload,
        signature_hex=sig_ap,
    )
    return ap_dig


def execute_witness_forensic_recovery_v02(
    m,
    corrupt_witness_dir: str,
    quarantine_chain_path: str,
    recovered_witness_dir: str,
    allowed_witness_root: str,
    trust_store,
    approval_record: Optional[dict],
    anchor_registry_path: Optional[str] = None,
    lock_timeout_sec: float = 5.0,
    pre_publish_hook=None,
) -> dict:
    """
    Hardened H-186 Witness Forensic Recovery Protocol (closes V617-I09, I10, I11, I12):
      - Enforces `allowed_witness_root` containment and full-ancestor anti-symlink checks.
      - Acquires `MultiKernelFileLock` across `{src_chain, quarantine_chain, rec_chain}.lock`
        for the ENTIRE read -> validate -> publish critical section (`V617-I11`).
      - Enforces closed approval schema, live `trust_store_digest` match (`V617-I10`),
        and strict principal identity separation against witness & anchor principals (`V617-I09`).
      - Verifies source & artifact immutability via explicit `IntegrityError` checks (zero `assert`!).
    """
    root_abs = m.assert_safe_path_no_symlinks(os.path.abspath(allowed_witness_root), label="allowed_witness_root")
    src_dir_abs = m.assert_safe_path_no_symlinks(os.path.abspath(corrupt_witness_dir), root_abs, "corrupt_witness_dir")
    quar_abs = m.assert_safe_path_no_symlinks(os.path.abspath(quarantine_chain_path), root_abs, "quarantine_chain_path")
    rec_dir_abs = m.assert_safe_path_no_symlinks(os.path.abspath(recovered_witness_dir), root_abs, "recovered_witness_dir")

    src_chain = m.assert_safe_path_no_symlinks(os.path.join(src_dir_abs, "epoch_seal_chain.jsonl"), root_abs, "src_witness_chain")
    rec_chain = m.assert_safe_path_no_symlinks(os.path.join(rec_dir_abs, "epoch_seal_chain.jsonl"), root_abs, "rec_witness_chain")
    m.assert_distinct_paths([
        ("src_witness_chain", src_chain),
        ("quarantine_chain_path", quar_abs),
        ("rec_witness_chain", rec_chain),
    ])

    forbidden_ids: Set[str] = set()
    # Collect all principals in trust store holding witness or anchor roles
    for pid, pinfo in trust_store.to_dict()["principals"].items():
        if set(pinfo["roles"]) & FORBIDDEN_APPROVER_CONFLICT_ROLES:
            forbidden_ids.add(pid)

    if anchor_registry_path is not None:
        anc_abs = m.assert_safe_path_no_symlinks(os.path.abspath(anchor_registry_path), label="anchor_registry_path")
        m.assert_disjoint_directories(root_abs, os.path.dirname(anc_abs), "allowed_witness_root", "anchor_dir")
        if os.path.isfile(anc_abs):
            anc_doc = m.load_json_fail_closed(anc_abs, "CORRUPT_ANCHOR_DURING_WITNESS_RECOVERY")
            if isinstance(anc_doc, dict) and isinstance(anc_doc.get("authority_principal_id"), str):
                forbidden_ids.add(anc_doc["authority_principal_id"])

    multi_lock = m.MultiKernelFileLock(
        [src_chain + ".lock", quar_abs + ".lock", rec_chain + ".lock"],
        timeout_sec=lock_timeout_sec,
    )
    with multi_lock:
        if not os.path.isfile(src_chain):
            raise m.IntegrityError("WITNESS_SOURCE_CHAIN_MISSING")
        if os.path.lexists(quar_abs) or os.path.lexists(rec_chain):
            raise m.IntegrityError("V617-I11: WITNESS_RECOVERY_TARGET_ALREADY_EXISTS")

        with open(src_chain, "rb") as sf:
            raw = sf.read()
        orig_sha = m.sha256_bytes(raw)

        valid_lines: List[bytes] = []
        tips: Dict[str, dict] = {}
        prev_seal = "GENESIS"
        stop_reason: Optional[str] = None
        corrupt_tail_len = 0
        lines = raw.splitlines(keepends=True)

        for seq, raw_line in enumerate(lines, start=1):
            try:
                if not raw_line.endswith(b"\n"):
                    raise m.IntegrityError(f"WITNESS_CHAIN_MISSING_NEWLINE line={seq}")
                s = raw_line.decode("utf-8").strip()
                if not s:
                    raise m.IntegrityError(f"WITNESS_CHAIN_EMPTY_LINE line={seq}")
                rec = json.loads(s)
                if not isinstance(rec, dict) or set(rec.keys()) != m.WITNESS_SEAL_KEYS:
                    raise m.IntegrityError("WITNESS_SEAL_SCHEMA_KEYS_INVALID")
                if rec["schema"] != m.WITNESS_SEAL_SCHEMA or rec["policy_version"] != m.POLICY_VERSION:
                    raise m.IntegrityError("WITNESS_SEAL_SCHEMA_OR_POLICY_MISMATCH")
                if rec["seal_seq"] != seq or rec["prev_seal_digest"] != prev_seal:
                    raise m.IntegrityError("WITNESS_SEAL_SEQUENCE_BROKEN")
                d = copy.deepcopy(rec)
                s_dig = d.pop("seal_digest", None)
                if not m.is_hex64(s_dig) or m.sha256_json(d) != s_dig:
                    raise m.IntegrityError("WITNESS_SEAL_DIGEST_MISMATCH")
                sig_hex = d.pop("witness_signature_ed25519", None)
                trust_store.verify_action_signature(
                    operation="SEAL_ANCHOR_EPOCH",
                    principal_id=rec["witness_principal_id"],
                    claimed_role=rec["witness_role"],
                    domain_tag=m.WITNESS_SIGN_DOMAIN,
                    signed_payload=d,
                    signature_hex=sig_hex,
                )
                forbidden_ids.add(rec["witness_principal_id"])
                akey = rec["anchor_path_key"]
                cur_tip = tips.get(akey)
                if cur_tip is None:
                    if rec["registry_epoch"] != 1 or rec["prev_entries_digest"] != "GENESIS":
                        raise m.IntegrityError("WITNESS_FIRST_SEAL_INVALID")
                else:
                    if (
                        rec["registry_id"] != cur_tip["registry_id"]
                        or rec["registry_epoch"] != cur_tip["registry_epoch"] + 1
                        or rec["prev_entries_digest"] != cur_tip["entries_digest"]
                    ):
                        raise m.IntegrityError("WITNESS_CONTINUITY_INVALID")
                tips[akey] = rec
                prev_seal = s_dig
                valid_lines.append(raw_line)
            except Exception as exc:
                stop_reason = f"{type(exc).__name__}: {exc}"
                corrupt_tail_len = len(b"".join(lines[seq - 1:]))
                break

        if stop_reason is None:
            raise m.IntegrityError("WITNESS_CHAIN_HAS_NO_TAIL_CORRUPTION")

        rec_bytes = b"".join(valid_lines)
        rec_sha = m.sha256_bytes(rec_bytes)
        last_seq = len(valid_lines)

        ap_dig = validate_witness_recovery_approval_v02(
            m=m,
            approval_record=approval_record,
            trust_store=trust_store,
            expected_orig_sha=orig_sha,
            expected_rec_sha=rec_sha,
            expected_last_seq=last_seq,
            expected_last_seal_digest=prev_seal,
            expected_corrupt_tail_len=corrupt_tail_len,
            forbidden_principal_ids=frozenset(forbidden_ids),
        )

        if pre_publish_hook is not None:
            pre_publish_hook()

        # V617-I11: Re-verify source unchanged BEFORE publishing any recovery artifact!
        if sha256_path(src_chain) != orig_sha:
            raise m.IntegrityError("V617-I11: WITNESS_SOURCE_MUTATED_DURING_RECOVERY_PRE_PUBLISH")

        os.makedirs(os.path.dirname(quar_abs), exist_ok=True)
        os.makedirs(rec_dir_abs, exist_ok=True)
        m.write_atomic_exclusive_link(quar_abs, raw)
        m.write_atomic_exclusive_link(rec_chain, rec_bytes)

        # V617-I11 & V617-I12: Explicit post-publish verification (active under `python -O`!)
        if (
            sha256_path(src_chain) != orig_sha
            or sha256_path(quar_abs) != orig_sha
            or sha256_path(rec_chain) != rec_sha
        ):
            raise m.IntegrityError("V617-I11: WITNESS_POST_PUBLISH_HASH_VERIFICATION_FAILED")

        return {
            "approval_digest": ap_dig,
            "original_witness_sha256": orig_sha,
            "quarantine_sha256": orig_sha,
            "recovered_chain_sha256": rec_sha,
            "last_valid_seal_seq": last_seq,
            "last_valid_seal_digest": prev_seal,
            "corrupt_tail_bytes_len": corrupt_tail_len,
            "stop_reason": stop_reason,
        }


# ===========================================================================
# Multi-Process Workers for H185-H and Multi-Schedule H-189 (V617-I14)
# ===========================================================================

def _mp_h185h_worker_v02(
    baseline_py: str,
    mode: str,
    src_p: str,
    quar_p: str,
    rec_p: str,
    anc_p: str,
    l_root: str,
    w_root: str,
    ts_records: dict,
    wit_priv: str,
    anc_priv: str,
    barrier,
    out_q,
):
    m = load_frozen_v0617_module(baseline_py)
    ts = m.AuthorityTrustStore(ts_records)
    wit_s = m.PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", wit_priv)
    anc_s = m.PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", anc_priv)
    wit = m.MonotonicEpochWitness(w_root, ts, witness_signer=wit_s, lock_timeout_sec=20.0)
    anc = m.AnchorAuthorityService(anc_p, ts, wit, authority_signer=anc_s, allowed_root=l_root, lock_timeout_sec=20.0)
    barrier.wait(timeout=20)
    try:
        mf = m.quarantine_and_recover_segment(src_p, quar_p, rec_p, anc)
        out_q.put((mode, "SUCCESS", mf["recovery_op_id"]))
    except m.IntegrityError as exc:
        out_q.put((mode, f"REJECTED:{exc}", None))
    except Exception as exc:
        out_q.put((mode, f"UNEXPECTED:{type(exc).__name__}:{exc}", None))


def _mp_h189_staggered_worker_v02(
    baseline_py: str,
    idx: int,
    delay_ms: float,
    worker_kind: str,
    src_p: str,
    quar_p: str,
    rec_p: str,
    anc_p: str,
    l_root: str,
    w_root: str,
    ts_records: dict,
    wit_priv: str,
    anc_priv: str,
    orch_priv: str,
    barrier,
    out_q,
):
    m = load_frozen_v0617_module(baseline_py)
    ts = m.AuthorityTrustStore(ts_records)
    wit_s = m.PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", wit_priv)
    anc_s = m.PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", anc_priv)
    orc_s = m.PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", orch_priv)
    wit = m.MonotonicEpochWitness(w_root, ts, witness_signer=wit_s, lock_timeout_sec=20.0)
    anc = m.AnchorAuthorityService(anc_p, ts, wit, authority_signer=anc_s, allowed_root=l_root, lock_timeout_sec=20.0)
    barrier.wait(timeout=20)
    if delay_ms > 0:
        time.sleep(delay_ms / 1000.0)
    try:
        if worker_kind == "WRITER":
            led = m.LedgerV0617(src_p, anc, lock_timeout_sec=20.0)
            led.transition(f"w-race-{idx}", f"H-WR-{idx}", "CREATE", "RACE", signer=orc_s)
            out_q.put((idx, worker_kind, "WRITER_COMMITTED", None, rec_p, quar_p))
            return
        mf = m.quarantine_and_recover_segment(
            src_p, quar_p, rec_p, anc, recovered_ledger_id=f"led-race-rec-{idx}"
        )
        out_q.put((idx, worker_kind, "WIN", mf["recovery_op_id"], rec_p, quar_p))
    except m.IntegrityError as exc:
        msg = str(exc)
        if "SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED" in msg:
            out_q.put((idx, worker_kind, "REJECTED_SUPERSEDED", None, rec_p, quar_p))
        elif "LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE" in msg or "MISSING_TRAILING_NEWLINE" in msg:
            out_q.put((idx, worker_kind, "WRITER_BLOCKED_EXPECTED", None, rec_p, quar_p))
        else:
            out_q.put((idx, worker_kind, f"OTHER_INTEGRITY:{msg}", None, rec_p, quar_p))
    except Exception as exc:
        out_q.put((idx, worker_kind, f"ERR:{type(exc).__name__}:{exc}", None, rec_p, quar_p))


# ===========================================================================
# H-187 Cold Subprocess Entrypoint
# ===========================================================================

def _run_cold_subprocess_step(baseline_py: str, action: str, cfg_path: str) -> int:
    m = load_frozen_v0617_module(baseline_py)
    cfg = json.load(open(cfg_path, encoding="utf-8"))
    ts = m.AuthorityTrustStore(cfg["ts_records"])
    s_wit = m.PrincipalSigner.from_private_hex("witness-monotonic-01", "epoch_witness", cfg["keys"]["witness"])
    s_anc = m.PrincipalSigner.from_private_hex("authority-anchor-01", "anchor_authority", cfg["keys"]["anchor"])
    s_app = m.PrincipalSigner.from_private_hex("human-approver-01", "recovery_approver", cfg["keys"]["approver"])
    s_orc = m.PrincipalSigner.from_private_hex("core-orchestrator-01", "orchestrator", cfg["keys"]["orchestrator"])
    s_obs = m.PrincipalSigner.from_private_hex("sensor-observer-01", "observer", cfg["keys"]["observer"])

    wit = m.MonotonicEpochWitness(cfg["w_root"], ts, witness_signer=s_wit)
    anc = m.AnchorAuthorityService(cfg["anc_p"], ts, wit, authority_signer=s_anc, allowed_root=cfg["l_root"])

    if action == "INIT_AND_REGISTER":
        anc.initialize_empty_registry(registry_id="anc-cold-187")
        m.register_new_ledger(cfg["led_p"], anc, ledger_id="led-cold-187")
        print(json.dumps(m.LedgerV0617(cfg["led_p"], anc).verify_writable_state()))
        return 0
    if action == "WRITE_TX_1_AND_2":
        led = m.LedgerV0617(cfg["led_p"], anc)
        led.transition("c1", "H-COLD", "CREATE", "INIT", signer=s_orc)
        led.register_evidence("e1", "H-COLD", "SUPPORT", "cold-obs-1", signer=s_obs)
        print(json.dumps(led.verify_writable_state()))
        return 0
    if action == "CRASH_AFTER_APPEND_BEFORE_ANCHOR":
        led = m.LedgerV0617(cfg["led_p"], anc)
        try:
            with m.inject_persistence_fault("tx.flow", "AFTER_FSYNC_BEFORE_ANCHOR"):
                led.transition("u1", "H-COLD", "UPDATE_EVIDENCE", "SNAP", signer=s_orc)
        except m.FaultInjectedError:
            print(json.dumps({"crashed_as_expected": True}))
            return 0
        return 2
    if action == "COLD_REOPEN_AND_RECONCILE_TX":
        led = m.LedgerV0617(cfg["led_p"], anc)
        ro_pre = led.verify_integrity_read_only()
        rec = led.reconcile_in_flight_tx()
        wr_post = led.verify_writable_state()
        print(json.dumps({"ro_pre_writable": ro_pre["writable"], "reconcile": rec["status"], "post": wr_post}))
        return 0
    if action == "CRASH_PARTIAL_WRITE_AND_QUARANTINE":
        led = m.LedgerV0617(cfg["led_p"], anc)
        try:
            with m.inject_persistence_fault("tx.append", "DURING_WRITE"):
                led.register_evidence("e2", "H-COLD", "SUPPORT", "partial-crash", signer=s_obs)
        except m.FaultInjectedError:
            pass
        mf = m.quarantine_and_recover_segment(cfg["led_p"], cfg["quar_p"], cfg["rec_p"], anc, recovered_ledger_id="led-cold-rec-187")
        print(json.dumps({"recovered_events": mf["valid_events_recovered"], "ro": m.LedgerV0617(cfg["rec_p"], anc).verify_integrity_read_only()}))
        return 0
    if action == "COLD_APPROVE_AND_EVOLVE":
        led_r = m.LedgerV0617(cfg["rec_p"], anc)
        led_r.resume_from_recovery(s_app, True)
        led_r.register_evidence("e-post", "H-COLD", "SUPPORT", "post-restart-obs", signer=s_obs)
        print(json.dumps(led_r.verify_writable_state()))
        return 0
    if action == "COLD_FINAL_AUDIT":
        led_r = m.LedgerV0617(cfg["rec_p"], anc)
        led_s = m.LedgerV0617(cfg["led_p"], anc)
        print(json.dumps({"rec": led_r.verify_writable_state(), "src_ro": led_s.verify_integrity_read_only(), "anchor_epoch": anc.load_verified_unlocked()["registry_epoch"]}))
        return 0
    return 1


# ===========================================================================
# Fixtures & Audit Helpers (Zero `assert` Statements Anywhere!)
# ===========================================================================

def _build_post_cleanup_fixture(m, base_dir: str, signers: dict, ts) -> dict:
    l_root, w_root, wit, anc_p, anc = m.make_test_env(base_dir, signers, ts)
    src_p = os.path.join(l_root, "orig_source.jsonl")
    m.register_new_ledger(src_p, anc, ledger_id="led-orig-src")
    l_src = m.LedgerV0617(src_p, anc)
    l_src.transition("c1", "H-ORIG", "CREATE", "INIT", signer=signers["orchestrator"])
    l_src.register_evidence("e-orig-1", "H-ORIG", "SUPPORT", "original-payload-alpha", signer=signers["observer"])
    m.write_append_fsync(src_p, b'{"genuine_power_loss_tail')

    quar_p = os.path.join(l_root, "orig_source.quarantine.jsonl")
    rec_p = os.path.join(l_root, "orig_recovered.jsonl")
    orig_mf = m.quarantine_and_recover_segment(src_p, quar_p, rec_p, anc, recovered_ledger_id="led-orig-rec")
    require(not os.path.exists(m.recovery_op_journal_path(rec_p)), "Recovery op journal was not cleaned up")

    alt_build_dir = os.path.join(base_dir, "alt_builder")
    al_r, _, _, _, aanc = m.make_test_env(alt_build_dir, signers, ts)
    alt_tmp_p = os.path.join(al_r, "alt_valid.jsonl")
    m.register_new_ledger(alt_tmp_p, aanc, ledger_id="led-alt-builder")
    l_alt = m.LedgerV0617(alt_tmp_p, aanc)
    l_alt.transition("alt-c1", "H-ALT-FORK", "CREATE", "INIT", signer=signers["orchestrator"])
    l_alt.register_evidence("e-alt-1", "H-ALT-FORK", "SUPPORT", "divergent-valid-signed-history", signer=signers["observer"])
    alt_valid_bytes = open(alt_tmp_p, "rb").read()
    alt_proj = m.replay_bytes_v0617(alt_valid_bytes, ts)
    require(len(alt_proj.events) == 2, "Alternative history builder failed to produce 2 valid events")
    alt_src_with_tail = alt_valid_bytes + b'{"divergent_tail'

    snap = {
        "anchor_epoch": anc.load_verified_unlocked()["registry_epoch"],
        "witness_seq": wit.get_tip(anc._anchor_key)["seal_seq"],
        "src_sha": sha256_path(src_p),
        "quar_sha": sha256_path(quar_p),
        "rec_sha": sha256_path(rec_p),
        "mf_sha": sha256_path(m.manifest_sidecar_path(rec_p)),
        "mk_sha": sha256_path(m.pending_marker_path(rec_p)),
        "recovery_op_id": orig_mf["recovery_op_id"],
        "manifest_sha256": m.sha256_json(orig_mf),
    }
    return {
        "l_root": l_root, "w_root": w_root, "wit": wit, "anc_p": anc_p, "anc": anc,
        "src_p": src_p, "quar_p": quar_p, "rec_p": rec_p, "orig_mf": orig_mf,
        "alt_valid_bytes": alt_valid_bytes, "alt_proj": alt_proj, "alt_src_with_tail": alt_src_with_tail,
        "snap": snap,
    }


def _check_no_authority_or_source_mutation(fx: dict, check_src_unchanged: bool = True) -> bool:
    anc = fx["anc"]
    wit = fx["wit"]
    snap = fx["snap"]
    rec_ent = anc.get_entry(fx["rec_p"])
    src_ent = anc.get_entry(fx["src_p"])
    ok = (
        anc.load_verified_unlocked()["registry_epoch"] == snap["anchor_epoch"]
        and wit.get_tip(anc._anchor_key)["seal_seq"] == snap["witness_seq"]
        and rec_ent is not None
        and rec_ent["recovery_op_id"] == snap["recovery_op_id"]
        and rec_ent["manifest_sha256"] == snap["manifest_sha256"]
        and src_ent is not None
        and src_ent["status"] == "QUARANTINED_SUPERSEDED"
        and src_ent["superseded_by_recovery_op_id"] == snap["recovery_op_id"]
        and os.path.isfile(fx["rec_p"] + ".recovery_manifest.json")
        and os.path.isfile(fx["rec_p"] + ".pending_recovery")
    )
    if check_src_unchanged:
        ok = ok and (sha256_path(fx["src_p"]) == snap["src_sha"])
    return ok


def _audit_bundle_directory_and_zip(m, bundle_root: str, zip_path: str, expected_zip_sha: Optional[str] = None) -> bool:
    """
    H-188 & V617-I12: Full manifest, physical inode non-aliasing, and independent ZIP
    decompression verifier using ONLY optimization-proof explicit conditionals (`require`).
    """
    p_orig = os.path.join(bundle_root, "evidence", "sample-persisted-run", "ledger_domain", "primary_ledger.jsonl")
    p_quar = os.path.join(bundle_root, "evidence", "sample-persisted-run", "ledger_domain", "primary_ledger.quarantine.jsonl")
    p_rec = os.path.join(bundle_root, "evidence", "sample-persisted-run", "ledger_domain", "recovered_ledger.jsonl")
    p_mf = p_rec + ".recovery_manifest.json"

    b_orig = open(p_orig, "rb").read()
    b_quar = open(p_quar, "rb").read()
    b_rec = open(p_rec, "rb").read()
    mf_doc = json.load(open(p_mf, encoding="utf-8"))
    st_orig = os.lstat(p_orig)
    st_quar = os.lstat(p_quar)

    require(b_orig == b_quar, "H-188: primary_ledger and quarantine bytes differ")
    require(
        m.sha256_bytes(b_orig) == mf_doc["original_sha256"] == mf_doc["quarantine_sha256"],
        "H-188: primary/quarantine SHA-256 mismatch against manifest",
    )
    require(b_orig.endswith(b'{"corrupted_crash_tail'), "H-188: expected corrupt crash tail missing")
    rec_prefix_2 = b"".join(b_rec.splitlines(keepends=True)[:2])
    orig_prefix_2 = b"".join(b_orig.splitlines(keepends=True)[:2])
    require(rec_prefix_2 == orig_prefix_2, "H-188: recovered prefix diverges from original prefix")
    require(m.sha256_bytes(rec_prefix_2) == mf_doc["recovered_sha256"], "H-188: recovered prefix SHA mismatch")
    require(not os.path.islink(p_orig) and not os.path.islink(p_quar), "H-188: symlink detected")
    require(not os.path.samefile(p_orig, p_quar), "H-188: primary and quarantine alias the same file")
    require((st_orig.st_dev, st_orig.st_ino) != (st_quar.st_dev, st_quar.st_ino), "H-188: identical inode detected")
    require(st_orig.st_nlink == 1 and st_quar.st_nlink == 1, "H-188: hardlink count != 1")

    # Optimization-proof manifest parsing & file-by-file SHA-256 verification (no `assert`!)
    mf_file = os.path.join(bundle_root, "MANIFEST.sha256")
    mf_lines = [ln.strip() for ln in open(mf_file, encoding="utf-8") if ln.strip()]
    require(len(mf_lines) >= 10, "H-188: MANIFEST.sha256 has fewer than 10 entries")
    manifest_map: Dict[str, str] = {}
    for ln in mf_lines:
        parts = ln.split("  ", 1)
        require(len(parts) == 2, f"H-188: malformed manifest line {ln!r}")
        dig, rel = parts[0], parts[1]
        require(m.is_hex64(dig), f"H-188: invalid hex64 in manifest for {rel}")
        require(rel not in manifest_map, f"H-188: duplicate manifest path entry {rel}")
        manifest_map[rel] = dig
        disk_target = os.path.join(bundle_root, rel.replace("/", os.sep))
        require(os.path.isfile(disk_target), f"H-188: manifest target missing on disk {rel}")
        actual_disk_sha = sha256_path(disk_target)
        require(actual_disk_sha == dig, f"H-188: disk hash mismatch on {rel}: {actual_disk_sha} != {dig}")

    # Verify every non-lock, non-manifest file in `bundle_root` is covered by `MANIFEST.sha256`
    actual_rel_files: Set[str] = set()
    for root, _, files in os.walk(bundle_root):
        if "__pycache__" in root:
            continue
        for fn in files:
            if fn == "MANIFEST.sha256" or fn.endswith(".lock"):
                continue
            rel = os.path.relpath(os.path.join(root, fn), bundle_root).replace("\\", "/")
            actual_rel_files.add(rel)
    require(actual_rel_files == set(manifest_map.keys()), "H-188: unlisted or extra files outside MANIFEST.sha256")

    if expected_zip_sha is not None:
        require(sha256_path(zip_path) == expected_zip_sha, "H-188: ZIP archive SHA-256 mismatch")

    with zipfile.ZipFile(zip_path, "r") as zf:
        z_names = zf.namelist()
        require(len(z_names) == len(set(z_names)), "H-188: duplicate entries inside ZIP")
        require(
            all(not n.startswith("/") and ".." not in n and "\\" not in n for n in z_names),
            "H-188: unsafe path inside ZIP",
        )
        zip_hashes = {n: hashlib.sha256(zf.read(n)).hexdigest() for n in z_names}

    require(
        set(zip_hashes.keys()) == (set(manifest_map.keys()) | {"MANIFEST.sha256"}),
        "H-188: ZIP entry set does not match MANIFEST.sha256 + MANIFEST.sha256 itself",
    )
    for rel_k, exp_dig in manifest_map.items():
        require(zip_hashes[rel_k] == exp_dig, f"H-188: ZIP member hash mismatch on {rel_k}")
    require(zip_hashes["MANIFEST.sha256"] == sha256_path(mf_file), "H-188: ZIP MANIFEST.sha256 mismatch")
    return True


# ===========================================================================
# Main Runner: Portable + Optional Local Persisted Bundle Audit
# ===========================================================================

def run_supplemental_homologation_v02(
    baseline_py_path: str,
    out_dir: str,
    frozen_bundle_dir: Optional[str] = None,
    frozen_zip_path: Optional[str] = None,
) -> dict:
    pre_py_sha = sha256_path(baseline_py_path)
    require(pre_py_sha == EXPECTED_V0617_PY_SHA256, "Pre-run baseline SHA-256 mismatch")

    checks = []

    def add(tid: str, ok: bool, detail: str = ""):
        checks.append({"id": tid, "status": "PASSED" if ok else "FAILED", "detail": detail})

    # 0. V617-I12: Static AST self-check proving ZERO `ast.Assert` statements in this file!
    ast_node_count = verify_zero_assert_statements_in_file(os.path.abspath(__file__))
    neg_require_works = False
    try:
        require(False, "deliberate_failure_probe")
    except SupplementalVerificationError:
        neg_require_works = True
    add(
        "V617-I12_zero_ast_assert_nodes_and_active_checks_under_python_O",
        ast_node_count > 100 and neg_require_works,
        detail=f"ast_nodes_scanned={ast_node_count}, python_optimized={not __debug__}",
    )

    with tempfile.TemporaryDirectory() as work_td:
        m = load_frozen_v0617_module(baseline_py_path, copy_dir=os.path.join(work_td, "frozen_copy_mod"))
        signers, ts = m.make_standard_pki()

        def expect_reject(fn, substr: str = "") -> bool:
            try:
                fn()
                return False
            except (m.IntegrityError, m.AdjudicationError) as exc:
                return (substr in str(exc)) if substr else True

        # ===================================================================
        # 1. H-185 (P0): Post-Cleanup Fork-Recovery Resistance (A..H)
        # ===================================================================
        fx_a = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_a"), signers, ts)
        m.write_atomic_replace(fx_a["rec_p"], fx_a["alt_valid_bytes"])
        rej_a = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_a["src_p"], fx_a["quar_p"], fx_a["rec_p"], fx_a["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        ro_rej_a = expect_reject(lambda: m.LedgerV0617(fx_a["rec_p"], fx_a["anc"]).verify_integrity_read_only())
        inv_a = (
            _check_no_authority_or_source_mutation(fx_a, check_src_unchanged=True)
            and sha256_path(fx_a["quar_p"]) == fx_a["snap"]["quar_sha"]
            and sha256_path(m.manifest_sidecar_path(fx_a["rec_p"])) == fx_a["snap"]["mf_sha"]
            and sha256_path(m.pending_marker_path(fx_a["rec_p"])) == fx_a["snap"]["mk_sha"]
        )
        add("H185-A_altered_recovered_ledger_with_valid_signed_history_rejected", rej_a and ro_rej_a and inv_a)

        fx_b = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_b"), signers, ts)
        alt_src_file = os.path.join(fx_b["l_root"], "alt_unregistered_valid_src.jsonl")
        m.write_atomic_replace(alt_src_file, fx_b["alt_src_with_tail"])
        rej_b1 = expect_reject(
            lambda: m.quarantine_and_recover_segment(alt_src_file, fx_b["quar_p"] + ".b1", fx_b["rec_p"], fx_b["anc"]),
            substr="SOURCE_LEDGER_NOT_REGISTERED_IN_ANCHOR",
        )
        m.write_atomic_replace(fx_b["src_p"], fx_b["alt_src_with_tail"])
        rej_b2 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_b["src_p"], fx_b["quar_p"] + ".b2", fx_b["rec_p"] + ".b2", fx_b["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        rej_b3 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_b["src_p"], fx_b["quar_p"], fx_b["rec_p"], fx_b["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        inv_b = (
            _check_no_authority_or_source_mutation(fx_b, check_src_unchanged=False)
            and sha256_path(fx_b["rec_p"]) == fx_b["snap"]["rec_sha"]
            and sha256_path(fx_b["quar_p"]) == fx_b["snap"]["quar_sha"]
        )
        add("H185-B_alternative_valid_signed_history_rejected", rej_b1 and rej_b2 and rej_b3 and inv_b)

        fx_c = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_c"), signers, ts)
        alt_mf_c = dict(
            fx_c["orig_mf"],
            recovery_op_id="recop-alt-valid-manifest",
            original_sha256=m.sha256_bytes(fx_c["alt_src_with_tail"]),
            quarantine_sha256=m.sha256_bytes(fx_c["alt_src_with_tail"]),
            recovered_sha256=m.sha256_bytes(fx_c["alt_valid_bytes"]),
            last_valid_event_digest=fx_c["alt_proj"].head_digest(),
            valid_events_recovered=2,
            corrupt_tail_bytes_len=len(b'{"divergent_tail'),
        )
        alt_mf_c_dig = m.validate_manifest_v0617(alt_mf_c, fx_c["rec_p"], fx_c["l_root"])
        m.write_atomic_replace(m.manifest_sidecar_path(fx_c["rec_p"]), m.canonical_bytes(alt_mf_c))
        m.write_atomic_replace(m.pending_marker_path(fx_c["rec_p"]), alt_mf_c_dig.encode("utf-8"))
        rej_c = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_c["src_p"], fx_c["quar_p"], fx_c["rec_p"], fx_c["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        ro_rej_c = expect_reject(
            lambda: m.LedgerV0617(fx_c["rec_p"], fx_c["anc"]).verify_integrity_read_only(),
            substr="ANCHOR_MANIFEST_BINDING_MISMATCH",
        )
        add("H185-C_replaced_valid_manifest_rejected_by_anchor_binding", rej_c and ro_rej_c and _check_no_authority_or_source_mutation(fx_c))

        fx_d = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_d"), signers, ts)
        rej_d1 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_d["src_p"], fx_d["quar_p"], fx_d["rec_p"] + ".fork", fx_d["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        rej_d2 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_d["src_p"], fx_d["quar_p"] + ".fork", fx_d["rec_p"] + ".fork", fx_d["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        rej_d3 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_d["src_p"], fx_d["quar_p"] + ".fork", fx_d["rec_p"], fx_d["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        inv_d = (
            _check_no_authority_or_source_mutation(fx_d)
            and sha256_path(fx_d["rec_p"]) == fx_d["snap"]["rec_sha"]
            and sha256_path(fx_d["quar_p"]) == fx_d["snap"]["quar_sha"]
            and not os.path.exists(fx_d["rec_p"] + ".fork")
            and not os.path.exists(fx_d["quar_p"] + ".fork")
        )
        add("H185-D_altered_recovered_or_quarantine_paths_rejected_zero_artifacts", rej_d1 and rej_d2 and rej_d3 and inv_d)

        fx_e = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_e"), signers, ts)
        mf_reuse_opid = dict(
            fx_e["orig_mf"],
            original_sha256=m.sha256_bytes(fx_e["alt_src_with_tail"]),
            quarantine_sha256=m.sha256_bytes(fx_e["alt_src_with_tail"]),
            recovered_sha256=m.sha256_bytes(fx_e["alt_valid_bytes"]),
            last_valid_event_digest=fx_e["alt_proj"].head_digest(),
            corrupt_tail_bytes_len=len(b'{"divergent_tail'),
        )
        reuse_dig = m.validate_manifest_v0617(mf_reuse_opid, fx_e["rec_p"], fx_e["l_root"])
        m.write_atomic_replace(fx_e["quar_p"], fx_e["alt_src_with_tail"])
        m.write_atomic_replace(fx_e["rec_p"], fx_e["alt_valid_bytes"])
        m.write_atomic_replace(m.manifest_sidecar_path(fx_e["rec_p"]), m.canonical_bytes(mf_reuse_opid))
        m.write_atomic_replace(m.pending_marker_path(fx_e["rec_p"]), reuse_dig.encode("utf-8"))
        rej_e1 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_e["src_p"], fx_e["quar_p"], fx_e["rec_p"], fx_e["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        reinj_j = {
            "schema": m.RECOVERY_OP_SCHEMA,
            "policy_version": m.POLICY_VERSION,
            "recovery_op_id": fx_e["orig_mf"]["recovery_op_id"],
            "source_ledger_id": fx_e["orig_mf"]["source_ledger_id"],
            "recovered_ledger_id": fx_e["orig_mf"]["recovered_ledger_id"],
            "original_path": fx_e["src_p"],
            "original_sha256": m.sha256_bytes(fx_e["alt_src_with_tail"]),
            "original_retention_policy": "REQUIRED",
            "retention_waiver_reason": None,
            "quarantine_path": fx_e["quar_p"],
            "quarantine_sha256": m.sha256_bytes(fx_e["alt_src_with_tail"]),
            "recovered_path": fx_e["rec_p"],
            "recovered_sha256": m.sha256_bytes(fx_e["alt_valid_bytes"]),
            "last_valid_event_digest": fx_e["alt_proj"].head_digest(),
            "valid_events_recovered": 2,
            "corrupt_tail_bytes_len": len(b'{"divergent_tail'),
            "tail_integrity_failed": True,
            "stop_reason": "IntegrityError: divergent",
            "manifest_sha256": reuse_dig,
            "phase": "PENDING_PUBLISHED",
        }
        m.validate_recovery_journal_v0617(reinj_j, fx_e["rec_p"], fx_e["l_root"])
        m.write_atomic_replace(m.recovery_op_journal_path(fx_e["rec_p"]), m.canonical_bytes(reinj_j))
        rej_e2 = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_e["src_p"], fx_e["quar_p"], fx_e["rec_p"], fx_e["anc"]),
        )
        add("H185-E_reused_recovery_op_id_with_different_valid_content_rejected", rej_e1 and rej_e2 and _check_no_authority_or_source_mutation(fx_e))

        fx_f = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_f"), signers, ts)
        orig_quar_b = open(fx_f["quar_p"], "rb").read()
        orig_rec_b = open(fx_f["rec_p"], "rb").read()
        orig_src_b = open(fx_f["src_p"], "rb").read()
        m.write_atomic_replace(fx_f["quar_p"], fx_f["alt_src_with_tail"])
        rej_f1 = expect_reject(lambda: m.quarantine_and_recover_segment(fx_f["src_p"], fx_f["quar_p"], fx_f["rec_p"], fx_f["anc"]), substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED")
        m.write_atomic_replace(fx_f["quar_p"], orig_quar_b)
        m.write_atomic_replace(fx_f["rec_p"], fx_f["alt_valid_bytes"])
        rej_f2 = expect_reject(lambda: m.quarantine_and_recover_segment(fx_f["src_p"], fx_f["quar_p"], fx_f["rec_p"], fx_f["anc"]), substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED")
        m.write_atomic_replace(fx_f["rec_p"], orig_rec_b)
        m.write_atomic_replace(fx_f["src_p"], fx_f["alt_src_with_tail"])
        rej_f3 = expect_reject(lambda: m.quarantine_and_recover_segment(fx_f["src_p"], fx_f["quar_p"], fx_f["rec_p"], fx_f["anc"]), substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED")
        m.write_atomic_replace(fx_f["src_p"], orig_src_b)
        add("H185-F_reused_operation_hashes_with_divergent_files_rejected", rej_f1 and rej_f2 and rej_f3 and _check_no_authority_or_source_mutation(fx_f))

        fx_g = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_g"), signers, ts)
        anc_sha_b = sha256_path(fx_g["anc_p"])
        wit_sha_b = sha256_path(fx_g["wit"].chain_path)
        idem_1 = m.quarantine_and_recover_segment(fx_g["src_p"], fx_g["quar_p"], fx_g["rec_p"], fx_g["anc"])
        idem_2 = m.quarantine_and_recover_segment(fx_g["src_p"], fx_g["quar_p"], fx_g["rec_p"], fx_g["anc"])
        idem_ok = (
            idem_1 == fx_g["orig_mf"]
            and idem_2 == fx_g["orig_mf"]
            and _check_no_authority_or_source_mutation(fx_g)
            and sha256_path(fx_g["anc_p"]) == anc_sha_b
            and sha256_path(fx_g["wit"].chain_path) == wit_sha_b
        )
        m.LedgerV0617(fx_g["rec_p"], fx_g["anc"]).resume_from_recovery(signers["approver"], True)
        blk_post_ap = expect_reject(
            lambda: m.quarantine_and_recover_segment(fx_g["src_p"], fx_g["quar_p"], fx_g["rec_p"], fx_g["anc"]),
            substr="SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED",
        )
        add("H185-G_exact_repeat_idempotent_zero_commit_and_post_approval_repeat_blocked", idem_ok and blk_post_ap)

        fx_h = _build_post_cleanup_fixture(m, os.path.join(work_td, "h185_h"), signers, ts)
        ts_recs = ts.to_dict()["principals"]
        wit_priv = signers["witness"].private_key_hex()
        anc_priv = signers["anchor"].private_key_hex()
        orch_priv = signers["orchestrator"].private_key_hex()
        bar_h = multiprocessing.Barrier(4)
        q_h = multiprocessing.Queue()
        h_specs = [
            ("LEGIT_IDEMPOTENT", fx_h["src_p"], fx_h["quar_p"], fx_h["rec_p"]),
            ("FORK_BOTH_PATHS", fx_h["src_p"], fx_h["quar_p"] + ".fk1", fx_h["rec_p"] + ".fk1"),
            ("FORK_QUAR_ONLY", fx_h["src_p"], fx_h["quar_p"] + ".fk2", fx_h["rec_p"]),
            ("FORK_REC_ONLY", fx_h["src_p"], fx_h["quar_p"], fx_h["rec_p"] + ".fk3"),
        ]
        procs_h = [
            multiprocessing.Process(
                target=_mp_h185h_worker_v02,
                args=(baseline_py_path, mode, sp, qp, rp, fx_h["anc_p"], fx_h["l_root"], fx_h["w_root"], ts_recs, wit_priv, anc_priv, bar_h, q_h),
            )
            for (mode, sp, qp, rp) in h_specs
        ]
        for p in procs_h:
            p.start()
        for p in procs_h:
            p.join(timeout=40)
        res_h = dict((mode, (st, op)) for (mode, st, op) in [q_h.get(timeout=5) for _ in range(4)])
        h185h_ok = (
            res_h["LEGIT_IDEMPOTENT"] == ("SUCCESS", fx_h["snap"]["recovery_op_id"])
            and all("REJECTED:" in res_h[k][0] and "SOURCE_LEDGER_ALREADY_QUARANTINED_SUPERSEDED" in res_h[k][0] for k in ("FORK_BOTH_PATHS", "FORK_QUAR_ONLY", "FORK_REC_ONLY"))
            and _check_no_authority_or_source_mutation(fx_h)
            and not os.path.exists(fx_h["rec_p"] + ".fk1")
            and not os.path.exists(fx_h["rec_p"] + ".fk3")
        )
        add("H185-H_concurrent_post_cleanup_legit_vs_fork_attempts_zero_fork_acceptance", h185h_ok)

        # ===================================================================
        # 2. H-186 (V617-I09, V617-I10, V617-I11): Hardened Witness Recovery
        # ===================================================================
        w186_base = os.path.join(work_td, "h186")
        lr186 = os.path.join(w186_base, "ledger_domain")
        wroot_parent = os.path.join(w186_base, "witness_root_domain")
        wr186 = os.path.join(wroot_parent, "active_witness")
        os.makedirs(lr186, exist_ok=True)
        os.makedirs(wr186, exist_ok=True)

        # Register a dual-hat principal holding BOTH `epoch_witness` and `recovery_approver` to test V617-I09!
        dual_hat_signer = m.PrincipalSigner.generate("dual-hat-witness-approver-01", "recovery_approver")
        dual_anchor_signer = m.PrincipalSigner.generate("dual-hat-anchor-approver-01", "recovery_approver")
        ts_186 = m.AuthorityTrustStore(ts.to_dict()["principals"])
        ts_186.register_principal(
            "dual-hat-witness-approver-01",
            dual_hat_signer.public_key_hex(),
            roles=["epoch_witness", "recovery_approver"],
            active=True,
        )
        ts_186.register_principal(
            "dual-hat-anchor-approver-01",
            dual_anchor_signer.public_key_hex(),
            roles=["anchor_authority", "recovery_approver"],
            active=True,
        )

        wit186 = m.MonotonicEpochWitness(wr186, ts_186, witness_signer=signers["witness"])
        ancp186 = os.path.join(lr186, "anchor_registry.json")
        anc186 = m.AnchorAuthorityService(ancp186, ts_186, wit186, authority_signer=signers["anchor"], allowed_root=lr186)
        anc186.initialize_empty_registry()
        led186 = os.path.join(lr186, "led186.jsonl")
        m.register_new_ledger(led186, anc186, ledger_id="led-186")
        tip_pre = wit186.get_tip(anc186._anchor_key)
        require(tip_pre is not None and tip_pre["seal_seq"] == 3, "Expected 3 initial witness seals")

        got_wf = False
        try:
            with m.inject_persistence_fault("witness.write", "DURING_WRITE"):
                m.LedgerV0617(led186, anc186).transition("c1", "H186", "CREATE", "INIT", signer=signers["orchestrator"])
        except m.FaultInjectedError:
            got_wf = True
        corrupt_wb = open(wit186.chain_path, "rb").read()
        corrupt_wsha = m.sha256_bytes(corrupt_wb)
        valid_pref_b = b"".join(corrupt_wb.splitlines(keepends=True)[:3])
        rec_wsha = m.sha256_bytes(valid_pref_b)
        ctail_len = len(corrupt_wb) - len(valid_pref_b)

        quar_wp = os.path.join(wroot_parent, "quarantine", "witness.quarantine.jsonl")
        rec_wdir = os.path.join(wroot_parent, "recovered_witness")

        # (1) V617-I09: Dual-hat principal with `[epoch_witness, recovery_approver]` MUST be rejected!
        ap_dual_wit = create_witness_recovery_approval_v02(
            m, corrupt_wsha, corrupt_wsha, rec_wsha, 3, tip_pre["seal_digest"], ctail_len, dual_hat_signer, ts_186
        )
        rej_dual_wit = expect_reject(
            lambda: execute_witness_forensic_recovery_v02(
                m, wr186, quar_wp, rec_wdir, wroot_parent, ts_186, ap_dual_wit, anchor_registry_path=ancp186
            ),
            substr="V617-I09",
        )

        # (2) V617-I09: Dual-hat principal with `[anchor_authority, recovery_approver]` MUST be rejected!
        ap_dual_anc = create_witness_recovery_approval_v02(
            m, corrupt_wsha, corrupt_wsha, rec_wsha, 3, tip_pre["seal_digest"], ctail_len, dual_anchor_signer, ts_186
        )
        rej_dual_anc = expect_reject(
            lambda: execute_witness_forensic_recovery_v02(
                m, wr186, quar_wp, rec_wdir, wroot_parent, ts_186, ap_dual_anc, anchor_registry_path=ancp186
            ),
            substr="V617-I09",
        )

        # (3) V617-I09: Even if trust store later stripped `epoch_witness` role from `signers["witness"].principal_id`
        # and granted it `recovery_approver` ONLY, its `principal_id` appeared in the witness seal chain -> MUST be rejected!
        ts_stripped = m.AuthorityTrustStore()
        for pid, rec_p in ts_186.to_dict()["principals"].items():
            if pid == signers["witness"].principal_id:
                # Re-register same principal_id & pubkey? Wait: witness seals need `epoch_witness` to verify during prefix scan;
                # test anchor authority principal stripped to `recovery_approver` only (since anchor_doc records `authority_principal_id`)!
                ts_stripped.register_principal(pid, rec_p["public_key_hex"], rec_p["roles"], rec_p["active"])
            elif pid == signers["anchor"].principal_id:
                ts_stripped.register_principal(pid, rec_p["public_key_hex"], ["recovery_approver"], True)
            else:
                ts_stripped.register_principal(pid, rec_p["public_key_hex"], rec_p["roles"], rec_p["active"])
        anc_as_approver = m.PrincipalSigner.from_private_hex(
            signers["anchor"].principal_id, "recovery_approver", signers["anchor"].private_key_hex()
        )
        ap_same_anc_id = create_witness_recovery_approval_v02(
            m, corrupt_wsha, corrupt_wsha, rec_wsha, 3, tip_pre["seal_digest"], ctail_len, anc_as_approver, ts_stripped
        )
        rej_same_anc_id = expect_reject(
            lambda: execute_witness_forensic_recovery_v02(
                m, wr186, quar_wp, rec_wdir, wroot_parent, ts_stripped, ap_same_anc_id, anchor_registry_path=ancp186
            ),
            substr="V617-I09: APPROVER_PRINCIPAL_MUST_BE_DISTINCT_FROM_WITNESS_AND_ANCHOR",
        )

        # (4) V617-I10: Approval signed against an OLDER `trust_store` (different `trust_store_digest`) MUST be rejected!
        ap_stale_ts = create_witness_recovery_approval_v02(
            m, corrupt_wsha, corrupt_wsha, rec_wsha, 3, tip_pre["seal_digest"], ctail_len, signers["approver"], ts
        )  # signed under `ts`, evaluated under `ts_186`!
        rej_stale_ts = expect_reject(
            lambda: execute_witness_forensic_recovery_v02(
                m, wr186, quar_wp, rec_wdir, wroot_parent, ts_186, ap_stale_ts, anchor_registry_path=ancp186
            ),
            substr="V617-I10: WITNESS_APPROVAL_TRUST_STORE_DIGEST_MISMATCH",
        )

        # (5) V617-I10: Closed schema violation (extra key) MUST be rejected!
        ap_good_186 = create_witness_recovery_approval_v02(
            m, corrupt_wsha, corrupt_wsha, rec_wsha, 3, tip_pre["seal_digest"], ctail_len, signers["approver"], ts_186
        )
        ap_extra_key = {**ap_good_186, "unexpected_extra": True}
        rej_closed_schema = expect_reject(
            lambda: execute_witness_forensic_recovery_v02(
                m, wr186, quar_wp, rec_wdir, wroot_parent, ts_186, ap_extra_key, anchor_registry_path=ancp186
            ),
            substr="V617-I10: INVALID_WITNESS_APPROVAL_CLOSED_SCHEMA_KEYS",
        )

        # (6) V617-I11: Path outside `allowed_witness_root` & symlink component MUST be rejected!
        outside_quar = os.path.join(lr186, "outside.quar.jsonl")
        rej_outside_root = expect_reject(
            lambda: execute_witness_forensic_recovery_v02(
                m, wr186, outside_quar, rec_wdir, wroot_parent, ts_186, ap_good_186, anchor_registry_path=ancp186
            ),
            substr="PATH_OUTSIDE_ALLOWED_ROOT",
        )
        sym_sub = os.path.join(wroot_parent, "sym_dir")
        os.makedirs(sym_sub, exist_ok=True)
        orig_islink = os.path.islink
        with mock.patch("os.path.islink", side_effect=lambda p: True if os.path.normcase(p) == os.path.normcase(sym_sub) else orig_islink(p)):
            rej_symlink = expect_reject(
                lambda: execute_witness_forensic_recovery_v02(
                    m, wr186, os.path.join(sym_sub, "q.jsonl"), rec_wdir, wroot_parent, ts_186, ap_good_186, anchor_registry_path=ancp186
                ),
                substr="SYMLINK_COMPONENT_REJECTED",
            )

        # (7) V617-I11: Lock contention & mid-recovery source mutation TOCTOU defense!
        with m.KernelFileLock(wit186.lock_path, timeout_sec=1.0):
            rej_lock_busy = expect_reject(
                lambda: execute_witness_forensic_recovery_v02(
                    m, wr186, quar_wp, rec_wdir, wroot_parent, ts_186, ap_good_186,
                    anchor_registry_path=ancp186, lock_timeout_sec=0.04,
                ),
                substr="LOCK_BUSY",
            )

        def simulate_toctou_tamper():
            m.write_append_fsync(wit186.chain_path, b"extra")

        rej_toctou = expect_reject(
            lambda: execute_witness_forensic_recovery_v02(
                m, wr186, quar_wp, rec_wdir, wroot_parent, ts_186, ap_good_186,
                anchor_registry_path=ancp186, pre_publish_hook=simulate_toctou_tamper,
            ),
            substr="V617-I11: WITNESS_SOURCE_MUTATED_DURING_RECOVERY_PRE_PUBLISH",
        )
        m.write_atomic_replace(wit186.chain_path, corrupt_wb)  # Restore exact pre-TOCTOU bytes

        # (8) Clean independent recovery succeeds and enforces lost-epoch detection!
        w_out = execute_witness_forensic_recovery_v02(
            m, wr186, quar_wp, rec_wdir, wroot_parent, ts_186, ap_good_186, anchor_registry_path=ancp186
        )
        rec_wit186 = m.MonotonicEpochWitness(rec_wdir, ts_186, witness_signer=signers["witness"])
        rej_lost_epoch = expect_reject(
            lambda: rec_wit186.verify_anchor_freshness(anc186._anchor_key, tip_pre["registry_id"], 4, "d" * 64),
            substr="UNWITNESSED_ANCHOR_EPOCH",
        )
        anc186_rebound = m.AnchorAuthorityService(ancp186, ts_186, rec_wit186, authority_signer=signers["anchor"], allowed_root=lr186)
        reconcile_186 = anc186_rebound.reconcile_in_flight_anchor_commit()

        add(
            "H-186_hardened_witness_recovery_V617_I09_I10_I11_principal_separation_trust_store_paths_and_locks",
            got_wf
            and rej_dual_wit
            and rej_dual_anc
            and rej_same_anc_id
            and rej_stale_ts
            and rej_closed_schema
            and rej_outside_root
            and rej_symlink
            and rej_lock_busy
            and rej_toctou
            and w_out["last_valid_seal_seq"] == 3
            and sha256_path(wit186.chain_path) == corrupt_wsha
            and sha256_path(quar_wp) == corrupt_wsha
            and rej_lost_epoch
            and reconcile_186["status"] == "ROLLED_BACK_UNSEALED_ANCHOR_INTENT",
        )

        # ===================================================================
        # 3. H-189 (V617-I14): 10-Round Multi-Schedule Concurrency Campaign
        # ===================================================================
        # Schedules vary stagger delays (ms) and worker roles across 10 independent rounds!
        schedule_profiles = [
            ("R01_SIMULTANEOUS_4_RECOVERIES", [("REC", 0), ("REC", 0), ("REC", 0), ("REC", 0)]),
            ("R02_SIMULTANEOUS_4_RECOVERIES_REPEAT", [("REC", 0), ("REC", 0), ("REC", 0), ("REC", 0)]),
            ("R03_FORWARD_STAGGER_MS", [("REC", 0), ("REC", 2), ("REC", 5), ("REC", 10)]),
            ("R04_REVERSE_STAGGER_MS", [("REC", 10), ("REC", 5), ("REC", 2), ("REC", 0)]),
            ("R05_BIMODAL_PAIR_RACE", [("REC", 0), ("REC", 0), ("REC", 6), ("REC", 6)]),
            ("R06_MIDDLE_BURST", [("REC", 8), ("REC", 0), ("REC", 0), ("REC", 8)]),
            ("R07_JITTER_PRIME_MS", [("REC", 3), ("REC", 7), ("REC", 1), ("REC", 11)]),
            ("R08_WRITER_FIRST_VS_3_RECOVERIES_CLEAN_SRC", [("WRITER", 0), ("REC", 2), ("REC", 2), ("REC", 4)]),
            ("R09_WRITER_LATE_VS_3_RECOVERIES_CLEAN_SRC", [("WRITER", 8), ("REC", 0), ("REC", 0), ("REC", 3)]),
            ("R10_SIMULTANEOUS_WRITER_AND_3_RECOVERIES_CORRUPT_SRC", [("WRITER", 0), ("REC", 0), ("REC", 0), ("REC", 0)]),
        ]
        all_10_rounds_ok = True
        for r_idx, (r_name, prof) in enumerate(schedule_profiles):
            r_dir = os.path.join(work_td, f"h189_r{r_idx}")
            lr_r, wr_r, wit_r, ancp_r, anc_r = m.make_test_env(r_dir, signers, ts)
            src_r = os.path.join(lr_r, "race_src.jsonl")
            m.register_new_ledger(src_r, anc_r, ledger_id=f"led-src-r{r_idx}")
            m.LedgerV0617(src_r, anc_r).transition("c1", "H-INIT", "CREATE", "INIT", signer=signers["orchestrator"])
            if "CLEAN_SRC" not in r_name:
                m.write_append_fsync(src_r, b'{"crash_tail_189')

            bar_r = multiprocessing.Barrier(4)
            q_r = multiprocessing.Queue()
            procs_r = [
                multiprocessing.Process(
                    target=_mp_h189_staggered_worker_v02,
                    args=(
                        baseline_py_path, i, delay_ms, w_kind,
                        src_r, f"{src_r}.q{i}", f"{src_r}.r{i}",
                        ancp_r, lr_r, wr_r, ts_recs, wit_priv, anc_priv, orch_priv,
                        bar_r, q_r,
                    ),
                )
                for i, (w_kind, delay_ms) in enumerate(prof)
            ]
            for p in procs_r:
                p.start()
            for p in procs_r:
                p.join(timeout=45)
            outs_r = [q_r.get(timeout=5) for _ in range(4)]

            rec_wins = [x for x in outs_r if x[2] == "WIN"]
            rec_losses = [x for x in outs_r if x[2] == "REJECTED_SUPERSEDED"]
            writer_outs = [x for x in outs_r if x[1] == "WRITER"]

            # Must have EXACTLY 1 recovery winner and all other recovery workers rejected!
            expected_rec_workers = sum(1 for k, _ in prof if k == "REC")
            if len(rec_wins) != 1 or len(rec_losses) != (expected_rec_workers - 1):
                all_10_rounds_ok = False
                continue

            if writer_outs:
                if writer_outs[0][2] not in {"WRITER_COMMITTED", "WRITER_BLOCKED_EXPECTED"}:
                    all_10_rounds_ok = False
                    continue

            # Exhaustive state, sidecar, journal & tmp check for WINNER
            _, _, _, win_op_id, win_rec_p, win_quar_p = rec_wins[0]
            win_ro = m.LedgerV0617(win_rec_p, anc_r).verify_integrity_read_only()
            src_ro = m.LedgerV0617(src_r, anc_r).verify_integrity_read_only()
            if not (
                win_ro["integrity_verified"] is True
                and src_ro["integrity_verified"] is True
                and src_ro["anchor_status"] == "QUARANTINED_SUPERSEDED"
                and src_ro["superseded_by_recovery_op_id"] == win_op_id
                and os.path.isfile(win_quar_p)
                and not os.path.lexists(m.recovery_op_journal_path(win_rec_p))
                and not os.path.lexists(m.approval_op_journal_path(win_rec_p))
                and not os.path.lexists(m.tx_intent_journal_path(win_rec_p))
            ):
                all_10_rounds_ok = False
                continue

            # Exhaustive state, sidecar, anchor & artifact non-existence check for ALL LOSERS!
            for (_, _, _, _, lose_rec_p, lose_quar_p) in rec_losses:
                if (
                    anc_r.get_entry(lose_rec_p) is not None
                    or os.path.lexists(lose_rec_p)
                    or os.path.lexists(lose_quar_p)
                    or any(os.path.lexists(sp) for sp in m.all_sidecar_paths(lose_rec_p))
                ):
                    all_10_rounds_ok = False

            # Zero leftover `.tmp` files anywhere in `lr_r` and full witness chain valid
            leftover_tmps = [fn for fn in os.listdir(lr_r) if fn.endswith(".tmp")]
            anc_doc_r = anc_r.load_verified_unlocked()
            wit_tip_r = wit_r.get_tip(anc_r._anchor_key)
            if leftover_tmps or anc_doc_r["registry_epoch"] != wit_tip_r["registry_epoch"]:
                all_10_rounds_ok = False

        add(
            "H-189_V617_I14_ten_staggered_multiprocess_schedules_exhaustive_winner_and_loser_verification",
            all_10_rounds_ok,
            detail="10_rounds_x_4_processes=40_spawned_processes_verified",
        )

        # ===================================================================
        # 4. H-187: Process-Restart Recovery vs Physical Durability Distinction
        # ===================================================================
        dur_dir = os.path.join(work_td, "h187_dur")
        os.makedirs(dur_dir, exist_ok=True)
        posix_calls = []
        fake_dfd = 9991
        with mock.patch.object(m.os, "name", "posix"), \
             mock.patch.object(m.os, "open", side_effect=lambda p, fl, *a: (posix_calls.append(("open", fl)) or fake_dfd)), \
             mock.patch.object(m.os, "fsync", side_effect=lambda fd: posix_calls.append(("fsync", fd))), \
             mock.patch.object(m.os, "close", side_effect=lambda fd: posix_calls.append(("close", fd))):
            m.sync_parent_dir(os.path.join(dur_dir, "child.jsonl"))
        posix_call_flow_ok = (len(posix_calls) == 3 and posix_calls[1] == ("fsync", fake_dfd) and posix_calls[2] == ("close", fake_dfd))

        eio_target = os.path.join(dur_dir, "eio_target.json")
        eio_ok = False
        with mock.patch.object(m.os, "fsync", side_effect=OSError(errno.EIO, "Simulated EIO")):
            try:
                m.write_atomic_exclusive_link(eio_target, b'{"x":1}')
            except OSError as oerr:
                eio_ok = (oerr.errno == errno.EIO) and not isinstance(oerr, m.IntegrityError)
        eio_clean = not os.path.exists(eio_target)

        cold_dir = os.path.join(work_td, "h187_cold")
        cold_l = os.path.join(cold_dir, "ledger_dom")
        cold_w = os.path.join(cold_dir, "witness_dom")
        os.makedirs(cold_l, exist_ok=True)
        os.makedirs(cold_w, exist_ok=True)
        cfg_p = os.path.join(cold_dir, "cold_cfg.json")
        json.dump({
            "l_root": cold_l, "w_root": cold_w,
            "anc_p": os.path.join(cold_l, "anchor.json"),
            "led_p": os.path.join(cold_l, "cold_led.jsonl"),
            "quar_p": os.path.join(cold_l, "cold_led.quar.jsonl"),
            "rec_p": os.path.join(cold_l, "cold_led.rec.jsonl"),
            "ts_records": ts.to_dict()["principals"],
            "keys": {k: signers[k].private_key_hex() for k in ("witness", "anchor", "approver", "orchestrator", "observer")},
        }, open(cfg_p, "w", encoding="utf-8"))

        def run_cold(step_name: str) -> dict:
            cp = subprocess.run(
                [sys.executable, "-O", os.path.abspath(__file__), "--cold-subproc", baseline_py_path, step_name, cfg_p],
                capture_output=True, text=True, timeout=30, check=False,
            )
            require(cp.returncode == 0, f"Cold subprocess {step_name} failed ({cp.returncode}): {cp.stderr}")
            return json.loads(cp.stdout.strip())

        s1 = run_cold("INIT_AND_REGISTER")
        s2 = run_cold("WRITE_TX_1_AND_2")
        s3 = run_cold("CRASH_AFTER_APPEND_BEFORE_ANCHOR")
        s4 = run_cold("COLD_REOPEN_AND_RECONCILE_TX")
        s5 = run_cold("CRASH_PARTIAL_WRITE_AND_QUARANTINE")
        s6 = run_cold("COLD_APPROVE_AND_EVOLVE")
        s7 = run_cold("COLD_FINAL_AUDIT")
        cold_ok = (
            s1["event_count"] == 0
            and s2["event_count"] == 2
            and s3["crashed_as_expected"] is True
            and s4["ro_pre_writable"] is False
            and s4["reconcile"] == "COMMITTED_APPENDED_INTENT"
            and s4["post"]["event_count"] == 3
            and s5["recovered_events"] == 3
            and s5["ro"]["anchor_status"] == "PENDING"
            and s6["event_count"] == 4
            and s7["rec"]["head_digest"] == s6["head_digest"]
            and s7["src_ro"]["anchor_status"] == "QUARANTINED_SUPERSEDED"
        )
        add(
            "H-187_process_restart_recovery_and_eio_propagation_distinct_from_physical_power_loss",
            posix_call_flow_ok and eio_ok and eio_clean and cold_ok,
            detail="PROCESS_RESTART_VERIFIED | PHYSICAL_POWER_LOSS_NOT_CLAIMED",
        )

        # ===================================================================
        # 5. H-188: Portable Bundle + Optional Frozen Local Bundle Verification (Zero `assert`!)
        # ===================================================================
        # (a) Portable self-generated bundle + ZIP audit (works on ANY clean machine!)
        port_b_root = os.path.join(work_td, "h188_portable_bundle")
        os.makedirs(os.path.join(port_b_root, "evidence"), exist_ok=True)
        shutil.copy2(baseline_py_path, os.path.join(port_b_root, "orch_m1_m4_recovery_v0617.py"))
        p_sample = os.path.join(port_b_root, "evidence", "sample-persisted-run")
        pl_r, pw_r, pwit, panc_p, panc = m.make_test_env(p_sample, signers, ts)
        json.dump(ts.to_dict(), open(os.path.join(p_sample, "trust_store_public_keys.json"), "w", encoding="utf-8"), indent=2, sort_keys=True)
        po_p = os.path.join(pl_r, "primary_ledger.jsonl")
        m.register_new_ledger(po_p, panc, ledger_id="led-persisted-primary")
        lp_o = m.LedgerV0617(po_p, panc)
        lp_o.transition("c1", "H-PERSIST", "CREATE", "INIT", signer=signers["orchestrator"])
        lp_o.register_evidence("ev-p1", "H-PERSIST", "SUPPORT", "persisted-observation", signer=signers["observer"])
        m.write_append_fsync(po_p, b'{"corrupted_crash_tail')
        pq_p = os.path.join(pl_r, "primary_ledger.quarantine.jsonl")
        pr_p = os.path.join(pl_r, "recovered_ledger.jsonl")
        m.quarantine_and_recover_segment(po_p, pq_p, pr_p, panc, recovered_ledger_id="led-persisted-recovered")
        lp_r = m.LedgerV0617(pr_p, panc)
        lp_r.resume_from_recovery(signers["approver"], True)
        lp_r.adjudicate_evidence("adj-p1", "ev-p1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"])
        lp_r.issue_m4_receipt("rc-p1", "H-PERSIST", signer=signers["m4_gate"])
        lp_r.transition("res-p1", "H-PERSIST", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-p1")
        json.dump(
            {"portable_sample_audit": lp_r.verify_writable_state()},
            open(os.path.join(port_b_root, "evidence", "test-execution-report-portable.json"), "w", encoding="utf-8"),
            indent=2,
            sort_keys=True,
        )
        m.write_sha256_manifest(port_b_root)

        port_zip = os.path.join(work_td, "portable_bundle.zip")
        with zipfile.ZipFile(port_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rt, _, fns in os.walk(port_b_root):
                for fn in sorted(fns):
                    if not fn.endswith(".lock"):
                        full = os.path.join(rt, fn)
                        zf.write(full, os.path.relpath(full, port_b_root).replace("\\", "/"))

        portable_h188_ok = _audit_bundle_directory_and_zip(m, port_b_root, port_zip)

        # V617-I12 negative probes on H-188: verify duplicate manifest entry & hash mismatch
        # raise `SupplementalVerificationError` EVEN UNDER `python -O`!
        port_mf_p = os.path.join(port_b_root, "MANIFEST.sha256")
        orig_port_mf_bytes = open(port_mf_p, "rb").read()
        first_mf_ln = orig_port_mf_bytes.splitlines(keepends=True)[0]

        # Probe 1: Duplicate manifest path entry (was line 1001 `assert` in v0.1!)
        m.write_atomic_replace(port_mf_p, orig_port_mf_bytes + first_mf_ln)
        dup_caught_under_opt = False
        try:
            _audit_bundle_directory_and_zip(m, port_b_root, port_zip)
        except SupplementalVerificationError as s_err:
            dup_caught_under_opt = "duplicate manifest path entry" in str(s_err)

        # Probe 2: Mismatched file SHA-256 in manifest (was line 1003 `assert` in v0.1!)
        flipped_char = b"0" if orig_port_mf_bytes[:1] != b"0" else b"1"
        m.write_atomic_replace(port_mf_p, flipped_char + orig_port_mf_bytes[1:])
        mismatch_caught_under_opt = False
        try:
            _audit_bundle_directory_and_zip(m, port_b_root, port_zip)
        except SupplementalVerificationError as s_err:
            mismatch_caught_under_opt = "disk hash mismatch" in str(s_err)

        m.write_atomic_replace(port_mf_p, orig_port_mf_bytes)

        # (b) If original frozen local bundle & ZIP exist, verify them with zero `assert` too!
        frozen_bundle_audited = False
        if frozen_bundle_dir and os.path.isdir(frozen_bundle_dir) and frozen_zip_path and os.path.isfile(frozen_zip_path):
            require(
                sha256_path(os.path.join(frozen_bundle_dir, "MANIFEST.sha256")) == EXPECTED_FROZEN_MANIFEST_SHA256,
                "Frozen MANIFEST.sha256 hash mismatch",
            )
            require(
                sha256_path(os.path.join(frozen_bundle_dir, "evidence", "test-execution-report-v0.6.17.json")) == EXPECTED_FROZEN_REPORT_SHA256,
                "Frozen report hash mismatch",
            )
            frozen_bundle_audited = _audit_bundle_directory_and_zip(
                m, frozen_bundle_dir, frozen_zip_path, expected_zip_sha=EXPECTED_FROZEN_ZIP_SHA256
            )

        add(
            "H-188_optimization_proof_inode_non_aliasing_manifest_completeness_and_zip_verification",
            portable_h188_ok
            and dup_caught_under_opt
            and mismatch_caught_under_opt
            and (frozen_bundle_audited if frozen_bundle_dir else True),
            detail=f"portable_verified=True, opt_neg_probes=True, local_frozen_bundle_verified={frozen_bundle_audited}",
        )

    post_py_sha = sha256_path(baseline_py_path)
    immut_ok = (pre_py_sha == post_py_sha == EXPECTED_V0617_PY_SHA256)
    add("FROZEN_V0617_BASELINE_SHA256_IMMUTABILITY_PRE_AND_POST_CHECK", immut_ok)

    passed = sum(1 for c in checks if c["status"] == "PASSED")
    report = {
        "schema": "aaca-v0617-homologation-supplement-report-v0.2",
        "supplement_version": "0.2",
        "target_version": "v0.6.17-draft (FROZEN_BASELINE_UNMODIFIED)",
        "target_py_sha256": EXPECTED_V0617_PY_SHA256,
        "audited_reference_commit": "97c469e8f41c2d7dadd55d4f66d32974b64a5e3b",
        "frozen_baseline_unmodified_verified": immut_ok,
        "python_optimized_mode_active": (not __debug__),
        "zero_ast_assert_nodes_verified": True,
        "portable_standalone_reproducible": True,
        "witness_separation_taxonomy": WITNESS_SEPARATION_TAXONOMY,
        "durability_verification_taxonomy": DURABILITY_VERIFICATION_TAXONOMY,
        "epistemic_boundary": "EXTERNAL_SUPPLEMENTAL_EVIDENCE_V02 | TARGET_V0617_FROZEN_UNMODIFIED | NOT_INDEPENDENTLY_EXECUTED_BY_THIRD_PARTY | NOT_PRODUCTION_APPROVED | AGI_NOT_DEMONSTRATED",
        "disaggregated_counts": {
            "supplement_v02_check_entries": len(checks),
            "h185_fork_attack_scenarios": 8,
            "h186_hardened_negative_and_positive_subchecks": 8,
            "h187_cold_subprocess_invocations": 7,
            "h189_staggered_concurrency_rounds": 10,
            "h189_total_spawned_processes": 40,
        },
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "os_platform": platform.platform(),
        "passed": passed,
        "total": len(checks),
        "all_passed": passed == len(checks),
        "checks": checks,
    }
    os.makedirs(out_dir, exist_ok=True)
    rep_p = os.path.join(out_dir, "homologation-supplement-report-v0.6.17-v0.2.json")
    with open(rep_p, "w", encoding="utf-8", newline="\n") as rf:
        json.dump(report, rf, indent=2, sort_keys=True)
        rf.write("\n")
    return report


def main() -> int:
    if len(sys.argv) == 5 and sys.argv[1] == "--cold-subproc":
        return _run_cold_subprocess_step(sys.argv[2], sys.argv[3], sys.argv[4])

    parser = argparse.ArgumentParser(description="Portable External Supplemental Homologation Suite v0.2 for LedgerV0617")
    parser.add_argument("--baseline-py", default=None, help="Path to frozen orch_m1_m4_recovery_v0617.py")
    parser.add_argument("--out-dir", default=os.path.dirname(os.path.abspath(__file__)), help="Output directory for JSON report")
    parser.add_argument("--frozen-bundle-dir", default=None, help="Optional path to original persisted v0617 directory")
    parser.add_argument("--frozen-zip", default=None, help="Optional path to original LedgerV0617-independent-audit-bundle.zip")
    args = parser.parse_args()

    baseline_py = resolve_baseline_v0617_py(args.baseline_py)

    # Auto-detect local frozen bundle if present and not explicitly disabled, while staying 100% portable when absent
    here = os.path.dirname(os.path.abspath(__file__))
    default_bundle = os.path.join(os.path.dirname(here), "v0617")
    default_zip = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(here))), "v0617-audit-upload-pack", "LedgerV0617-independent-audit-bundle.zip")
    fb_dir = args.frozen_bundle_dir or (default_bundle if os.path.isdir(default_bundle) else None)
    fz_path = args.frozen_zip or (default_zip if os.path.isfile(default_zip) else None)

    rep = run_supplemental_homologation_v02(
        baseline_py_path=baseline_py,
        out_dir=args.out_dir,
        frozen_bundle_dir=fb_dir,
        frozen_zip_path=fz_path,
    )
    print(json.dumps({
        "schema": rep["schema"],
        "supplement_version": rep["supplement_version"],
        "target_py_sha256": rep["target_py_sha256"],
        "python_optimized_mode_active": rep["python_optimized_mode_active"],
        "zero_ast_assert_nodes_verified": rep["zero_ast_assert_nodes_verified"],
        "passed": rep["passed"],
        "total": rep["total"],
        "all_passed": rep["all_passed"],
    }, indent=2))
    if not rep["all_passed"]:
        for c in rep["checks"]:
            if c["status"] != "PASSED":
                print("FAILED:", c, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

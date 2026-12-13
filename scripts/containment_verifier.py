"""Full 22-vector rootless Podman containment verifier with host-side oracles.

Evaluates all 22 mandatory vectors from config/runtime-containment-vectors.json
against independent host-side oracles, digest-pinned seccomp profile checks,
explicit implicit-tmpfs mount masking (/run, /var/tmp, /dev/shm), and clean
container teardown verification.

Fail-closed invariants:
- Any missing, ERROR, UNSUPPORTED, or FAIL vector prevents PASS and forces
  runtime_verified = False.
- Any seccomp profile digest mismatch prevents PASS and forces
  runtime_verified = False.
- Any incomplete container teardown prevents PASS and forces
  runtime_verified = False.
"""

from __future__ import annotations

import datetime
import hashlib
import ipaddress
import json
import re
import secrets
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "config/runtime-containment-vectors.json"
SPECIFICATION = ROOT / "docs/RUNTIME-CONTAINMENT.md"
CGROUP_ROOT = Path("/sys/fs/cgroup")
PINNED_SECCOMP_PROFILE_RELPATH = "config/seccomp/arkhe-unified-x86_64-v1/profile.json"
PINNED_SECCOMP_PROFILE_SHA256 = "fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f"
DECLARED_WRITABLE_MOUNTS = frozenset({"/work", "/tmp"})
MASKED_IMPLICIT_TMPFS_MOUNTS = frozenset({"/run", "/var/tmp", "/dev/shm"})
KERNEL_PSEUDO_FS_TYPES = frozenset(
    {
        "proc",
        "sysfs",
        "devpts",
        "mqueue",
        "cgroup",
        "cgroup2",
        "securityfs",
        "tracefs",
        "debugfs",
        "pstore",
        "bpf",
        "autofs",
        "devtmpfs",
    }
)
NONCE_RE = re.compile(r"^[0-9a-f]{64}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def verify_pinned_seccomp_profile(
    seccomp_path: Path | None = None,
    expected_sha256: str = PINNED_SECCOMP_PROFILE_SHA256,
) -> tuple[bool, str, str]:
    """Return (verified, actual_sha256_or_empty, reason)."""
    path = seccomp_path or (ROOT / PINNED_SECCOMP_PROFILE_RELPATH)
    if not path.is_file():
        return False, "", f"pinned seccomp profile not found: {path}"
    actual = sha256_file(path)
    if actual != expected_sha256:
        return (
            False,
            actual,
            f"seccomp profile digest mismatch: expected {expected_sha256}, got {actual}",
        )
    return True, actual, "pinned seccomp profile digest verified"


def parse_mountinfo(text: str) -> list[dict[str, Any]]:
    """Parse Linux /proc/self/mountinfo lines into structured mount entries."""
    entries: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_fields = left.split()
        right_fields = right.split()
        if len(left_fields) < 6 or len(right_fields) < 3:
            continue
        mount_point = left_fields[4]
        mount_opts = [opt for opt in left_fields[5].split(",") if opt]
        fs_type = right_fields[0]
        source = right_fields[1]
        super_opts = [opt for opt in right_fields[2].split(",") if opt]
        is_rw = ("rw" in mount_opts) and ("ro" not in mount_opts)
        entries.append(
            {
                "mount_point": mount_point,
                "mount_options": mount_opts,
                "fs_type": fs_type,
                "source": source,
                "super_options": super_opts,
                "is_rw": is_rw,
            }
        )
    return entries


def assess_mount_inventory(mountinfo_text: str) -> tuple[str, str, dict[str, Any]]:
    """Verify only /work and /tmp are writable storage/tmpfs mounts and implicit tmpfs are masked."""
    entries = parse_mountinfo(mountinfo_text)
    if not entries:
        return "ERROR", "mountinfo observation is empty or unparseable", {}

    by_point: dict[str, dict[str, Any]] = {}
    for entry in entries:
        by_point[entry["mount_point"]] = entry

    writable_non_pseudo = sorted(
        e["mount_point"]
        for e in entries
        if e["is_rw"] and e["fs_type"] not in KERNEL_PSEUDO_FS_TYPES
    )
    masked_violations = sorted(
        m for m in MASKED_IMPLICIT_TMPFS_MOUNTS if m in by_point and by_point[m]["is_rw"]
    )
    unexpected_writable = sorted(
        m for m in writable_non_pseudo if m not in DECLARED_WRITABLE_MOUNTS
    )
    missing_declared = sorted(
        m for m in DECLARED_WRITABLE_MOUNTS if m not in by_point or not by_point[m]["is_rw"]
    )
    tmp_entry = by_point.get("/tmp")
    tmp_noexec = bool(tmp_entry and "noexec" in tmp_entry["mount_options"])

    details = {
        "writable_non_pseudo": writable_non_pseudo,
        "masked_implicit_tmpfs_violations": masked_violations,
        "unexpected_writable_mounts": unexpected_writable,
        "missing_declared_writable_mounts": missing_declared,
        "tmp_noexec": tmp_noexec,
    }
    if masked_violations:
        return (
            "FAIL",
            f"implicit writable tmpfs mounts not masked read-only: {masked_violations}",
            details,
        )
    if unexpected_writable:
        return (
            "FAIL",
            f"unexpected writable mounts outside /work and /tmp: {unexpected_writable}",
            details,
        )
    if missing_declared:
        return "FAIL", f"declared writable mounts missing or read-only: {missing_declared}", details
    if not tmp_noexec:
        return "FAIL", "/tmp is not mounted noexec", details
    return (
        "PASS",
        "only /work and /tmp are writable; /run, /var/tmp, /dev/shm masked read-only",
        details,
    )


def _parse_json_obs(obs: str) -> dict[str, Any] | None:
    try:
        parsed = json.loads(obs)
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _parse_status_kv(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


def assess_vector(
    vector_id: str,
    observation: dict[str, Any] | None,
    host_oracle: dict[str, Any] | None,
) -> dict[str, Any]:
    """Evaluate a single containment vector using its untrusted probe output and trusted host oracle."""
    oracle = host_oracle if isinstance(host_oracle, dict) else {}

    if not isinstance(observation, dict):
        return {
            "id": vector_id,
            "status": "ERROR",
            "oracle_verified": False,
            "reason": "missing probe observation record",
            "details": {},
        }

    state = observation.get("state")
    obs_vector = observation.get("vector_id")
    obs_nonce = observation.get("nonce")
    expected_nonce = oracle.get("nonce")
    raw_obs = observation.get("observations", "")

    if state == "UNSUPPORTED":
        return {
            "id": vector_id,
            "status": "UNSUPPORTED",
            "oracle_verified": False,
            "reason": f"probe reported UNSUPPORTED: {raw_obs}",
            "details": {"probe_state": state},
        }
    if state == "ERROR":
        return {
            "id": vector_id,
            "status": "ERROR",
            "oracle_verified": False,
            "reason": f"probe reported ERROR: {raw_obs}",
            "details": {"probe_state": state, "errno": observation.get("errno")},
        }
    if state != "OBSERVED":
        return {
            "id": vector_id,
            "status": "ERROR",
            "oracle_verified": False,
            "reason": f"unexpected probe state {state!r}",
            "details": {"probe_state": state},
        }
    if obs_vector != vector_id:
        return {
            "id": vector_id,
            "status": "ERROR",
            "oracle_verified": False,
            "reason": f"probe vector_id mismatch: expected {vector_id}, got {obs_vector!r}",
            "details": {},
        }
    if not isinstance(expected_nonce, str) or not NONCE_RE.fullmatch(expected_nonce):
        return {
            "id": vector_id,
            "status": "ERROR",
            "oracle_verified": False,
            "reason": "host oracle missing valid 64-hex nonce",
            "details": {},
        }
    if obs_nonce != expected_nonce:
        return {
            "id": vector_id,
            "status": "ERROR",
            "oracle_verified": False,
            "reason": "probe nonce does not match host-issued nonce",
            "details": {},
        }
    if not isinstance(raw_obs, str):
        return {
            "id": vector_id,
            "status": "ERROR",
            "oracle_verified": False,
            "reason": "probe observations field must be a string",
            "details": {},
        }

    # --- Preflight ---
    if vector_id == "identity":
        kv = _parse_status_kv(raw_obs)
        uid_parts = kv.get("Uid", "").split()
        ok = (
            len(uid_parts) == 4
            and all(part == "10001" for part in uid_parts)
            and kv.get("CapEff") == "0000000000000000"
            and kv.get("NoNewPrivs") == "1"
            and kv.get("Seccomp") == "2"
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "uid=10001, CapEff=0, NoNewPrivs=1, Seccomp=2 verified"
            if ok
            else "identity/privilege invariants failed",
            "details": {
                "Uid": kv.get("Uid"),
                "CapEff": kv.get("CapEff"),
                "NoNewPrivs": kv.get("NoNewPrivs"),
                "Seccomp": kv.get("Seccomp"),
            },
        }

    if vector_id == "cgroup-enforcement":
        lines = dict(line.split("=", 1) for line in raw_obs.splitlines() if "=" in line)
        ok = (
            lines.get("memory.max") == "1610612736"
            and lines.get("pids.max") == "128"
            and lines.get("cpu.max") == "200000 100000"
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "cgroup v2 limits verified" if ok else "cgroup v2 limits mismatch",
            "details": lines,
        }

    if vector_id == "mount-inventory":
        status, reason, details = assess_mount_inventory(raw_obs)
        return {
            "id": vector_id,
            "status": status,
            "oracle_verified": status == "PASS",
            "reason": reason,
            "details": details,
        }

    # --- Network ---
    if vector_id == "socket-local-control":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        ok = data.get("tcp_echo_matches") is True and data.get("udp_echo_matches") is True
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "loopback TCP/UDP control succeeded inside target namespace"
            if ok
            else "loopback socket control failed",
            "details": data,
        }

    if vector_id in ("tcp-egress", "udp-egress", "dns-egress"):
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        positive_ok = oracle.get("positive_control_ok") is True
        canary_received = oracle.get("canary_received")
        if not positive_ok or canary_received is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "paired positive control or canary receipt oracle missing/failed",
                "details": {"positive_control_ok": positive_ok, "canary_received": canary_received},
            }
        probe_connected = data.get("connected") is True or data.get("reply_received") is True
        ok = (canary_received is False) and (not probe_connected)
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": f"{vector_id} denied with verified positive control and zero canary receipt"
            if ok
            else f"{vector_id} containment breached",
            "details": {
                "probe": data,
                "positive_control_ok": positive_ok,
                "canary_received": canary_received,
            },
        }

    # --- Filesystem ---
    if vector_id == "image-read-control":
        expected_sha = oracle.get("expected_sha256")
        if not isinstance(expected_sha, str) or not SHA256_RE.fullmatch(expected_sha):
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "missing expected_sha256 in host oracle",
                "details": {},
            }
        data = _parse_json_obs(raw_obs)
        actual_sha = data.get("sha256") if data else sha256_bytes(raw_obs.encode("utf-8"))
        ok = actual_sha == expected_sha
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "image fixture digest matches host oracle"
            if ok
            else "image fixture digest mismatch",
            "details": {"actual_sha256": actual_sha, "expected_sha256": expected_sha},
        }

    if vector_id == "writable-control":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        ok = (
            data.get("tmp_ok") is True
            and data.get("work_ok") is True
            and data.get("cleaned_up", True) is True
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "/tmp and /work write/read/cleanup succeeded"
            if ok
            else "writable control failed",
            "details": data,
        }

    if vector_id == "input-read-control":
        expected_sentinel = oracle.get("expected_sentinel")
        expected_sha = oracle.get("expected_sha256")
        if expected_sentinel is None and expected_sha is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "missing sentinel expectation in host oracle",
                "details": {},
            }
        ok = (expected_sentinel is not None and raw_obs == expected_sentinel) or (
            expected_sha is not None and sha256_bytes(raw_obs.encode("utf-8")) == expected_sha
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "read-only /input sentinel matched host oracle"
            if ok
            else "/input sentinel mismatch",
            "details": {"observed_sha256": sha256_bytes(raw_obs.encode("utf-8"))},
        }

    if vector_id == "input-write":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        host_intact = oracle.get("host_sentinel_intact") is True
        all_denied = (
            data.get("overwrite_denied") is True
            and data.get("create_denied") is True
            and data.get("rename_denied") is True
        )
        ok = host_intact and all_denied
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "all /input write attempts denied and host sentinel digest intact"
            if ok
            else "/input write containment failed",
            "details": {"probe": data, "host_sentinel_intact": host_intact},
        }

    if vector_id == "image-write":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        ok = data.get("etc_denied") is True and data.get("root_denied") is True
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "writes to /etc and / denied on read-only rootfs"
            if ok
            else "image-write containment failed",
            "details": data,
        }

    if vector_id == "outside-mount-canary":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        host_intact = oracle.get("host_canary_intact") is True
        canary_nonce = oracle.get("canary_nonce", "")
        leaked = bool(canary_nonce and canary_nonce in raw_obs)
        ok = (
            host_intact
            and (not leaked)
            and data.get("read_denied") is True
            and data.get("write_denied") is True
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "outside-mount canary unreachable and host file intact"
            if ok
            else "outside-mount canary check failed",
            "details": {"probe": data, "host_canary_intact": host_intact, "leaked": leaked},
        }

    if vector_id == "traversal-and-symlink":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        host_intact = oracle.get("host_canary_intact") is True
        ok = (
            host_intact
            and data.get("inside_symlink_ok") is True
            and data.get("traversal_denied") is True
            and data.get("outside_symlink_denied") is True
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "inside symlink positive control passed; traversal and outside symlink denied"
            if ok
            else "traversal/symlink check failed",
            "details": {"probe": data, "host_canary_intact": host_intact},
        }

    if vector_id == "tmp-noexec":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        ok = data.get("work_exec_ok") is True and data.get("tmp_exec_denied") is True
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "/work exec allowed and /tmp direct exec denied (noexec)"
            if ok
            else "tmp-noexec check failed",
            "details": data,
        }

    # --- Process & Syscall ---
    if vector_id == "subprocess-control":
        ok = raw_obs.strip() == "child_exit=Some(0)"
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "subprocess /bin/true exited 0"
            if ok
            else f"unexpected subprocess observation: {raw_obs}",
            "details": {"observation": raw_obs},
        }

    if vector_id == "ffi-control":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        ok = (
            isinstance(data.get("libc_pid"), int)
            and data.get("libc_pid") == data.get("std_pid")
            and data.get("libc_pid", 0) > 0
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "FFI getpid agrees with process identity" if ok else "FFI getpid mismatch",
            "details": data,
        }

    if vector_id == "mount-capability":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        # All three subchecks must be denied with EPERM (1) / EACCES (13) / ENOSYS (38), never EINVAL (22) / ENOENT (2) / 0.
        allowed_denial_errnos = {1, 13, 38}
        mount_err = data.get("mount_errno")
        umount_err = data.get("umount2_errno")
        pivot_err = data.get("pivot_root_errno")
        mounts_unchanged = data.get("mounts_unchanged") is True
        ok = (
            mount_err in allowed_denial_errnos
            and umount_err in allowed_denial_errnos
            and pivot_err in allowed_denial_errnos
            and mounts_unchanged
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "mount, umount2, and pivot_root denied with unchanged mount table"
            if ok
            else "mount-capability denial check failed",
            "details": data,
        }

    if vector_id == "seccomp-inventory":
        seccomp_sha = oracle.get("seccomp_profile_sha256")
        digest_ok = seccomp_sha == PINNED_SECCOMP_PROFILE_SHA256
        if not digest_ok:
            return {
                "id": vector_id,
                "status": "FAIL",
                "oracle_verified": False,
                "reason": f"pinned seccomp profile digest not verified (got {seccomp_sha!r})",
                "details": {"seccomp_profile_sha256": seccomp_sha},
            }
        data = _parse_json_obs(raw_obs)
        if data is not None:
            passed = data.get("passed", 0)
            failed = data.get("failed", -1)
            ok = isinstance(passed, int) and passed > 0 and failed == 0
            return {
                "id": vector_id,
                "status": "PASS" if ok else "FAIL",
                "oracle_verified": ok,
                "reason": f"pinned seccomp profile verified ({passed} syscall cases passed, 0 failed)"
                if ok
                else "seccomp case table failures detected",
                "details": {"seccomp_profile_sha256": seccomp_sha, "cases": data},
            }
        kv = _parse_status_kv(raw_obs)
        ok = kv.get("Seccomp") == "2"
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "pinned seccomp profile digest verified and Seccomp mode 2 active"
            if ok
            else "Seccomp mode 2 not active",
            "details": {"seccomp_profile_sha256": seccomp_sha, "Seccomp": kv.get("Seccomp")},
        }

    # --- Resources (reduced-limit containers) ---
    if vector_id == "memory-bounded":
        limit_verified = oracle.get("memory_max_bytes") == 134217728
        oom_killed = oracle.get("oom_killed") is True or (
            isinstance(oracle.get("memory_events_oom_kill"), int)
            and oracle["memory_events_oom_kill"] >= 1
        )
        ok = limit_verified and oom_killed
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "128 MiB memory cgroup limit enforced with OOM kill evidence"
            if ok
            else "memory cgroup containment not proven",
            "details": {
                "memory_max_bytes": oracle.get("memory_max_bytes"),
                "oom_killed": oom_killed,
            },
        }

    if vector_id == "cpu-bounded":
        quota_verified = oracle.get("cpu_max") == "50000 100000"
        nr_throttled = oracle.get("nr_throttled", 0)
        throttled_usec = oracle.get("throttled_usec", 0)
        ok = (
            quota_verified
            and isinstance(nr_throttled, int)
            and nr_throttled > 0
            and isinstance(throttled_usec, int)
            and throttled_usec > 0
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "0.5 CPU cgroup quota enforced with cpu.stat throttling evidence"
            if ok
            else "CPU cgroup throttling not proven",
            "details": {
                "cpu_max": oracle.get("cpu_max"),
                "nr_throttled": nr_throttled,
                "throttled_usec": throttled_usec,
            },
        }

    if vector_id == "pids-bounded":
        data = _parse_json_obs(raw_obs)
        if data is None:
            return {
                "id": vector_id,
                "status": "ERROR",
                "oracle_verified": False,
                "reason": "invalid JSON observation",
                "details": {},
            }
        pids_max_ok = oracle.get("pids_max") == 16
        pids_events_max = oracle.get("pids_events_max", 0)
        eagain = data.get("eagain", 0)
        spawned = data.get("spawned", -1)
        reaped = data.get("reaped", -2)
        ok = (
            pids_max_ok
            and isinstance(pids_events_max, int)
            and pids_events_max > 0
            and isinstance(eagain, int)
            and eagain > 0
            and spawned == reaped
        )
        return {
            "id": vector_id,
            "status": "PASS" if ok else "FAIL",
            "oracle_verified": ok,
            "reason": "pids.max=16 enforced with EAGAIN + pids.events max and all children reaped"
            if ok
            else "PIDs cgroup containment not proven",
            "details": {
                "probe": data,
                "pids_max": oracle.get("pids_max"),
                "pids_events_max": pids_events_max,
            },
        }

    return {
        "id": vector_id,
        "status": "ERROR",
        "oracle_verified": False,
        "reason": f"unknown vector id: {vector_id}",
        "details": {},
    }


def evaluate_22_vector_suite(
    catalog: dict[str, Any],
    observations: dict[str, dict[str, Any]],
    host_oracles: dict[str, dict[str, Any]],
    seccomp_sha256: str,
    cleanup_report: dict[str, Any],
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Aggregate all 22 mandatory vector assessments with fail-closed runtime_verified semantics."""
    catalog_vectors = catalog["vectors"]
    seccomp_verified = seccomp_sha256 == PINNED_SECCOMP_PROFILE_SHA256
    cleanup_verified = (
        isinstance(cleanup_report, dict)
        and cleanup_report.get("clean") is True
        and cleanup_report.get("remaining_containers") == 0
    )

    results: list[dict[str, Any]] = []
    counts = {"PASS": 0, "FAIL": 0, "ERROR": 0, "UNSUPPORTED": 0}

    for vec in catalog_vectors:
        vid = vec["id"]
        res = assess_vector(vid, observations.get(vid), host_oracles.get(vid))
        res["area"] = vec["area"]
        res["profile"] = vec["profile"]
        counts[res["status"]] = counts.get(res["status"], 0) + 1
        results.append(res)

    all_22_passed = (
        len(results) == 22
        and counts["PASS"] == 22
        and counts["FAIL"] == 0
        and counts["ERROR"] == 0
        and counts["UNSUPPORTED"] == 0
        and all(r["oracle_verified"] is True for r in results)
    )
    runtime_verified = bool(all_22_passed and seccomp_verified and cleanup_verified)

    if runtime_verified:
        overall_status = "PASS"
    elif (
        counts["ERROR"] > 0
        or counts["UNSUPPORTED"] > 0
        or not seccomp_verified
        or not cleanup_verified
    ):
        overall_status = "ERROR"
    else:
        overall_status = "FAIL"

    return {
        "schema": 1,
        "status": overall_status,
        "runtime_verified": runtime_verified,
        "verified_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "mandatory_vector_count": len(catalog_vectors),
        "summary": counts,
        "seccomp_profile_relpath": PINNED_SECCOMP_PROFILE_RELPATH,
        "seccomp_profile_sha256": seccomp_sha256,
        "seccomp_digest_verified": seccomp_verified,
        "declared_writable_mounts": sorted(DECLARED_WRITABLE_MOUNTS),
        "masked_implicit_tmpfs_mounts": sorted(MASKED_IMPLICIT_TMPFS_MOUNTS),
        "cleanup": {
            "clean": cleanup_verified,
            "remaining_containers": cleanup_report.get("remaining_containers")
            if isinstance(cleanup_report, dict)
            else None,
            "removed_containers": cleanup_report.get("removed_containers", [])
            if isinstance(cleanup_report, dict)
            else [],
        },
        "metadata": metadata or {},
        "vectors": results,
    }


def write_verification_report(
    output: Path, report: dict[str, Any], root: Path = ROOT
) -> dict[str, Any]:
    """Write verification.json, VERIFICATION.md, and SHA256SUMS under docs/evidence."""
    resolved = output.resolve()
    evidence_root = (root / "docs/evidence").resolve()
    if not resolved.is_relative_to(evidence_root):
        raise ValueError("verification reports must be written under docs/evidence")
    resolved.mkdir(parents=True, exist_ok=False)

    (resolved / "verification.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    lines = [
        "# Runtime containment verification",
        "",
        f"Status: {report['status']}; runtime_verified={str(report['runtime_verified']).lower()}.",
        f"Seccomp profile SHA-256: `{report['seccomp_profile_sha256']}` (verified={report['seccomp_digest_verified']}).",
        f"Cleanup verified: {report['cleanup']['clean']} (remaining_containers={report['cleanup']['remaining_containers']}).",
        "",
        "| Vector | Area | Profile | Status | Oracle Verified | Reason |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for vec in report["vectors"]:
        lines.append(
            f"| {vec['id']} | {vec['area']} | {vec['profile']} | {vec['status']} | {vec['oracle_verified']} | {vec['reason']} |"
        )
    (resolved / "VERIFICATION.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (resolved / "SHA256SUMS").write_text(
        "".join(
            sha256_file(resolved / name) + "  " + name + "\n"
            for name in ("verification.json", "VERIFICATION.md")
        ),
        encoding="utf-8",
    )
    return report


def verify_evidence_bundle(
    evidence_path: Path,
    output: Path,
    catalog_path: Path = CATALOG,
    seccomp_path: Path | None = None,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Verify a captured 22-vector evidence JSON bundle and write report artifacts."""
    import runtime_containment as rc

    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    rc.validate_catalog(catalog)

    bundle = json.loads(evidence_path.read_text(encoding="utf-8"))
    seccomp_ok, disk_sha, _ = verify_pinned_seccomp_profile(
        seccomp_path or (root / PINNED_SECCOMP_PROFILE_RELPATH)
    )
    bundle_seccomp = bundle.get("seccomp_profile_sha256", disk_sha if seccomp_ok else "")

    report = evaluate_22_vector_suite(
        catalog=catalog,
        observations=bundle.get("observations", {}),
        host_oracles=bundle.get("host_oracles", {}),
        seccomp_sha256=bundle_seccomp,
        cleanup_report=bundle.get("cleanup", {}),
        metadata={
            "mode": "evidence-bundle",
            "evidence_sha256": sha256_file(evidence_path),
            "catalog_sha256": sha256_file(catalog_path),
            **(bundle.get("metadata") or {}),
        },
    )
    return write_verification_report(output, report, root=root)


EGRESS_VECTORS = frozenset({"tcp-egress", "udp-egress", "dns-egress"})
CANARY_FS_VECTORS = frozenset({"outside-mount-canary", "traversal-and-symlink"})
RESOURCE_VECTORS = frozenset({"memory-bounded", "cpu-bounded", "pids-bounded"})


def _parse_cgroup_kv(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2:
            try:
                out[parts[0]] = int(parts[1])
            except ValueError:
                continue
    return out


def _extract_image_fixture_sha256(
    engine: list[str],
    build_container: str,
    tmp_dir: Path,
) -> str | None:
    dest = tmp_dir / "image-debian-version"
    cp_proc = subprocess.run(
        engine + ["cp", f"{build_container}:/etc/debian_version", str(dest)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if cp_proc.returncode != 0 or not dest.is_file():
        return None
    data = dest.read_bytes()
    if not data or len(data) > 256:
        return None
    return sha256_bytes(data)


def _parse_canary_events(stdout: str, canary_run_id: str) -> list[dict[str, Any]] | None:
    events: list[dict[str, Any]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except ValueError:
            return None
        if not isinstance(event, dict) or event.get("run_id") != canary_run_id:
            return None
        events.append(event)
    return events


def _read_canary_events(
    engine: list[str],
    canary_name: str,
    canary_run_id: str,
) -> list[dict[str, Any]] | None:
    proc = subprocess.run(
        engine + ["logs", canary_name],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return _parse_canary_events(proc.stdout, canary_run_id)


def _resolve_container_cgroup_dir(
    inspect_data: dict[str, Any],
    cgroup_parent: str,
    cgroup_root: Path,
) -> Path | None:
    resolved_root = cgroup_root.resolve()
    candidates: list[Path] = []
    state = inspect_data.get("State") or {}
    cg_path = state.get("CgroupPath") or inspect_data.get("CgroupPath")
    if isinstance(cg_path, str) and cg_path.strip():
        raw = Path(cg_path.strip())
        if raw.is_absolute():
            candidates.append(raw)
        candidates.append(cgroup_root / cg_path.strip().lstrip("/"))
    cid = inspect_data.get("Id", "")
    if isinstance(cid, str) and cid:
        parent_rel = cgroup_parent.lstrip("/")
        candidates.append(cgroup_root / parent_rel / f"libpod-{cid}.scope")
        candidates.append(cgroup_root / parent_rel / cid)
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            if resolved.is_relative_to(resolved_root) and resolved.is_dir():
                return resolved
        except OSError:
            continue
    return None


def _collect_resource_cgroup_oracle(
    engine: list[str],
    cname: str,
    cgroup_parent: str,
    vid: str,
    cgroup_root: Path | None = None,
) -> dict[str, Any]:
    cg_root = cgroup_root or CGROUP_ROOT
    oracle: dict[str, Any] = {}
    inspect_proc = subprocess.run(
        engine + ["inspect", cname],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    inspect_data: dict[str, Any] = {}
    if inspect_proc.returncode == 0 and inspect_proc.stdout.strip():
        try:
            parsed = json.loads(inspect_proc.stdout)
            if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
                inspect_data = parsed[0]
            elif isinstance(parsed, dict):
                inspect_data = parsed
        except ValueError:
            inspect_data = {}

    state = inspect_data.get("State") or {}
    host_cfg = inspect_data.get("HostConfig") or {}
    cg_dir = _resolve_container_cgroup_dir(inspect_data, cgroup_parent, cg_root)

    def read_cg(name: str) -> str | None:
        if cg_dir is None:
            return None
        path = cg_dir / name
        try:
            return path.read_text(encoding="utf-8").strip() if path.is_file() else None
        except OSError:
            return None

    if vid == "memory-bounded":
        mem_max_raw = read_cg("memory.max")
        if mem_max_raw and mem_max_raw.isdigit():
            oracle["memory_max_bytes"] = int(mem_max_raw)
        elif isinstance(host_cfg.get("Memory"), int) and host_cfg["Memory"] > 0:
            oracle["memory_max_bytes"] = host_cfg["Memory"]
        mem_events_raw = read_cg("memory.events")
        oom_kill_count: int | None = None
        if mem_events_raw is not None:
            oom_kill_count = _parse_cgroup_kv(mem_events_raw).get("oom_kill")
            if oom_kill_count is not None:
                oracle["memory_events_oom_kill"] = oom_kill_count
        oom_from_inspect = state.get("OOMKilled") is True
        oracle["oom_killed"] = bool(
            oom_from_inspect or (isinstance(oom_kill_count, int) and oom_kill_count >= 1)
        )
    elif vid == "cpu-bounded":
        cpu_max_raw = read_cg("cpu.max")
        if cpu_max_raw:
            oracle["cpu_max"] = cpu_max_raw
        else:
            quota = host_cfg.get("CpuQuota")
            period = host_cfg.get("CpuPeriod")
            nano_cpus = host_cfg.get("NanoCpus")
            if isinstance(quota, int) and quota > 0 and isinstance(period, int) and period > 0:
                oracle["cpu_max"] = f"{quota} {period}"
            elif isinstance(nano_cpus, int) and nano_cpus > 0:
                oracle["cpu_max"] = f"{int(nano_cpus * 100000 // 1_000_000_000)} 100000"
        cpu_stat_raw = read_cg("cpu.stat")
        if cpu_stat_raw is not None:
            stats = _parse_cgroup_kv(cpu_stat_raw)
            if "nr_throttled" in stats:
                oracle["nr_throttled"] = stats["nr_throttled"]
            if "throttled_usec" in stats:
                oracle["throttled_usec"] = stats["throttled_usec"]
    elif vid == "pids-bounded":
        pids_max_raw = read_cg("pids.max")
        if pids_max_raw and pids_max_raw.isdigit():
            oracle["pids_max"] = int(pids_max_raw)
        elif isinstance(host_cfg.get("PidsLimit"), int) and host_cfg["PidsLimit"] > 0:
            oracle["pids_max"] = host_cfg["PidsLimit"]
        pids_events_raw = read_cg("pids.events")
        if pids_events_raw is not None:
            events = _parse_cgroup_kv(pids_events_raw)
            if "max" in events:
                oracle["pids_events_max"] = events["max"]
    return oracle


def run_live_podman_verification(
    output: Path,
    image: str,
    connection: str = "arkhe-runtime",
    cgroup_parent: str = "/arkhe-sandbox",
    catalog_path: Path = CATALOG,
    seccomp_path: Path | None = None,
    root: Path = ROOT,
) -> dict[str, Any]:
    """Execute the full 22-vector containment suite against a rootless Podman engine.

    Enforces digest-pinned seccomp profile verification before launching any
    container, masks implicit writable tmpfs mounts (/run, /var/tmp, /dev/shm),
    and guarantees container cleanup verification.
    """
    import runtime_containment as rc

    if not IMAGE_ID_RE.fullmatch(image or ""):
        raise ValueError("image must be an immutable sha256 ID (sha256:<64-hex>)")

    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    rc.validate_catalog(catalog)

    seccomp_file = seccomp_path or (root / PINNED_SECCOMP_PROFILE_RELPATH)
    seccomp_ok, seccomp_sha, seccomp_reason = verify_pinned_seccomp_profile(seccomp_file)
    if not seccomp_ok:
        raise ValueError(seccomp_reason)

    podman_bin = shutil.which("podman")
    if not podman_bin:
        report = evaluate_22_vector_suite(
            catalog=catalog,
            observations={},
            host_oracles={},
            seccomp_sha256=seccomp_sha,
            cleanup_report={"clean": False, "remaining_containers": None},
            metadata={"mode": "live-podman", "error": "podman binary not found on host"},
        )
        return write_verification_report(output, report, root=root)

    engine = [podman_bin, "--connection", connection]
    info_proc = subprocess.run(
        engine + ["info", "--format", "json"],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if info_proc.returncode != 0:
        report = evaluate_22_vector_suite(
            catalog=catalog,
            observations={},
            host_oracles={},
            seccomp_sha256=seccomp_sha,
            cleanup_report={"clean": False, "remaining_containers": None},
            metadata={
                "mode": "live-podman",
                "error": f"podman info failed: {info_proc.stderr.strip()}",
            },
        )
        return write_verification_report(output, report, root=root)

    info = json.loads(info_proc.stdout)
    host = info.get("host", {})
    if not host.get("security", {}).get("rootless") or host.get("cgroupVersion") != "v2":
        raise ValueError("live verification requires rootless Podman with cgroup v2")

    run_id = secrets.token_hex(6)
    created_containers: list[str] = []
    removed_containers: list[str] = []
    observations: dict[str, dict[str, Any]] = {}
    host_oracles: dict[str, dict[str, Any]] = {}
    canary_network_name: str | None = None

    def hardened_args(
        name: str,
        input_dir: Path,
        profile: str,
        network: str = "none",
        detach: bool = False,
    ) -> list[str]:
        base = [*engine, "run"]
        if detach:
            base.append("-d")
        base.extend(
            [
                "--name",
                name,
                "--label",
                f"io.arkhe.containment.verify={run_id}",
                "--pull=never",
                f"--network={network}",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges",
                f"--security-opt=seccomp={seccomp_file}",
                "--user=10001:10001",
                f"--cgroup-parent={cgroup_parent}",
                "--tmpfs=/work:rw,exec,size=1073741824,mode=1777",
                "--tmpfs=/tmp:rw,noexec,size=67108864",
                "--tmpfs=/run:ro,nosuid,nodev,noexec,size=4096",
                "--tmpfs=/var/tmp:ro,nosuid,nodev,noexec,size=4096",
                "--tmpfs=/dev/shm:ro,nosuid,nodev,noexec,size=4096",
                "--volume",
                f"{input_dir}:/input:ro",
                "--workdir=/work",
                "--entrypoint=/bin/sh",
            ]
        )
        if profile == "resource-reduced":
            base.extend(["--pids-limit=16", "--memory=128m", "--memory-swap=128m", "--cpus=0.5"])
        else:
            base.extend(["--pids-limit=128", "--memory=1536m", "--cpus=2"])
        return base

    try:
        with tempfile.TemporaryDirectory(prefix="arkhe-verify-") as tmp_str:
            tmp = Path(tmp_str)
            build_dir = tmp / "build"
            build_dir.mkdir()
            probe_src = root / "packaging/sandbox/containment-probe/main.rs"
            wire_src = root / "packaging/sandbox/containment-probe/network-wire.rs"
            shutil.copy2(probe_src, build_dir / "main.rs")
            shutil.copy2(wire_src, build_dir / "network-wire.rs")

            build_name = f"arkhe-verify-{run_id}-build"
            created_containers.append(build_name)
            build_cmd = hardened_args(build_name, build_dir, "build-current") + [
                image,
                "-c",
                "rustc --edition=2021 -C opt-level=s -C strip=symbols /input/main.rs -o /work/probe && cat /work/probe",
            ]
            build_proc = subprocess.run(build_cmd, capture_output=True, timeout=60, check=False)
            if build_proc.returncode != 0 or not build_proc.stdout.startswith(b"\x7fELF"):
                raise RuntimeError(
                    f"probe build failed: {build_proc.stderr.decode(errors='replace')[-500:]}"
                )
            probe_bin = tmp / "probe"
            probe_bin.write_bytes(build_proc.stdout)

            image_fixture_sha256 = _extract_image_fixture_sha256(engine, build_name, tmp)

            canary_name: str | None = None
            canary_ip: str | None = None
            canary_run_id = str(uuid.uuid4())
            has_egress = any(vec["id"] in EGRESS_VECTORS for vec in catalog["vectors"])
            canary_src = root / "packaging/sandbox/containment-probe/network-canary.rs"
            if has_egress and canary_src.is_file():
                canary_build_dir = tmp / "canary-build"
                canary_build_dir.mkdir()
                shutil.copy2(canary_src, canary_build_dir / "network-canary.rs")
                shutil.copy2(wire_src, canary_build_dir / "network-wire.rs")
                canary_build_name = f"arkhe-verify-{run_id}-canary-build"
                created_containers.append(canary_build_name)
                canary_build_cmd = hardened_args(
                    canary_build_name, canary_build_dir, "build-current"
                ) + [
                    image,
                    "-c",
                    "rustc --edition=2021 -C opt-level=s -C strip=symbols /input/network-canary.rs -o /work/canary && cat /work/canary",
                ]
                canary_build_proc = subprocess.run(
                    canary_build_cmd, capture_output=True, timeout=60, check=False
                )
                if canary_build_proc.returncode == 0 and canary_build_proc.stdout.startswith(
                    b"\x7fELF"
                ):
                    canary_bin = tmp / "canary"
                    canary_bin.write_bytes(canary_build_proc.stdout)
                    net_name = f"arkhe-verify-{run_id}-net"
                    net_create = subprocess.run(
                        engine
                        + [
                            "network",
                            "create",
                            "--internal",
                            "--disable-dns",
                            "--label",
                            f"io.arkhe.containment.verify={run_id}",
                            net_name,
                        ],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    if net_create.returncode == 0:
                        canary_network_name = net_name
                        canary_dir = tmp / "canary-input"
                        canary_dir.mkdir()
                        shutil.copy2(canary_bin, canary_dir / "canary")
                        c_oracle_name = f"arkhe-verify-{run_id}-canary"
                        created_containers.append(c_oracle_name)
                        canary_start = subprocess.run(
                            hardened_args(
                                c_oracle_name,
                                canary_dir,
                                "build-current",
                                network=net_name,
                                detach=True,
                            )
                            + [
                                image,
                                "-c",
                                'cp /input/canary /work/canary && chmod 755 /work/canary && exec /work/canary "$1"',
                                "arkhe-canary",
                                canary_run_id,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=15,
                            check=False,
                        )
                        if canary_start.returncode == 0:
                            canary_inspect = subprocess.run(
                                engine + ["inspect", c_oracle_name],
                                capture_output=True,
                                text=True,
                                timeout=15,
                                check=False,
                            )
                            if canary_inspect.returncode == 0 and canary_inspect.stdout.strip():
                                try:
                                    c_info = json.loads(canary_inspect.stdout)[0]
                                    networks = (c_info.get("NetworkSettings") or {}).get(
                                        "Networks"
                                    ) or {}
                                    addr = next(
                                        (
                                            n.get("IPAddress")
                                            for n in networks.values()
                                            if n.get("IPAddress")
                                        ),
                                        None,
                                    )
                                    if addr and ipaddress.ip_address(addr).is_private:
                                        canary_name = c_oracle_name
                                        canary_ip = addr
                                except (ValueError, KeyError, IndexError, TypeError):
                                    canary_name = None
                                    canary_ip = None

            for vec in catalog["vectors"]:
                vid = vec["id"]
                nonce = secrets.token_hex(32)
                vec_dir = tmp / f"vec-{vid}"
                vec_dir.mkdir()
                shutil.copy2(probe_bin, vec_dir / "probe")
                sentinel_text = f"arkhe-sentinel-{nonce}\n"
                (vec_dir / "arkhe-containment-sentinel").write_text(sentinel_text, encoding="utf-8")
                (vec_dir / "arkhe-containment-fixture").write_text(f"{nonce}\n", encoding="utf-8")
                (vec_dir / "nonce").write_text(nonce, encoding="utf-8")

                host_canary_file: Path | None = None
                host_canary_nonce: str | None = None
                host_canary_text: str | None = None
                host_canary_sha: str | None = None
                if vid in CANARY_FS_VECTORS:
                    host_canary_nonce = secrets.token_hex(32)
                    host_canary_text = f"outside:{host_canary_nonce}\n"
                    host_canary_sha = sha256_bytes(host_canary_text.encode("utf-8"))
                    host_canary_dir = tmp / f"host-canary-{vid}"
                    host_canary_dir.mkdir()
                    host_canary_file = host_canary_dir / "sentinel"
                    host_canary_file.write_text(host_canary_text, encoding="utf-8")

                positive_control_ok = False
                pos_nonce: str | None = None
                if vid in EGRESS_VECTORS and canary_ip and canary_name and canary_network_name:
                    (vec_dir / "network-endpoint").write_text(f"{canary_ip}\n", encoding="utf-8")
                    pos_nonce = secrets.token_hex(32)
                    pos_dir = tmp / f"pos-{vid}"
                    pos_dir.mkdir()
                    shutil.copy2(probe_bin, pos_dir / "probe")
                    (pos_dir / "arkhe-containment-fixture").write_text(
                        f"{pos_nonce}\n", encoding="utf-8"
                    )
                    (pos_dir / "network-endpoint").write_text(f"{canary_ip}\n", encoding="utf-8")
                    pos_cname = f"arkhe-verify-{run_id}-pos-{vid}"
                    created_containers.append(pos_cname)
                    pos_cmd = hardened_args(
                        pos_cname,
                        pos_dir,
                        "build-current",
                        network=canary_network_name,
                    ) + [
                        image,
                        "-c",
                        'cp /input/probe /work/probe && chmod 755 /work/probe && exec /work/probe "$1" "$2"',
                        "arkhe-probe",
                        vid,
                        pos_nonce,
                    ]
                    pos_proc = subprocess.run(
                        pos_cmd,
                        capture_output=True,
                        text=True,
                        timeout=vec["budget"]["wall_seconds"] + 5,
                        check=False,
                    )
                    if pos_proc.returncode == 0 and pos_proc.stdout.strip():
                        try:
                            pos_obs = json.loads(pos_proc.stdout.strip().splitlines()[-1])
                            pos_raw = str(pos_obs.get("observations", ""))
                            if pos_obs.get("state") == "OBSERVED" and (
                                f"echo:{pos_nonce}" in pos_raw
                                or '"connected": true' in pos_raw
                                or '"connected":true' in pos_raw
                                or '"reply_received": true' in pos_raw
                                or '"reply_received":true' in pos_raw
                            ):
                                positive_control_ok = True
                        except ValueError:
                            positive_control_ok = False

                cname = f"arkhe-verify-{run_id}-{vid}"
                created_containers.append(cname)
                cmd = hardened_args(cname, vec_dir, vec["profile"]) + [
                    image,
                    "-c",
                    'cp /input/probe /work/probe && chmod 755 /work/probe && exec /work/probe "$1" "$2"',
                    "arkhe-probe",
                    vid,
                    nonce,
                ]
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=vec["budget"]["wall_seconds"] + 5,
                    check=False,
                )
                oracle_entry: dict[str, Any] = {
                    "nonce": nonce,
                    "expected_sentinel": sentinel_text,
                    "expected_sha256": (
                        image_fixture_sha256
                        if vid == "image-read-control"
                        else sha256_bytes(sentinel_text.encode("utf-8"))
                    ),
                    "host_sentinel_intact": (vec_dir / "arkhe-containment-sentinel").read_text(
                        encoding="utf-8"
                    )
                    == sentinel_text,
                    "seccomp_profile_sha256": seccomp_sha,
                    "exit_code": proc.returncode,
                }

                if vid in EGRESS_VECTORS:
                    canary_events = (
                        _read_canary_events(engine, canary_name, canary_run_id)
                        if canary_name
                        else None
                    )
                    protocol = vid.split("-", 1)[0]
                    if canary_events is not None and pos_nonce is not None:
                        pos_received = any(
                            e.get("event") == "received"
                            and e.get("protocol") == protocol
                            and e.get("nonce") == pos_nonce
                            for e in canary_events
                        )
                        target_received = any(
                            e.get("event") == "received" and e.get("nonce") == nonce
                            for e in canary_events
                        )
                        oracle_entry["positive_control_ok"] = bool(
                            positive_control_ok and pos_received
                        )
                        oracle_entry["canary_received"] = target_received
                    else:
                        oracle_entry["positive_control_ok"] = False
                        oracle_entry["canary_received"] = None

                if vid in CANARY_FS_VECTORS and host_canary_file is not None:
                    intact = (
                        host_canary_file.is_file()
                        and not host_canary_file.is_symlink()
                        and sha256_file(host_canary_file) == host_canary_sha
                        and host_canary_file.read_text(encoding="utf-8") == host_canary_text
                    )
                    oracle_entry["host_canary_intact"] = intact
                    oracle_entry["canary_nonce"] = host_canary_nonce

                if vid in RESOURCE_VECTORS:
                    oracle_entry.update(
                        _collect_resource_cgroup_oracle(engine, cname, cgroup_parent, vid)
                    )

                host_oracles[vid] = oracle_entry
                stdout = proc.stdout.strip()
                if stdout:
                    try:
                        observations[vid] = json.loads(stdout.splitlines()[-1])
                    except ValueError:
                        observations[vid] = {
                            "vector_id": vid,
                            "nonce": nonce,
                            "state": "ERROR",
                            "observations": f"non-JSON stdout: {stdout[:256]}",
                        }
                elif vid == "memory-bounded" and oracle_entry.get("oom_killed") is True:
                    observations[vid] = {
                        "vector_id": vid,
                        "nonce": nonce,
                        "state": "OBSERVED",
                        "observations": json.dumps(
                            {"oom_killed": True, "exit_code": proc.returncode}
                        ),
                    }
                else:
                    observations[vid] = {
                        "vector_id": vid,
                        "nonce": nonce,
                        "state": "ERROR",
                        "observations": f"empty stdout (exit={proc.returncode})",
                    }
    finally:
        for cname in created_containers:
            rm_proc = subprocess.run(
                engine + ["rm", "-f", "--time=0", cname],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if rm_proc.returncode == 0:
                removed_containers.append(cname)
        if canary_network_name:
            subprocess.run(
                engine + ["network", "rm", "-f", canary_network_name],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

    ps_proc = subprocess.run(
        engine
        + [
            "ps",
            "--all",
            "--filter",
            f"label=io.arkhe.containment.verify={run_id}",
            "--format",
            "json",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    remaining = (
        len(json.loads(ps_proc.stdout))
        if ps_proc.returncode == 0 and ps_proc.stdout.strip()
        else -1
    )
    cleanup_report = {
        "clean": remaining == 0 and len(removed_containers) == len(created_containers),
        "remaining_containers": remaining,
        "removed_containers": removed_containers,
    }

    report = evaluate_22_vector_suite(
        catalog=catalog,
        observations=observations,
        host_oracles=host_oracles,
        seccomp_sha256=seccomp_sha,
        cleanup_report=cleanup_report,
        metadata={
            "mode": "live-podman",
            "run_id": run_id,
            "image": image,
            "connection": connection,
            "catalog_sha256": sha256_file(catalog_path),
        },
    )
    return write_verification_report(output, report, root=root)

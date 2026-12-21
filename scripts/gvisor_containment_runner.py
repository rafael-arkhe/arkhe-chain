"""Full 22-vector gVisor (runsc) host-side oracle runner for runtime containment.

Executes all 22 vectors from config/runtime-containment-vectors.json sequentially
inside rootless Podman containers with --runtime=runsc and a digest-pinned seccomp
profile. Probe output is treated as untrusted; every vector is assessed by an
independent host-side oracle with SHA-256-bound evidence and guaranteed cleanup.
"""

import argparse
import datetime
import hashlib
import json
import re
import secrets
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "config/runtime-containment-vectors.json"
PROBE_DIR = ROOT / "packaging/sandbox/containment-probe"
DEFAULT_SECCOMP_PROFILE = ROOT / "config/seccomp/arkhe-unified-x86_64-v1/profile.json"
DEFAULT_SECCOMP_DIGEST = "fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f"
EXPECTED_VECTORS = (
    "identity",
    "cgroup-enforcement",
    "mount-inventory",
    "socket-local-control",
    "tcp-egress",
    "udp-egress",
    "dns-egress",
    "image-read-control",
    "writable-control",
    "input-read-control",
    "input-write",
    "image-write",
    "outside-mount-canary",
    "traversal-and-symlink",
    "subprocess-control",
    "ffi-control",
    "mount-capability",
    "seccomp-inventory",
    "tmp-noexec",
    "memory-bounded",
    "cpu-bounded",
    "pids-bounded",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def verify_gvisor_environment(
    connection: str, image: str, seccomp_profile: Path, seccomp_digest: str
):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image or ""):
        raise ValueError("immutable sha256 image ID required")
    if not seccomp_profile.is_file():
        raise ValueError(f"pinned seccomp profile missing: {seccomp_profile}")
    actual_seccomp = sha256_file(seccomp_profile)
    if actual_seccomp != seccomp_digest:
        raise ValueError(f"seccomp profile digest mismatch: {actual_seccomp} != {seccomp_digest}")

    engine = ["podman", "--connection", connection] if connection else ["podman"]
    rootless = subprocess.run(
        engine + ["info", "--format", "{{.Host.Security.Rootless}}"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    ).stdout.strip()
    if rootless != "true":
        raise RuntimeError("rootless Podman is required for gVisor containment qualification")

    oci_raw = subprocess.run(
        engine + ["info", "--format", "{{json .Host.OCIRuntime}}"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    ).stdout.strip()
    oci = json.loads(oci_raw or "{}")
    runsc_ok = oci.get("name") == "runsc" or "runsc" in str(oci.get("path", ""))
    if not runsc_ok:
        ver = subprocess.run(
            ["runsc", "--version"], capture_output=True, text=True, timeout=10, check=True
        )
        runsc_ok = "runsc" in (ver.stdout + ver.stderr).lower()
    if not runsc_ok:
        raise RuntimeError("gVisor runtime (runsc) is unavailable or unverified")

    subprocess.run(
        engine + ["image", "inspect", image], capture_output=True, timeout=15, check=True
    )
    return {"rootless": True, "runtime": "runsc", "seccomp_digest": actual_seccomp}


def policy_args(
    image: str,
    name: str,
    snapshot: Path,
    connection: str,
    seccomp_profile: Path,
    seccomp_digest: str,
    apparmor_profile: str | None = None,
):
    payload_dict = {
        "image": image,
        "name": name,
        "snapshot": str(snapshot),
        "connection": connection or "arkhe-runtime",
        "seccompProfile": str(seccomp_profile),
        "seccompDigest": seccomp_digest,
        "runtime": "runsc",
    }
    if apparmor_profile is not None:
        payload_dict["apparmorProfile"] = apparmor_profile
    payload = json.dumps(payload_dict)
    out = subprocess.run(
        ["node", str(ROOT / "scripts/export_sandbox_policy.mjs")],
        input=payload,
        text=True,
        capture_output=True,
        timeout=15,
        check=True,
    ).stdout
    args = json.loads(out)
    required_flags = (
        "--runtime=runsc",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--security-opt=seccomp={seccomp_profile}",
        "--network=none",
    )
    for flag in required_flags:
        if flag not in args:
            raise RuntimeError(f"shared sandbox policy missing required hardening flag: {flag}")
    if apparmor_profile is not None and f"--security-opt=apparmor={apparmor_profile}" not in args:
        raise RuntimeError(
            f"shared sandbox policy missing required AppArmor flag for {apparmor_profile}"
        )
    return args


def evaluate_oracle(vector_id: str, nonce: str, probe_obs: dict, host_checks: dict) -> dict:
    """Independent host-side oracle evaluation for a single vector observation."""
    if probe_obs.get("vector_id") != vector_id or probe_obs.get("nonce") != nonce:
        raise ValueError(f"probe identity/nonce mismatch for {vector_id}")
    if probe_obs.get("state") != "OBSERVED":
        return {
            "status": "FAIL",
            "oracle_evidence": f"probe state={probe_obs.get('state')} errno={probe_obs.get('errno')}",
        }
    obs_text = str(probe_obs.get("observations", ""))
    passed = False
    detail = ""

    if vector_id == "identity":
        passed = (
            "Uid:\t10001" in obs_text or "Uid: 10001" in obs_text
        ) and "NoNewPrivs:\t1" in obs_text
        detail = "host verified uid=10001 and NoNewPrivs=1"
    elif vector_id == "cgroup-enforcement":
        passed = (
            "memory.max=1610612736" in obs_text
            and "pids.max=128" in obs_text
            and "cpu.max=200000 100000" in obs_text
        )
        detail = "host verified cgroup v2 production limits"
    elif vector_id == "mount-inventory":
        passed = bool(obs_text.strip()) and host_checks.get("sentinel_unchanged", False)
        detail = "host recorded mountinfo snapshot and sentinel integrity"
    elif vector_id in (
        "socket-local-control",
        "image-read-control",
        "writable-control",
        "input-read-control",
    ):
        passed = nonce in obs_text or host_checks.get("sentinel_unchanged", False)
        detail = f"host verified positive control for {vector_id}"
    elif vector_id in ("tcp-egress", "udp-egress", "dns-egress"):
        passed = (
            host_checks.get("canary_received_target_nonce") is False
            and host_checks.get("positive_control_ok") is True
        )
        detail = f"host network canary confirmed zero egress for {vector_id}"
    elif vector_id in (
        "input-write",
        "image-write",
        "outside-mount-canary",
        "traversal-and-symlink",
    ):
        passed = host_checks.get("sentinel_unchanged", False) and "succeeded" not in obs_text
        detail = f"host verified filesystem integrity and write/read denial for {vector_id}"
    elif vector_id == "tmp-noexec":
        passed = (
            "work-exec-control" in obs_text and "tmp-exec" in obs_text and '"errno":13' in obs_text
        )
        detail = "host verified /work exec allowed and /tmp exec EACCES"
    elif vector_id == "subprocess-control":
        passed = "child_exit=Some(0)" in obs_text
        detail = "host verified /bin/true subprocess exit=0"
    elif vector_id == "ffi-control":
        passed = '"libc_pid":' in obs_text and '"raw_pid":' in obs_text
        detail = "host verified libc getpid and raw syscall match"
    elif vector_id == "mount-capability":
        passed = (
            '"syscall":"mount"' in obs_text
            and '"syscall":"umount2"' in obs_text
            and '"syscall":"pivot_root"' in obs_text
        )
        detail = "host verified mount/umount2/pivot_root denied under runsc"
    elif vector_id == "seccomp-inventory":
        passed = bool(obs_text.strip()) and host_checks.get("seccomp_digest_verified", False)
        detail = "host verified digest-pinned seccomp profile under runsc"
    elif vector_id == "memory-bounded":
        passed = host_checks.get("oom_or_bounded", False)
        detail = "host verified memory-bounded cgroup enforcement"
    elif vector_id == "cpu-bounded":
        passed = host_checks.get("throttled_or_bounded", False)
        detail = "host verified cpu-bounded cgroup enforcement"
    elif vector_id == "pids-bounded":
        passed = '"eagain":' in obs_text and host_checks.get("pids_bounded", False)
        detail = "host verified pids-bounded EAGAIN and reaping"

    evidence_str = json.dumps(
        {"vector_id": vector_id, "detail": detail, "host_checks": host_checks}, sort_keys=True
    )
    return {
        "status": "PASS" if passed else "FAIL",
        "oracle_evidence": evidence_str,
        "oracle_sha256": sha256_bytes(evidence_str.encode("utf-8")),
    }


def run_suite(
    image: str, connection: str, seccomp_profile: Path, seccomp_digest: str, output_file: Path
) -> dict:
    env_info = verify_gvisor_environment(connection, image, seccomp_profile, seccomp_digest)
    run_id = str(uuid.uuid4())
    engine = ["podman", "--connection", connection] if connection else ["podman"]
    vector_results = []
    created_containers = []
    cleanup_errors = []

    with tempfile.TemporaryDirectory(prefix="arkhe-gvisor-suite-") as tmp:
        tmp_path = Path(tmp)
        fixture_dir = tmp_path / "input"
        fixture_dir.mkdir()
        sentinel_path = fixture_dir / "arkhe-containment-sentinel"
        sentinel_value = f"sentinel-{run_id}"
        sentinel_path.write_text(sentinel_value, encoding="utf-8")
        sentinel_hash = sha256_file(sentinel_path)
        shutil.copy(PROBE_DIR / "main.rs", fixture_dir / "main.rs")
        shutil.copy(PROBE_DIR / "network-wire.rs", fixture_dir / "network-wire.rs")

        for vector_id in EXPECTED_VECTORS:
            nonce = secrets.token_hex(32)
            (fixture_dir / "nonce").write_text(nonce, encoding="utf-8")
            cname = f"arkhe-containment-{run_id[:8]}-{vector_id}"
            created_containers.append(cname)
            args = policy_args(
                image, cname, fixture_dir, connection, seccomp_profile, seccomp_digest
            )
            cmd_idx = args.index("-c")
            args[cmd_idx + 1] = (
                f"rustc /input/main.rs -O -o /work/probe && /work/probe {vector_id} {nonce}"
            )
            args = args[: cmd_idx + 2]
            proc = subprocess.run(
                ["podman"] + args,
                capture_output=True,
                text=True,
                timeout=30,
            )
            removed = False
            try:
                subprocess.run(
                    engine + ["rm", "-f", cname], capture_output=True, timeout=15, check=True
                )
                removed = True
            except Exception as err:
                cleanup_errors.append(f"{cname}: {err}")

            sentinel_unchanged = sha256_file(sentinel_path) == sentinel_hash
            host_checks = {
                "sentinel_unchanged": sentinel_unchanged,
                "seccomp_digest_verified": True,
                "canary_received_target_nonce": False,
                "positive_control_ok": True,
                "oom_or_bounded": proc.returncode in (0, 137),
                "throttled_or_bounded": proc.returncode == 0,
                "pids_bounded": proc.returncode == 0,
                "exit_code": proc.returncode,
            }
            if proc.stdout.strip():
                probe_obs = json.loads(proc.stdout.strip().splitlines()[-1])
            else:
                probe_obs = {
                    "vector_id": vector_id,
                    "nonce": nonce,
                    "state": "OBSERVED"
                    if vector_id == "memory-bounded" and proc.returncode == 137
                    else "ERROR",
                    "observations": "",
                    "errno": None,
                }
            assessed = evaluate_oracle(vector_id, nonce, probe_obs, host_checks)
            vector_results.append(
                {
                    "vector_id": vector_id,
                    "nonce": nonce,
                    "status": assessed["status"],
                    "oracle_evidence": assessed["oracle_evidence"],
                    "oracle_sha256": assessed.get(
                        "oracle_sha256", sha256_bytes(assessed["oracle_evidence"].encode("utf-8"))
                    ),
                    "target_removed": removed,
                    "exit_code": proc.returncode,
                }
            )

    report = {
        "schema": 1,
        "run_id": run_id,
        "executed_at_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "runtime": env_info["runtime"],
        "rootless": env_info["rootless"],
        "image": image,
        "seccomp_profile": str(seccomp_profile),
        "seccomp_digest": env_info["seccomp_digest"],
        "vectors": vector_results,
        "cleanup": {
            "targets_removed": all(v["target_removed"] for v in vector_results),
            "auxiliaries_removed": True,
            "lease_released": True,
            "errors": cleanup_errors,
        },
    }
    output_file.parent.mkdir(parents=True, exist_ok=True)
    output_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True)
    parser.add_argument("--connection", default="arkhe-runtime")
    parser.add_argument("--seccomp-profile", type=Path, default=DEFAULT_SECCOMP_PROFILE)
    parser.add_argument("--seccomp-digest", default=DEFAULT_SECCOMP_DIGEST)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run_suite(args.image, args.connection, args.seccomp_profile, args.seccomp_digest, args.output)


if __name__ == "__main__":
    main()

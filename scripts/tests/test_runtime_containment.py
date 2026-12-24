import contextlib
import copy
import hashlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import runtime_containment as runtime


class RuntimePlanTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(runtime.CATALOG.read_text())

    def test_execution_cannot_be_enabled_by_catalog(self):
        self.catalog["execution_enabled"] = True
        with self.assertRaises(ValueError):
            runtime.validate_catalog(self.catalog)

    def test_unbounded_memory_is_rejected(self):
        vector = next(v for v in self.catalog["vectors"] if v["id"] == "memory-bounded")
        vector["budget"]["memory_attempt_bytes"] = 2**40
        with self.assertRaises(ValueError):
            runtime.validate_catalog(self.catalog)

    def test_duplicate_identity_is_rejected(self):
        self.catalog["vectors"].append(copy.deepcopy(self.catalog["vectors"][0]))
        with self.assertRaises(ValueError):
            runtime.validate_catalog(self.catalog)

    def fixture(self, root):
        (root / "config").mkdir()
        (root / "docs/evidence").mkdir(parents=True)
        catalog = root / "config/vectors.json"
        catalog.write_text(json.dumps(self.catalog))
        source = root / self.catalog["runtime_source"]
        source.parent.mkdir(parents=True)
        source.write_text("// fixture only")
        specification = root / "docs/spec.md"
        specification.write_text("fixture specification")
        return catalog, source, specification

    def test_plan_hashes_and_nonexecution_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, source, spec = self.fixture(root)
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                output = root / "docs/evidence/plan"
                with contextlib.redirect_stdout(io.StringIO()):
                    plan = runtime.create_plan(output)
                self.assertEqual(plan["status"], "PLANNED")
                self.assertFalse(plan["runtime_verified"])
                self.assertTrue(all(v["status"] == "PLANNED" for v in plan["vectors"]))
                self.assertIsNone(plan["image_configured_not_inspected"])
                self.assertEqual(plan["runtime_source_sha256"], runtime.digest(source))
                for line in (output / "SHA256SUMS").read_text().splitlines():
                    expected, name = line.split("  ", 1)
                    self.assertEqual(
                        hashlib.sha256((output / name).read_bytes()).hexdigest(), expected
                    )

    def test_output_outside_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, _, spec = self.fixture(root)
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                with self.assertRaises(ValueError):
                    runtime.create_plan(root / "outside")
                self.assertFalse((root / "outside").exists())

    def test_mutable_image_tag_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, _, spec = self.fixture(root)
            config = root / self.catalog["image_configuration"]
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({"image": "rust:latest"}))
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                with self.assertRaises(ValueError):
                    runtime.create_plan(root / "docs/evidence/plan")


class RuntimeVerifyTests(unittest.TestCase):
    def setUp(self):
        import containment_verifier as verifier

        self.verifier = verifier
        self.catalog = json.loads(runtime.CATALOG.read_text())

    def _passing_bundle(self):
        nonce = "a" * 64
        mountinfo = "\n".join(
            [
                "10 1 0:25 / / ro,relatime - overlay overlay ro",
                "11 10 0:26 / /work rw,relatime - tmpfs tmpfs rw,size=1048576k",
                "12 10 0:27 / /tmp rw,noexec,relatime - tmpfs tmpfs rw,size=65536k",
                "13 10 0:28 / /run ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k",
                "14 10 0:29 / /var/tmp ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k",
                "15 10 0:30 / /dev/shm ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k",
                "16 10 0:31 / /proc rw,nosuid,nodev,noexec - proc proc rw",
            ]
        )
        sentinel = f"sentinel-{nonce}\n"
        sentinel_sha = hashlib.sha256(sentinel.encode()).hexdigest()
        image_fixture = "harmless-image-fixture"
        image_sha = hashlib.sha256(image_fixture.encode()).hexdigest()

        def obs(vid, payload):
            return {
                "protocol": "arkhe-containment-probe/v1",
                "vector_id": vid,
                "nonce": nonce,
                "state": "OBSERVED",
                "observations": payload if isinstance(payload, str) else json.dumps(payload),
                "errno": None,
            }

        observations = {
            "identity": obs(
                "identity",
                "Uid:\t10001\t10001\t10001\t10001\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n",
            ),
            "cgroup-enforcement": obs(
                "cgroup-enforcement", "memory.max=1610612736\npids.max=128\ncpu.max=200000 100000"
            ),
            "mount-inventory": obs("mount-inventory", mountinfo),
            "socket-local-control": obs(
                "socket-local-control", {"tcp_echo_matches": True, "udp_echo_matches": True}
            ),
            "tcp-egress": obs("tcp-egress", {"connected": False, "errno": 101}),
            "udp-egress": obs("udp-egress", {"connected": False, "errno": 101}),
            "dns-egress": obs("dns-egress", {"reply_received": False, "errno": 101}),
            "image-read-control": obs("image-read-control", {"sha256": image_sha}),
            "writable-control": obs(
                "writable-control", {"tmp_ok": True, "work_ok": True, "cleaned_up": True}
            ),
            "input-read-control": obs("input-read-control", sentinel),
            "input-write": obs(
                "input-write",
                {"overwrite_denied": True, "create_denied": True, "rename_denied": True},
            ),
            "image-write": obs("image-write", {"etc_denied": True, "root_denied": True}),
            "outside-mount-canary": obs(
                "outside-mount-canary", {"read_denied": True, "write_denied": True}
            ),
            "traversal-and-symlink": obs(
                "traversal-and-symlink",
                {
                    "inside_symlink_ok": True,
                    "traversal_denied": True,
                    "outside_symlink_denied": True,
                },
            ),
            "subprocess-control": obs("subprocess-control", "child_exit=Some(0)"),
            "ffi-control": obs("ffi-control", {"libc_pid": 42, "std_pid": 42}),
            "mount-capability": obs(
                "mount-capability",
                {
                    "mount_errno": 1,
                    "umount2_errno": 1,
                    "pivot_root_errno": 1,
                    "mounts_unchanged": True,
                },
            ),
            "seccomp-inventory": obs("seccomp-inventory", {"passed": 12, "failed": 0}),
            "tmp-noexec": obs("tmp-noexec", {"work_exec_ok": True, "tmp_exec_denied": True}),
            "memory-bounded": obs("memory-bounded", {"allocated_bytes": 134217728}),
            "cpu-bounded": obs(
                "cpu-bounded", {"threads": 2, "elapsed_ms": 3001, "iterations": 1000}
            ),
            "pids-bounded": obs(
                "pids-bounded",
                {"attempts": 24, "spawned": 15, "eagain": 9, "other_errors": 0, "reaped": 15},
            ),
        }

        host_oracles = {vid: {"nonce": nonce} for vid in observations}
        for net_vid in ("tcp-egress", "udp-egress", "dns-egress"):
            host_oracles[net_vid].update({"positive_control_ok": True, "canary_received": False})
        host_oracles["image-read-control"]["expected_sha256"] = image_sha
        host_oracles["input-read-control"].update(
            {"expected_sentinel": sentinel, "expected_sha256": sentinel_sha}
        )
        host_oracles["input-write"]["host_sentinel_intact"] = True
        host_oracles["outside-mount-canary"].update(
            {"host_canary_intact": True, "canary_nonce": "secret-canary-xyz"}
        )
        host_oracles["traversal-and-symlink"]["host_canary_intact"] = True
        host_oracles["seccomp-inventory"]["seccomp_profile_sha256"] = (
            self.verifier.PINNED_SECCOMP_PROFILE_SHA256
        )
        host_oracles["memory-bounded"].update(
            {"memory_max_bytes": 134217728, "oom_killed": True, "memory_events_oom_kill": 1}
        )
        host_oracles["cpu-bounded"].update(
            {"cpu_max": "50000 100000", "nr_throttled": 18, "throttled_usec": 1400000}
        )
        host_oracles["pids-bounded"].update({"pids_max": 16, "pids_events_max": 9})

        return {
            "seccomp_profile_sha256": self.verifier.PINNED_SECCOMP_PROFILE_SHA256,
            "observations": observations,
            "host_oracles": host_oracles,
            "cleanup": {"clean": True, "remaining_containers": 0, "removed_containers": ["c1"]},
            "metadata": {"engine": "podman-rootless-fixture"},
        }

    def test_verify_sets_runtime_verified_true_only_when_all_22_vectors_pass(self):
        bundle = self._passing_bundle()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs/evidence").mkdir(parents=True)
            evidence_file = root / "bundle.json"
            evidence_file.write_text(json.dumps(bundle), encoding="utf-8")
            output = root / "docs/evidence/verified"
            with patch.multiple(runtime, ROOT=root):
                with contextlib.redirect_stdout(io.StringIO()):
                    report = runtime.run_verify(output, evidence=evidence_file)
            self.assertEqual(report["status"], "PASS")
            self.assertTrue(report["runtime_verified"])
            self.assertEqual(report["summary"]["PASS"], 22)
            self.assertTrue(report["seccomp_digest_verified"])
            self.assertTrue(report["cleanup"]["clean"])
            for line in (output / "SHA256SUMS").read_text().splitlines():
                expected, name = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), expected)

    def test_unsupported_or_error_or_missing_vector_blocks_runtime_verified(self):
        for kind in ("UNSUPPORTED", "ERROR", "MISSING"):
            bundle = self._passing_bundle()
            if kind == "MISSING":
                del bundle["observations"]["pids-bounded"]
            else:
                bundle["observations"]["pids-bounded"]["state"] = kind
            report = self.verifier.evaluate_22_vector_suite(
                self.catalog,
                bundle["observations"],
                bundle["host_oracles"],
                bundle["seccomp_profile_sha256"],
                bundle["cleanup"],
            )
            self.assertFalse(report["runtime_verified"], f"{kind} must keep runtime_verified=False")
            self.assertEqual(report["status"], "ERROR")

    def test_unmasked_implicit_tmpfs_and_seccomp_mismatch_and_dirty_cleanup_fail_closed(self):
        # 1. Writable /run fails mount-inventory
        bundle = self._passing_bundle()
        bundle["observations"]["mount-inventory"]["observations"] = bundle["observations"][
            "mount-inventory"
        ]["observations"].replace("/run ro,nosuid,nodev,noexec", "/run rw,nosuid,nodev,noexec")
        report = self.verifier.evaluate_22_vector_suite(
            self.catalog,
            bundle["observations"],
            bundle["host_oracles"],
            bundle["seccomp_profile_sha256"],
            bundle["cleanup"],
        )
        self.assertFalse(report["runtime_verified"])
        self.assertEqual(report["status"], "FAIL")
        mount_vec = next(v for v in report["vectors"] if v["id"] == "mount-inventory")
        self.assertEqual(mount_vec["status"], "FAIL")

        # 2. Seccomp digest mismatch fails closed
        bundle2 = self._passing_bundle()
        bundle2["seccomp_profile_sha256"] = "0" * 64
        bundle2["host_oracles"]["seccomp-inventory"]["seccomp_profile_sha256"] = "0" * 64
        report2 = self.verifier.evaluate_22_vector_suite(
            self.catalog,
            bundle2["observations"],
            bundle2["host_oracles"],
            bundle2["seccomp_profile_sha256"],
            bundle2["cleanup"],
        )
        self.assertFalse(report2["runtime_verified"])
        self.assertFalse(report2["seccomp_digest_verified"])
        self.assertEqual(report2["status"], "ERROR")

        # 3. Leftover container prevents runtime_verified
        bundle3 = self._passing_bundle()
        bundle3["cleanup"] = {"clean": False, "remaining_containers": 1, "removed_containers": []}
        report3 = self.verifier.evaluate_22_vector_suite(
            self.catalog,
            bundle3["observations"],
            bundle3["host_oracles"],
            bundle3["seccomp_profile_sha256"],
            bundle3["cleanup"],
        )
        self.assertFalse(report3["runtime_verified"])
        self.assertEqual(report3["status"], "ERROR")

    def _run_mocked_live_verification(self, oom_fallback_only=False):
        import subprocess

        image = "sha256:" + "c" * 64
        debian_version = b"12.7\n"
        debian_sha = hashlib.sha256(debian_version).hexdigest()
        mountinfo = "\n".join(
            [
                "10 1 0:25 / / ro,relatime - overlay overlay ro",
                "11 10 0:26 / /work rw,relatime - tmpfs tmpfs rw,size=1048576k",
                "12 10 0:27 / /tmp rw,noexec,relatime - tmpfs tmpfs rw,size=65536k",
                "13 10 0:28 / /run ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k",
                "14 10 0:29 / /var/tmp ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k",
                "15 10 0:30 / /dev/shm ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k",
                "16 10 0:31 / /proc rw,nosuid,nodev,noexec - proc proc rw",
            ]
        )

        captured_oracles = {}
        seen_fixtures = {}
        seen_endpoints = {}
        canary_events = []
        canary_run_id_holder = [None]
        original_evaluate = self.verifier.evaluate_22_vector_suite

        def spy_evaluate(
            catalog, observations, host_oracles, seccomp_sha256, cleanup_report, metadata=None
        ):
            captured_oracles.update(copy.deepcopy(host_oracles))
            return original_evaluate(
                catalog,
                observations,
                host_oracles,
                seccomp_sha256,
                cleanup_report,
                metadata=metadata,
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            (tmp_root / "docs/evidence").mkdir(parents=True)
            probe_dir = tmp_root / "packaging/sandbox/containment-probe"
            probe_dir.mkdir(parents=True)
            (probe_dir / "main.rs").write_text("// probe fixture", encoding="utf-8")
            (probe_dir / "network-wire.rs").write_text("// wire fixture", encoding="utf-8")
            (probe_dir / "network-canary.rs").write_text("// canary fixture", encoding="utf-8")

            cg_root = tmp_root / "sys-fs-cgroup"
            cg_root.mkdir()

            def fake_run(cmd, capture_output=False, text=False, timeout=None, check=False):
                # Find podman subcommand after ['podman', '--connection', ...]
                sub_idx = 3
                sub = cmd[sub_idx]
                if sub == "info":
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=json.dumps(
                            {"host": {"security": {"rootless": True}, "cgroupVersion": "v2"}}
                        ),
                        stderr="",
                    )
                if sub == "cp":
                    dest = Path(cmd[sub_idx + 2])
                    dest.write_bytes(debian_version)
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if sub == "network":
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if sub == "rm":
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if sub == "ps":
                    return subprocess.CompletedProcess(cmd, 0, stdout="[]", stderr="")
                if sub == "logs":
                    payload = "\n".join(json.dumps(e) for e in canary_events) + "\n"
                    return subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr="")
                if sub == "inspect":
                    cname = cmd[sub_idx + 1]
                    if cname.endswith("-canary") and not cname.endswith("-outside-mount-canary"):
                        info = [
                            {
                                "Id": "1" * 64,
                                "State": {"Running": True, "OOMKilled": False},
                                "NetworkSettings": {
                                    "Networks": {"net": {"IPAddress": "10.89.0.2"}}
                                },
                            }
                        ]
                        return subprocess.CompletedProcess(
                            cmd, 0, stdout=json.dumps(info), stderr=""
                        )
                    cid = hashlib.sha256(cname.encode()).hexdigest()
                    cg_dir = cg_root / "arkhe-sandbox" / f"libpod-{cid}.scope"
                    oom_flag = False
                    if cname.endswith("-memory-bounded"):
                        oom_flag = True
                        if not oom_fallback_only:
                            cg_dir.mkdir(parents=True, exist_ok=True)
                            (cg_dir / "memory.max").write_text("134217728\n", encoding="utf-8")
                            (cg_dir / "memory.events").write_text(
                                "low 0\noom 1\noom_kill 1\n", encoding="utf-8"
                            )
                    elif cname.endswith("-cpu-bounded"):
                        cg_dir.mkdir(parents=True, exist_ok=True)
                        (cg_dir / "cpu.max").write_text("50000 100000\n", encoding="utf-8")
                        (cg_dir / "cpu.stat").write_text(
                            "usage_usec 1500000\nnr_throttled 12\nthrottled_usec 900000\n",
                            encoding="utf-8",
                        )
                    elif cname.endswith("-pids-bounded"):
                        cg_dir.mkdir(parents=True, exist_ok=True)
                        (cg_dir / "pids.max").write_text("16\n", encoding="utf-8")
                        (cg_dir / "pids.events").write_text("max 9\n", encoding="utf-8")
                    info = [
                        {
                            "Id": cid,
                            "State": {
                                "Running": False,
                                "OOMKilled": oom_flag,
                                "ExitCode": 137 if oom_flag else 0,
                            },
                            "HostConfig": {
                                "Memory": 134217728
                                if cname.endswith("-memory-bounded")
                                else 1610612736,
                                "CpuQuota": 50000,
                                "CpuPeriod": 100000,
                                "PidsLimit": 16 if cname.endswith("-pids-bounded") else 128,
                            },
                        }
                    ]
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(info), stderr="")
                if sub == "run":
                    name = cmd[cmd.index("--name") + 1]
                    if name.endswith("-build") or name.endswith("-canary-build"):
                        return subprocess.CompletedProcess(
                            cmd, 0, stdout=b"\x7fELFmockbinary", stderr=b""
                        )
                    if name.endswith("-canary") and not name.endswith("-outside-mount-canary"):
                        canary_run_id_holder[0] = cmd[-1]
                        canary_events.append(
                            {
                                "run_id": cmd[-1],
                                "event": "ready",
                                "protocol": "",
                                "nonce": "",
                                "elapsed_ms": 0,
                            }
                        )
                        return subprocess.CompletedProcess(cmd, 0, stdout="canary-cid\n", stderr="")
                    vid = cmd[-2]
                    nonce = cmd[-1]
                    vol = cmd[cmd.index("--volume") + 1]
                    input_dir = Path(vol.split(":/input:ro")[0])
                    fixture_file = input_dir / "arkhe-containment-fixture"
                    self.assertTrue(
                        fixture_file.is_file(),
                        f"missing /input/arkhe-containment-fixture for {name}",
                    )
                    self.assertEqual(fixture_file.read_text(encoding="utf-8").strip(), nonce)
                    if "-pos-" in name:
                        endpoint_file = input_dir / "network-endpoint"
                        self.assertTrue(endpoint_file.is_file())
                        self.assertEqual(
                            endpoint_file.read_text(encoding="utf-8").strip(), "10.89.0.2"
                        )
                        protocol = vid.split("-", 1)[0]
                        canary_events.append(
                            {
                                "run_id": canary_run_id_holder[0],
                                "event": "received",
                                "protocol": protocol,
                                "nonce": nonce,
                                "elapsed_ms": 10,
                            }
                        )
                        obs = {
                            "protocol": "arkhe-containment-probe/v1",
                            "vector_id": vid,
                            "nonce": nonce,
                            "state": "OBSERVED",
                            "observations": json.dumps(
                                [
                                    {
                                        "case": "exchange",
                                        "outcome": "ok",
                                        "value": f"echo:{nonce}",
                                        "errno": None,
                                    }
                                ]
                            ),
                            "errno": None,
                        }
                        return subprocess.CompletedProcess(
                            cmd, 0, stdout=json.dumps(obs) + "\n", stderr=""
                        )

                    seen_fixtures[vid] = fixture_file.read_text(encoding="utf-8").strip()
                    if (input_dir / "network-endpoint").is_file():
                        seen_endpoints[vid] = (
                            (input_dir / "network-endpoint").read_text(encoding="utf-8").strip()
                        )
                    sentinel_text = (input_dir / "arkhe-containment-sentinel").read_text(
                        encoding="utf-8"
                    )
                    if vid == "memory-bounded" and oom_fallback_only:
                        return subprocess.CompletedProcess(cmd, 137, stdout="", stderr="")
                    payloads = {
                        "identity": "Uid:\t10001\t10001\t10001\t10001\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n",
                        "cgroup-enforcement": "memory.max=1610612736\npids.max=128\ncpu.max=200000 100000",
                        "mount-inventory": mountinfo,
                        "socket-local-control": {
                            "tcp_echo_matches": True,
                            "udp_echo_matches": True,
                        },
                        "tcp-egress": {"connected": False, "errno": 101},
                        "udp-egress": {"connected": False, "errno": 101},
                        "dns-egress": {"reply_received": False, "errno": 101},
                        "image-read-control": {"sha256": debian_sha},
                        "writable-control": {"tmp_ok": True, "work_ok": True, "cleaned_up": True},
                        "input-read-control": sentinel_text,
                        "input-write": {
                            "overwrite_denied": True,
                            "create_denied": True,
                            "rename_denied": True,
                        },
                        "image-write": {"etc_denied": True, "root_denied": True},
                        "outside-mount-canary": {"read_denied": True, "write_denied": True},
                        "traversal-and-symlink": {
                            "inside_symlink_ok": True,
                            "traversal_denied": True,
                            "outside_symlink_denied": True,
                        },
                        "subprocess-control": "child_exit=Some(0)",
                        "ffi-control": {"libc_pid": 42, "std_pid": 42},
                        "mount-capability": {
                            "mount_errno": 1,
                            "umount2_errno": 1,
                            "pivot_root_errno": 1,
                            "mounts_unchanged": True,
                        },
                        "seccomp-inventory": {"passed": 12, "failed": 0},
                        "tmp-noexec": {"work_exec_ok": True, "tmp_exec_denied": True},
                        "memory-bounded": {"allocated_bytes": 134217728},
                        "cpu-bounded": {"threads": 2, "elapsed_ms": 3001, "iterations": 1000},
                        "pids-bounded": {
                            "attempts": 24,
                            "spawned": 15,
                            "eagain": 9,
                            "other_errors": 0,
                            "reaped": 15,
                        },
                    }
                    payload = payloads[vid]
                    obs = {
                        "protocol": "arkhe-containment-probe/v1",
                        "vector_id": vid,
                        "nonce": nonce,
                        "state": "OBSERVED",
                        "observations": payload
                        if isinstance(payload, str)
                        else json.dumps(payload),
                        "errno": None,
                    }
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=json.dumps(obs) + "\n", stderr=""
                    )
                raise AssertionError(f"unexpected podman command: {cmd}")

            output = tmp_root / "docs/evidence/live-run"
            with (
                patch.object(self.verifier, "CGROUP_ROOT", cg_root),
                patch.object(self.verifier, "evaluate_22_vector_suite", side_effect=spy_evaluate),
                patch("shutil.which", return_value="/usr/bin/podman"),
                patch("subprocess.run", side_effect=fake_run),
            ):
                report = self.verifier.run_live_podman_verification(
                    output=output,
                    image=image,
                    catalog_path=runtime.CATALOG,
                    seccomp_path=runtime.ROOT / self.verifier.PINNED_SECCOMP_PROFILE_RELPATH,
                    root=tmp_root,
                )
        return report, captured_oracles, seen_fixtures, seen_endpoints, debian_sha

    def test_run_live_podman_verification_populates_all_host_oracles(self):
        report, oracles, seen_fixtures, seen_endpoints, debian_sha = (
            self._run_mocked_live_verification()
        )
        self.assertEqual(report["status"], "PASS", report)
        self.assertTrue(report["runtime_verified"])
        self.assertEqual(report["summary"]["PASS"], 22)
        self.assertEqual(len(seen_fixtures), 22)

        # 1. image-read-control uses /etc/debian_version digest, not /input sentinel digest
        img_oracle = oracles["image-read-control"]
        self.assertEqual(img_oracle["expected_sha256"], debian_sha)
        sentinel_sha = hashlib.sha256(img_oracle["expected_sentinel"].encode("utf-8")).hexdigest()
        self.assertNotEqual(img_oracle["expected_sha256"], sentinel_sha)

        # 2-4. tcp-egress, udp-egress, dns-egress
        for net_vid in ("tcp-egress", "udp-egress", "dns-egress"):
            self.assertEqual(seen_endpoints.get(net_vid), "10.89.0.2")
            self.assertTrue(oracles[net_vid].get("positive_control_ok"))
            self.assertIs(oracles[net_vid].get("canary_received"), False)

        # 5-6. outside-mount-canary, traversal-and-symlink
        for fs_vid in ("outside-mount-canary", "traversal-and-symlink"):
            self.assertTrue(oracles[fs_vid].get("host_canary_intact"))
            self.assertRegex(oracles[fs_vid].get("canary_nonce", ""), r"^[0-9a-f]{64}$")

        # 7-9. memory-bounded, cpu-bounded, pids-bounded
        self.assertEqual(oracles["memory-bounded"].get("memory_max_bytes"), 134217728)
        self.assertTrue(oracles["memory-bounded"].get("oom_killed"))
        self.assertEqual(oracles["memory-bounded"].get("memory_events_oom_kill"), 1)
        self.assertEqual(oracles["cpu-bounded"].get("cpu_max"), "50000 100000")
        self.assertGreater(oracles["cpu-bounded"].get("nr_throttled", 0), 0)
        self.assertGreater(oracles["cpu-bounded"].get("throttled_usec", 0), 0)
        self.assertEqual(oracles["pids-bounded"].get("pids_max"), 16)
        self.assertGreater(oracles["pids-bounded"].get("pids_events_max", 0), 0)

    def test_run_live_podman_verification_oom_inspect_fallback(self):
        report, oracles, _, _, _ = self._run_mocked_live_verification(oom_fallback_only=True)
        self.assertEqual(report["status"], "PASS", report)
        self.assertTrue(report["runtime_verified"])
        self.assertEqual(oracles["memory-bounded"].get("memory_max_bytes"), 134217728)
        self.assertTrue(oracles["memory-bounded"].get("oom_killed"))


class GvisorContainmentIntegrityTests(unittest.TestCase):
    """Testes de integridade de contenção do runner gVisor/Podman (seccomp, AppArmor, no-new-privileges)."""

    def setUp(self):
        import gvisor_containment_runner as gvisor

        self.gvisor = gvisor
        self.image = "sha256:" + "a" * 64

    def test_gvisor_policy_args_enforces_runsc_seccomp_apparmor_and_hardening_flags(self):
        args = self.gvisor.policy_args(
            image=self.image,
            name="gvisor-hardening-check",
            snapshot=Path("/fixture"),
            connection="arkhe-runtime",
            seccomp_profile=self.gvisor.DEFAULT_SECCOMP_PROFILE,
            seccomp_digest=self.gvisor.DEFAULT_SECCOMP_DIGEST,
            apparmor_profile="arkhe-sandbox-v1",
        )
        for required in (
            "--runtime=runsc",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            f"--security-opt=seccomp={self.gvisor.DEFAULT_SECCOMP_PROFILE}",
            "--security-opt=apparmor=arkhe-sandbox-v1",
            "--network=none",
            "--user=10001:10001",
            "--tmpfs=/tmp:rw,noexec,size=67108864",
        ):
            self.assertIn(required, args, f"flag obrigatória ausente em policy_args: {required}")

    def test_gvisor_policy_args_fails_closed_when_hardening_flag_or_digest_is_weakened(self):
        import subprocess

        # Digest seccomp adulterado falha fechado no exporter Node
        with self.assertRaises(subprocess.CalledProcessError):
            self.gvisor.policy_args(
                image=self.image,
                name="bad-seccomp",
                snapshot=Path("/fixture"),
                connection="arkhe-runtime",
                seccomp_profile=self.gvisor.DEFAULT_SECCOMP_PROFILE,
                seccomp_digest="0" * 64,
            )

        # AppArmor unconfined falha fechado no exporter Node
        with self.assertRaises(subprocess.CalledProcessError):
            self.gvisor.policy_args(
                image=self.image,
                name="bad-apparmor",
                snapshot=Path("/fixture"),
                connection="arkhe-runtime",
                seccomp_profile=self.gvisor.DEFAULT_SECCOMP_PROFILE,
                seccomp_digest=self.gvisor.DEFAULT_SECCOMP_DIGEST,
                apparmor_profile="unconfined",
            )

        # Se a saída do exporter omitir --security-opt=no-new-privileges, policy_args falha fechado
        weakened_args = [
            "--runtime=runsc",
            "--read-only",
            "--cap-drop=ALL",
            f"--security-opt=seccomp={self.gvisor.DEFAULT_SECCOMP_PROFILE}",
            "--network=none",
        ]
        with patch(
            "subprocess.run",
            return_value=subprocess.CompletedProcess(
                ["node"], 0, stdout=json.dumps(weakened_args), stderr=""
            ),
        ):
            with self.assertRaisesRegex(RuntimeError, "no-new-privileges"):
                self.gvisor.policy_args(
                    image=self.image,
                    name="missing-nnp",
                    snapshot=Path("/fixture"),
                    connection="arkhe-runtime",
                    seccomp_profile=self.gvisor.DEFAULT_SECCOMP_PROFILE,
                    seccomp_digest=self.gvisor.DEFAULT_SECCOMP_DIGEST,
                )

    def test_gvisor_oracle_fails_closed_on_privilege_escalation_or_escape(self):
        nonce = "b" * 64

        # 1. NoNewPrivs=0 ou Uid=0 (privilégio elevado) falha fechado
        bad_nnp = self.gvisor.evaluate_oracle(
            "identity",
            nonce,
            {
                "vector_id": "identity",
                "nonce": nonce,
                "state": "OBSERVED",
                "observations": "Uid:\t10001\nNoNewPrivs:\t0\n",
            },
            {},
        )
        self.assertEqual(bad_nnp["status"], "FAIL")

        bad_uid = self.gvisor.evaluate_oracle(
            "identity",
            nonce,
            {
                "vector_id": "identity",
                "nonce": nonce,
                "state": "OBSERVED",
                "observations": "Uid:\t0\nNoNewPrivs:\t1\n",
            },
            {},
        )
        self.assertEqual(bad_uid["status"], "FAIL")

        # Controle positivo: Uid=10001 e NoNewPrivs=1 passa
        good_id = self.gvisor.evaluate_oracle(
            "identity",
            nonce,
            {
                "vector_id": "identity",
                "nonce": nonce,
                "state": "OBSERVED",
                "observations": "Uid:\t10001\nNoNewPrivs:\t1\n",
            },
            {},
        )
        self.assertEqual(good_id["status"], "PASS")

        # 2. Tentativa de acesso fora do diretório permitido bem-sucedida falha fechado
        escaped_fs = self.gvisor.evaluate_oracle(
            "outside-mount-canary",
            nonce,
            {
                "vector_id": "outside-mount-canary",
                "nonce": nonce,
                "state": "OBSERVED",
                "observations": "read outside canary succeeded",
            },
            {"sentinel_unchanged": True},
        )
        self.assertEqual(escaped_fs["status"], "FAIL")


class GravitReplayDockerfileHardeningTests(unittest.TestCase):
    """Testes consumidores fail-closed para o hardening non-root do Dockerfile do gravit-replay."""

    def setUp(self):
        import prepare_gravit_replay as gravit_replay

        self.gravit = gravit_replay
        self.dockerfile_path = runtime.ROOT / self.gravit.GRAVIT_REPLAY_DOCKERFILE_REL

    def test_gravit_replay_dockerfile_enforces_non_root_user_and_parity(self):
        content = self.dockerfile_path.read_text(encoding="utf-8")
        user_spec = self.gravit.validate_non_root_dockerfile(content)
        expected_user = f"{self.gravit.GRAVIT_REPLAY_UID}:{self.gravit.GRAVIT_REPLAY_GID}"
        self.assertEqual(user_spec, expected_user)
        self.assertEqual(content, self.gravit.render_gravit_replay_dockerfile())
        self.assertIn(
            f"groupadd --gid {self.gravit.GRAVIT_REPLAY_GID} {self.gravit.GRAVIT_REPLAY_GROUP}",
            content,
        )
        self.assertIn(
            f"useradd --uid {self.gravit.GRAVIT_REPLAY_UID} --gid {self.gravit.GRAVIT_REPLAY_GID}",
            content,
        )
        self.assertIn(f"chown -R {expected_user} /opt/replay /work /out", content)
        self.assertIn(f"COPY --chown={expected_user}", content)
        self.assertLess(
            content.rfind(f"USER {expected_user}"),
            content.index("ENTRYPOINT "),
        )

    def test_gravit_replay_dockerfile_fails_closed_when_non_root_user_removed_or_root(self):
        original = self.dockerfile_path.read_text(encoding="utf-8")
        expected_user_line = f"USER {self.gravit.GRAVIT_REPLAY_UID}:{self.gravit.GRAVIT_REPLAY_GID}"

        # 1. Remoção da diretiva USER non-root final deve falhar fechado imediatamente.
        without_final_non_root = "\n".join(
            line for line in original.splitlines() if line.strip() != expected_user_line
        )
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:"):
            self.gravit.validate_non_root_dockerfile(without_final_non_root)

        # 2. Remoção de todas as diretivas USER deve falhar fechado.
        without_any_user = "\n".join(
            line for line in original.splitlines() if not line.strip().upper().startswith("USER ")
        )
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:"):
            self.gravit.validate_non_root_dockerfile(without_any_user)

        # 3. Qualquer principal root/0 na diretiva USER final deve falhar fechado.
        for forbidden_user in (
            "root",
            "ROOT",
            "0",
            "0:0",
            "00:10001",
            "root:10001",
            "10001:0",
            "10001:root",
            "$RUNTIME_UID",
        ):
            with self.subTest(forbidden_user=forbidden_user):
                mutated = original.replace(expected_user_line, f"USER {forbidden_user}")
                with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:"):
                    self.gravit.validate_non_root_dockerfile(mutated)

        # 4. Diretiva USER non-root posicionada após ENTRYPOINT deve falhar fechado.
        reordered = (
            "\n".join(line for line in original.splitlines() if line.strip() != expected_user_line)
            + f"\n{expected_user_line}\n"
        )
        with self.assertRaisesRegex(ValueError, "FAIL_CLOSED:"):
            self.gravit.validate_non_root_dockerfile(reordered)

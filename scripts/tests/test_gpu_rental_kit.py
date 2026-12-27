"""Testes unitarios fail-closed para o kit ops/gpu/ de validacao em GPU alugada."""

from __future__ import annotations

import hashlib
import importlib.metadata
import importlib.util
import json
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER_PATH = REPO_ROOT / "ops" / "gpu" / "run_gpu_validation.py"
BOOTSTRAP_PATH = REPO_ROOT / "ops" / "gpu" / "bootstrap.sh"
DOCKERFILE_PATH = REPO_ROOT / "ops" / "gpu" / "Dockerfile.gpu"
MANIFEST_EXAMPLE = REPO_ROOT / "ops" / "gpu" / "gpu-eval-manifest.example.json"

spec = importlib.util.spec_from_file_location("run_gpu_validation", RUNNER_PATH)
assert spec and spec.loader
runner = importlib.util.module_from_spec(spec)
sys.modules["run_gpu_validation"] = runner
spec.loader.exec_module(runner)


class TestGpuRentalKit(unittest.TestCase):
    def test_example_manifest_is_valid_and_fail_closed(self) -> None:
        data = runner.load_strict_manifest(MANIFEST_EXAMPLE)
        self.assertFalse(data["authority"])
        self.assertFalse(data["epistemic_limits"]["agi_established"])
        self.assertGreater(data["min_gpu_vram_mb"], 0)

    def test_probe_mode_emits_manifest_and_strict_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "probe"
            rc = runner.execute("probe", out, None, None)
            self.assertEqual(rc, 0)
            self.assertTrue((out / "environment.json").is_file())
            self.assertTrue((out / "run-summary.json").is_file())
            self.assertTrue((out / "MANIFEST.sha256").is_file())
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "PROBE_COMPLETE")
            self.assertFalse(summary["capability_demonstrated"])
            self.assertFalse(summary["agi_established"])

    def test_dry_run_mode_validates_benchmarks_without_gpu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "dry"
            rc = runner.execute("dry-run", out, MANIFEST_EXAMPLE, None)
            self.assertEqual(rc, 0)
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "DRY_RUN_VALIDATED")
            self.assertGreaterEqual(len(summary["benchmarks"]), 1)

    def test_run_mode_rejects_missing_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            with self.assertRaises(runner.ValidationError):
                runner.execute("run", out, MANIFEST_EXAMPLE, None)

    def test_run_mode_rejects_sha256_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            model = tmp_path / "fake.gguf"
            model.write_bytes(b"arkhe-synthetic-bytes")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.execute("run", tmp_path / "run", MANIFEST_EXAMPLE, model)
            self.assertIn("divergencia SHA-256", str(ctx.exception))

    def test_run_mode_succeeds_with_matching_model_and_mocked_gpu(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            model = tmp_path / "pinned.gguf"
            model.write_bytes(b"arkhe-pinned-weights-fixture")
            model_sha = hashlib.sha256(model.read_bytes()).hexdigest()
            manifest_data = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
            manifest_data["expected_weights_sha256"] = model_sha
            manifest_data["min_gpu_vram_mb"] = 16000
            manifest = tmp_path / "manifest.json"
            manifest.write_text(json.dumps(manifest_data), encoding="utf-8")

            fake_gpu = {
                "available": True,
                "gpus": [
                    {
                        "name": "NVIDIA A100",
                        "driver_version": "550.54",
                        "memory_total_mb": 40960,
                        "compute_cap": "8.0",
                    }
                ],
                "reason": "ok",
            }
            with mock.patch.object(runner, "probe_gpu", return_value=fake_gpu):
                out = tmp_path / "out"
                rc = runner.execute("run", out, manifest, model)
            self.assertEqual(rc, 0)
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "READY_FOR_GRADED_EXECUTION")
            self.assertTrue(summary["model_verified"])
            self.assertFalse(summary["agi_established"])

    def test_run_mode_rejects_insufficient_vram(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            model = tmp_path / "pinned.gguf"
            model.write_bytes(b"arkhe-vram-fixture")
            model_sha = hashlib.sha256(model.read_bytes()).hexdigest()
            manifest_data = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
            manifest_data["expected_weights_sha256"] = model_sha
            manifest_data["min_gpu_vram_mb"] = 24000
            manifest = tmp_path / "manifest.json"
            manifest.write_text(json.dumps(manifest_data), encoding="utf-8")

            small_gpu = {
                "available": True,
                "gpus": [
                    {
                        "name": "NVIDIA T4",
                        "driver_version": "550.54",
                        "memory_total_mb": 15360,
                        "compute_cap": "7.5",
                    }
                ],
                "reason": "ok",
            }
            with mock.patch.object(runner, "probe_gpu", return_value=small_gpu):
                with self.assertRaises(runner.ValidationError) as ctx:
                    runner.execute("run", tmp_path / "out", manifest, model)
            self.assertIn("VRAM insuficiente", str(ctx.exception))

    def test_manifest_rejects_unknown_and_duplicate_keys_fail_closed(self) -> None:
        base_manifest = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            unknown_root = dict(base_manifest)
            unknown_root["unexpected_root_key"] = True
            p_root = tmp_path / "unknown_root.json"
            p_root.write_text(json.dumps(unknown_root), encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_manifest(p_root)
            self.assertIn("desconhecidos", str(ctx.exception))

            unknown_budget = json.loads(json.dumps(base_manifest))
            unknown_budget["budget"]["unexpected_budget_key"] = 1
            p_budget = tmp_path / "unknown_budget.json"
            p_budget.write_text(json.dumps(unknown_budget), encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_manifest(p_budget)
            self.assertIn("budget", str(ctx.exception))

            unknown_ep = json.loads(json.dumps(base_manifest))
            unknown_ep["epistemic_limits"]["unexpected_epistemic_key"] = False
            p_ep = tmp_path / "unknown_ep.json"
            p_ep.write_text(json.dumps(unknown_ep), encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_manifest(p_ep)
            self.assertIn("epistemic_limits", str(ctx.exception))

            raw_example = MANIFEST_EXAMPLE.read_text(encoding="utf-8")
            dup_root = raw_example.replace('"seed": 42,', '"seed": 42,\n  "seed": 43,', 1)
            p_dup_root = tmp_path / "dup_root.json"
            p_dup_root.write_text(dup_root, encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_manifest(p_dup_root)
            self.assertIn("duplicada", str(ctx.exception))

            dup_nested = raw_example.replace(
                '"max_tokens": 1024,',
                '"max_tokens": 1024,\n    "max_tokens": 2048,',
                1,
            )
            p_dup_nested = tmp_path / "dup_nested.json"
            p_dup_nested.write_text(dup_nested, encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_manifest(p_dup_nested)
            self.assertIn("duplicada", str(ctx.exception))

    def test_probe_reports_cuda_triton_nsight_toolchain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_host = Path(tmp) / "probe-host"
            rc = runner.execute("probe", out_host, None, None)
            self.assertEqual(rc, 0)
            env_host = json.loads((out_host / "environment.json").read_text(encoding="utf-8"))
            summary_host = json.loads((out_host / "run-summary.json").read_text(encoding="utf-8"))
            self.assertIn("triton", env_host["optional_runtimes"])
            self.assertEqual(set(env_host["toolchain"]), {"triton", "nvcc", "ncu", "nsys"})
            self.assertEqual(set(summary_host["toolchain"]), {"triton", "nvcc", "ncu", "nsys"})
            self.assertFalse(summary_host["nsight_summary"]["provided"])
            self.assertFalse(summary_host["nsight_summary"]["validated"])

            fake_bins = {
                "nvcc": "/usr/local/cuda/bin/nvcc",
                "ncu": "/usr/local/cuda/bin/ncu",
                "nsys": "/usr/local/cuda/bin/nsys",
            }
            fake_outputs = {
                "/usr/local/cuda/bin/nvcc": (
                    "nvcc: NVIDIA (R) Cuda compiler driver\n"
                    "Cuda compilation tools, release 12.4, V12.4.131\n"
                ),
                "/usr/local/cuda/bin/ncu": (
                    "NVIDIA (R) Nsight Compute Command Line Profiler\n"
                    "Version 2024.1.1.0 (build 34014764) (public-release)\n"
                ),
                "/usr/local/cuda/bin/nsys": (
                    "NVIDIA Nsight Systems version 2024.2.3.38-242334072579v0\n"
                ),
            }

            def fake_which(name: str) -> str | None:
                return fake_bins.get(name)

            real_run = subprocess.run

            def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd[0] in fake_outputs:
                    return subprocess.CompletedProcess(
                        args=cmd,
                        returncode=0,
                        stdout=fake_outputs[cmd[0]],
                        stderr="",
                    )
                return real_run(cmd, **kwargs)

            real_find_spec = importlib.util.find_spec

            def fake_find_spec(name: str) -> object | None:
                if name == "triton":
                    return types.SimpleNamespace(
                        origin="/opt/venv/lib/python3.12/site-packages/triton/__init__.py"
                    )
                return real_find_spec(name)

            def fake_metadata_version(name: str) -> str:
                if name == "triton":
                    return "3.1.0"
                raise importlib.metadata.PackageNotFoundError(name)

            out_mocked = Path(tmp) / "probe-mocked"
            with (
                mock.patch.object(runner.shutil, "which", side_effect=fake_which),
                mock.patch.object(runner.subprocess, "run", side_effect=fake_run),
                mock.patch.object(runner.importlib.util, "find_spec", side_effect=fake_find_spec),
                mock.patch.object(
                    runner.importlib.metadata, "version", side_effect=fake_metadata_version
                ),
            ):
                rc_mocked = runner.execute("probe", out_mocked, None, None)

            self.assertEqual(rc_mocked, 0)
            env_mocked = json.loads((out_mocked / "environment.json").read_text(encoding="utf-8"))
            summary_mocked = json.loads(
                (out_mocked / "run-summary.json").read_text(encoding="utf-8")
            )

            self.assertTrue(env_mocked["optional_runtimes"]["triton"])
            self.assertEqual(env_mocked["toolchain"]["triton"]["available"], True)
            self.assertEqual(env_mocked["toolchain"]["triton"]["version"], "3.1.0")
            self.assertEqual(env_mocked["toolchain"]["nvcc"]["available"], True)
            self.assertEqual(env_mocked["toolchain"]["nvcc"]["version"], "12.4.131")
            self.assertEqual(env_mocked["toolchain"]["ncu"]["available"], True)
            self.assertEqual(env_mocked["toolchain"]["ncu"]["version"], "2024.1.1.0")
            self.assertEqual(env_mocked["toolchain"]["nsys"]["available"], True)
            self.assertEqual(
                env_mocked["toolchain"]["nsys"]["version"],
                "2024.2.3.38-242334072579v0",
            )
            self.assertEqual(summary_mocked["toolchain"]["nvcc"]["version"], "12.4.131")
            self.assertEqual(summary_mocked["toolchain"]["triton"]["version"], "3.1.0")

    def test_nsight_summary_valid_accepted_in_probe_and_recorded_in_summary(self) -> None:
        nsight_payload = {
            "schema": "arkhe-nsight-summary/v1",
            "profiler": "nsys+ncu",
            "tool_version": "2024.2.3.38",
            "report_sha256": "a" * 64,
            "kernel_count": 42,
            "total_gpu_time_ms": 128.75,
            "nvtx_ranges": ["prefill", "decode"],
            "top_kernels": [
                {"name": "flash_attn_fwd_kernel", "duration_ms": 64.5},
                {"name": "triton_rms_norm", "duration_ms": 12.25},
            ],
            "achieved_occupancy_pct": 81.2,
            "sm_efficiency_pct": 92.4,
            "dram_throughput_pct": 74.0,
            "collected_at_utc": "2026-12-27T12:00:00Z",
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nsight_file = tmp_path / "nsight-summary.json"
            nsight_file.write_text(json.dumps(nsight_payload), encoding="utf-8")
            out = tmp_path / "probe-nsight"
            rc = runner.execute("probe", out, None, None, nsight_file)
            self.assertEqual(rc, 0)
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            self.assertTrue(summary["nsight_summary"]["provided"])
            self.assertTrue(summary["nsight_summary"]["validated"])
            self.assertEqual(summary["nsight_summary"]["profiler"], "nsys+ncu")
            self.assertEqual(summary["nsight_summary"]["kernel_count"], 42)
            self.assertEqual(summary["nsight_summary"]["nvtx_ranges"], ["prefill", "decode"])
            self.assertEqual(
                summary["nsight_summary"]["sha256"],
                hashlib.sha256(nsight_file.read_bytes()).hexdigest(),
            )

    def test_nsight_summary_rejects_invalid_and_unknown_keys_fail_closed(self) -> None:
        valid_base = {
            "schema": "arkhe-nsight-summary/v1",
            "profiler": "ncu",
            "tool_version": "2024.1.1.0",
            "report_sha256": "b" * 64,
            "kernel_count": 5,
            "total_gpu_time_ms": 10.5,
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            with self.assertRaises(runner.ValidationError):
                runner.load_strict_nsight_summary(tmp_path / "missing.json")

            bad_unknown = dict(valid_base, unexpected_key=1)
            p_unknown = tmp_path / "unknown.json"
            p_unknown.write_text(json.dumps(bad_unknown), encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_nsight_summary(p_unknown)
            self.assertIn("desconhecidos", str(ctx.exception))

            bad_sha = dict(valid_base, report_sha256="0" * 64)
            p_sha = tmp_path / "zero_sha.json"
            p_sha.write_text(json.dumps(bad_sha), encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_nsight_summary(p_sha)
            self.assertIn("report_sha256", str(ctx.exception))

            bad_profiler = dict(valid_base, profiler="chrome-trace")
            p_prof = tmp_path / "bad_profiler.json"
            p_prof.write_text(json.dumps(bad_profiler), encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_nsight_summary(p_prof)
            self.assertIn("profiler", str(ctx.exception))

            bad_pct = dict(valid_base, achieved_occupancy_pct=120.0)
            p_pct = tmp_path / "bad_pct.json"
            p_pct.write_text(json.dumps(bad_pct), encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_nsight_summary(p_pct)
            self.assertIn("achieved_occupancy_pct", str(ctx.exception))

            p_nan = tmp_path / "nan.json"
            p_nan.write_text(
                '{"schema":"arkhe-nsight-summary/v1","profiler":"nsys","tool_version":"2024.2",'
                '"report_sha256":"' + "c" * 64 + '","kernel_count":1,"total_gpu_time_ms":NaN}',
                encoding="utf-8",
            )
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_nsight_summary(p_nan)
            self.assertIn("nao finito", str(ctx.exception))

    def test_bootstrap_script_syntax_and_runtime_dockerfile_preserved(self) -> None:
        proc = subprocess.run(
            ["bash", "-n", str(BOOTSTRAP_PATH)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        bootstrap_text = BOOTSTRAP_PATH.read_text(encoding="utf-8")
        for token in (
            "nvcc",
            "ncu",
            "nsys",
            "triton",
            "ARKHE_NSIGHT_SUMMARY_PATH",
            "--nsight-summary",
        ):
            self.assertIn(token, bootstrap_text)
        dockerfile_first_line = DOCKERFILE_PATH.read_text(encoding="utf-8").splitlines()[0]
        self.assertIn("-runtime-", dockerfile_first_line)


if __name__ == "__main__":
    unittest.main()

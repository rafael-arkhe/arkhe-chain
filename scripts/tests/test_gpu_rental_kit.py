"""Testes unitarios fail-closed para o kit ops/gpu/ de validacao em GPU alugada."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
RUNNER_PATH = REPO_ROOT / "ops" / "gpu" / "run_gpu_validation.py"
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

    def test_kernel_parity_schema_validation_fail_closed(self) -> None:
        valid_config = {
            "BLOCK_SIZE_M": 64,
            "BLOCK_SIZE_N": 64,
            "BLOCK_SIZE_K": 32,
            "GROUP_SIZE_M": 8,
            "num_stages": 4,
            "num_warps": 4,
        }
        base_report = {
            "schema": "arkhe-gpu-kernel-parity/v1",
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
            "kernel_name": "triton_matmul",
            "backend": "triton",
            "status": "PARITY_PASSED",
            "dtype": "float16",
            "atol": 1e-2,
            "rtol": 1e-2,
            "shapes": [
                {
                    "m": 128,
                    "n": 128,
                    "k": 64,
                    "max_abs_err": 1e-4,
                    "max_rel_err": 5e-4,
                    "passed": True,
                }
            ],
            "autotune_configs": [valid_config],
            "reason": "paridade numerica validada",
        }
        validated = runner.validate_kernel_parity_report(base_report)
        self.assertEqual(validated["schema"], "arkhe-gpu-kernel-parity/v1")

        # Rejeita schema incorreto
        bad_schema = dict(base_report, schema="arkhe-gpu-kernel-parity/v0")
        with self.assertRaises(runner.ValidationError):
            runner.validate_kernel_parity_report(bad_schema)

        # Rejeita chaves desconhecidas
        unknown_key = dict(base_report, extra_field=True)
        with self.assertRaises(runner.ValidationError):
            runner.validate_kernel_parity_report(unknown_key)

        # Rejeita elevacao epistemica/autoridade
        for flag in ("authority", "capability_demonstrated", "agi_established"):
            bad_flag = dict(base_report, **{flag: True})
            with self.assertRaises(runner.ValidationError):
                runner.validate_kernel_parity_report(bad_flag)

        # Rejeita tolerancias nao finitas ou negativas
        for bad_val in (float("nan"), float("inf"), -1e-3, True):
            bad_tol = dict(base_report, atol=bad_val)
            with self.assertRaises(runner.ValidationError):
                runner.validate_kernel_parity_report(bad_tol)

        # Rejeita PARITY_PASSED sem formas ou com erro nulo
        with self.assertRaises(runner.ValidationError):
            runner.validate_kernel_parity_report(dict(base_report, shapes=[]))
        null_err = json.loads(json.dumps(base_report))
        null_err["shapes"][0]["max_abs_err"] = None
        with self.assertRaises(runner.ValidationError):
            runner.validate_kernel_parity_report(null_err)

        # Rejeita SKIPPED_NO_TRITON com passed=True
        bad_skip = json.loads(json.dumps(base_report))
        bad_skip["status"] = "SKIPPED_NO_TRITON"
        with self.assertRaises(runner.ValidationError):
            runner.validate_kernel_parity_report(bad_skip)

        # Aceita SKIPPED_NO_TRITON com passed=False e erros nulos
        ok_skip = json.loads(json.dumps(base_report))
        ok_skip["status"] = "SKIPPED_NO_TRITON"
        ok_skip["shapes"][0]["passed"] = False
        ok_skip["shapes"][0]["max_abs_err"] = None
        ok_skip["shapes"][0]["max_rel_err"] = None
        runner.validate_kernel_parity_report(ok_skip)

        # Rejeita autotune_configs duplicadas
        dup_cfg = dict(base_report, autotune_configs=[valid_config, dict(valid_config)])
        with self.assertRaises(runner.ValidationError):
            runner.validate_kernel_parity_report(dup_cfg)

    def test_triton_matmul_contract_and_autotune_configs(self) -> None:
        kernel_path = REPO_ROOT / "ops" / "gpu" / "kernels" / "triton_matmul.py"
        self.assertTrue(kernel_path.is_file(), f"modulo Triton ausente: {kernel_path}")
        source = kernel_path.read_text(encoding="utf-8")
        self.assertIn("@triton.autotune", source)
        self.assertIn("@triton.jit", source)

        mod = runner.load_triton_matmul_module()
        configs = mod.get_autotune_config_specs()
        self.assertGreaterEqual(len(configs), 4)
        for cfg in configs:
            self.assertEqual(set(cfg), runner.REQUIRED_AUTOTUNE_CONFIG_KEYS)
            for tile_key in ("BLOCK_SIZE_M", "BLOCK_SIZE_N", "BLOCK_SIZE_K"):
                val = cfg[tile_key]
                self.assertGreater(val, 0)
                self.assertEqual(val & (val - 1), 0, f"{tile_key} deve ser potencia de 2: {val}")
            self.assertGreater(cfg["GROUP_SIZE_M"], 0)
            self.assertGreater(cfg["num_stages"], 0)
            self.assertGreater(cfg["num_warps"], 0)

        # Em CPU sem triton/CUDA, o contrato e emitido e validado sem falso positivo
        report = runner.run_triton_matmul_parity(require_gpu=False, seed=42)
        runner.validate_kernel_parity_report(report)
        self.assertEqual(report["schema"], "arkhe-gpu-kernel-parity/v1")
        self.assertEqual(report["kernel_name"], "triton_matmul")
        self.assertEqual(report["backend"], "triton")
        self.assertFalse(report["authority"])
        self.assertFalse(report["capability_demonstrated"])
        self.assertFalse(report["agi_established"])
        self.assertIn(report["status"], runner.KERNEL_PARITY_STATUSES)

        # Fail-closed quando GPU/Triton e exigido sem hardware compativel
        if not (mod.TRITON_AVAILABLE and mod.TORCH_AVAILABLE and mod.torch.cuda.is_available()):
            self.assertIn(report["status"], ("SKIPPED_NO_TRITON", "SKIPPED_NO_CUDA"))
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.run_triton_matmul_parity(require_gpu=True, seed=42)
            self.assertIn("FAIL_CLOSED:", str(ctx.exception))

        # Fail-closed se o modulo Triton for removido
        with mock.patch.object(
            runner, "TRITON_MATMUL_PATH", REPO_ROOT / "ops" / "gpu" / "kernels" / "missing.py"
        ):
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_triton_matmul_module()
            self.assertIn("FAIL_CLOSED:", str(ctx.exception))

        # Integracao no runner: dry-run com --kernel-parity emite kernel-parity.json e inclui no MANIFEST.sha256
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "dry_parity"
            rc = runner.execute("dry-run", out, MANIFEST_EXAMPLE, None, kernel_parity=True)
            self.assertEqual(rc, 0)
            parity_file = out / "kernel-parity.json"
            self.assertTrue(parity_file.is_file())
            manifest_text = (out / "MANIFEST.sha256").read_text(encoding="utf-8")
            self.assertIn("kernel-parity.json", manifest_text)
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["kernel_parity"]["schema"], "arkhe-gpu-kernel-parity/v1")
            self.assertEqual(summary["kernel_parity"]["kernel_name"], "triton_matmul")

        # Modo run com GPU mockada: falha fechada se paridade retornar PARITY_FAILED
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            model = tmp_path / "pinned.gguf"
            model.write_bytes(b"arkhe-triton-parity-fixture")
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
            failed_report = {
                "schema": "arkhe-gpu-kernel-parity/v1",
                "authority": False,
                "capability_demonstrated": False,
                "agi_established": False,
                "kernel_name": "triton_matmul",
                "backend": "triton",
                "status": "PARITY_FAILED",
                "dtype": "float16",
                "atol": 1e-2,
                "rtol": 1e-2,
                "shapes": [
                    {
                        "m": 64,
                        "n": 64,
                        "k": 64,
                        "max_abs_err": 0.5,
                        "max_rel_err": 0.25,
                        "passed": False,
                    }
                ],
                "autotune_configs": configs,
                "reason": "divergencia simulada",
            }
            with (
                mock.patch.object(runner, "probe_gpu", return_value=fake_gpu),
                mock.patch.object(runner, "run_triton_matmul_parity", return_value=failed_report),
            ):
                with self.assertRaises(runner.ValidationError) as ctx:
                    runner.execute(
                        "run", tmp_path / "out_fail", manifest, model, kernel_parity=True
                    )
            self.assertIn("PARITY_FAILED", str(ctx.exception))

    def test_probe_reports_cuda_triton_nsight_toolchain(self) -> None:
        fake_paths = {
            "nvcc": "/usr/local/cuda/bin/nvcc",
            "ncu": "/usr/local/cuda/bin/ncu",
            "nsys": "/usr/local/cuda/bin/nsys",
        }
        fake_versions = {
            "/usr/local/cuda/bin/nvcc": "nvcc: NVIDIA (R) Cuda compiler driver\nCuda compilation tools, release 12.4, V12.4.131\n",
            "/usr/local/cuda/bin/ncu": "NVIDIA (R) Nsight Compute Command Line Profiler\nVersion 2024.1.1.0\n",
            "/usr/local/cuda/bin/nsys": "NVIDIA Nsight Systems version 2024.2.3.38\n",
        }

        def fake_which(name: str) -> str | None:
            return fake_paths.get(name)

        def fake_run(cmd: list[str], **kwargs: object) -> mock.Mock:
            proc = mock.Mock()
            proc.returncode = 0
            if cmd[0] == "git":
                proc.stdout = "0123456789abcdef\n"
            else:
                proc.stdout = fake_versions[cmd[0]]
            proc.stderr = ""
            return proc

        def fake_find_spec(name: str) -> object | None:
            return object() if name == "triton" else None

        with (
            mock.patch.object(runner.shutil, "which", side_effect=fake_which),
            mock.patch.object(runner.subprocess, "run", side_effect=fake_run),
            mock.patch.object(runner.importlib.util, "find_spec", side_effect=fake_find_spec),
            mock.patch.object(runner.importlib.metadata, "version", return_value="3.1.0"),
            tempfile.TemporaryDirectory() as tmp,
        ):
            out = Path(tmp) / "probe"
            rc = runner.execute("probe", out, None, None)
            self.assertEqual(rc, 0)
            env = json.loads((out / "environment.json").read_text(encoding="utf-8"))

        self.assertIn("triton", env["optional_runtimes"])
        self.assertTrue(env["optional_runtimes"]["triton"])
        self.assertIn("toolchain", env)
        for binary in ("nvcc", "ncu", "nsys"):
            entry = env["toolchain"][binary]
            self.assertTrue(entry["available"])
            self.assertEqual(entry["path"], fake_paths[binary])
            self.assertIsInstance(entry["version"], str)
            self.assertTrue(entry["version"])
        self.assertTrue(env["toolchain"]["triton"]["available"])
        self.assertEqual(env["toolchain"]["triton"]["version"], "3.1.0")

    def test_nsight_profile_schema_rejects_missing_roofline_fields(self) -> None:
        valid_payload = {
            "schema": "arkhe-nsight-profile/v1",
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
            "collected_at_utc": "2026-12-27T12:00:00Z",
            "toolchain": {
                "nvcc": {
                    "available": True,
                    "path": "/usr/local/cuda/bin/nvcc",
                    "version": "12.4",
                    "reason": "ok",
                },
                "ncu": {
                    "available": True,
                    "path": "/usr/local/cuda/bin/ncu",
                    "version": "2024.1",
                    "reason": "ok",
                },
                "nsys": {
                    "available": True,
                    "path": "/usr/local/cuda/bin/nsys",
                    "version": "2024.2",
                    "reason": "ok",
                },
                "triton": {"available": True, "version": "3.1.0", "reason": "ok"},
            },
            "metrics": {
                "sm_occupancy_pct": 72.5,
                "dram_throughput_pct": 64.1,
                "achieved_tflops": 118.4,
                "warp_stall_long_scoreboard_pct": 14.2,
                "kernel_launch_overhead_us": 6.8,
            },
            "artifacts": {
                "ncu_report": "profile.ncu-rep",
                "nsys_report": "profile.nsys-rep",
            },
        }
        validated = runner.validate_nsight_profile(valid_payload)
        self.assertEqual(validated["schema"], "arkhe-nsight-profile/v1")

        for metric_key in (
            "sm_occupancy_pct",
            "dram_throughput_pct",
            "achieved_tflops",
            "warp_stall_long_scoreboard_pct",
            "kernel_launch_overhead_us",
        ):
            broken = json.loads(json.dumps(valid_payload))
            del broken["metrics"][metric_key]
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.validate_nsight_profile(broken)
            self.assertIn(metric_key, str(ctx.exception))

        # Rejeita NaN, bool, percentual fora da faixa [0, 100] e extensao/traversal invalido de artefato.
        bool_metric = json.loads(json.dumps(valid_payload))
        bool_metric["metrics"]["sm_occupancy_pct"] = True
        with self.assertRaises(runner.ValidationError):
            runner.validate_nsight_profile(bool_metric)

        over_pct = json.loads(json.dumps(valid_payload))
        over_pct["metrics"]["dram_throughput_pct"] = 101.0
        with self.assertRaises(runner.ValidationError):
            runner.validate_nsight_profile(over_pct)

        bad_artifact = json.loads(json.dumps(valid_payload))
        bad_artifact["artifacts"]["ncu_report"] = "../escape.ncu-rep"
        with self.assertRaises(runner.ValidationError):
            runner.validate_nsight_profile(bad_artifact)

        bad_ext = json.loads(json.dumps(valid_payload))
        bad_ext["artifacts"]["nsys_report"] = "profile.json"
        with self.assertRaises(runner.ValidationError):
            runner.validate_nsight_profile(bad_ext)

    def test_profile_mode_fails_closed_when_nsight_tools_missing(self) -> None:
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
        with (
            mock.patch.object(runner, "probe_gpu", return_value=fake_gpu),
            mock.patch.object(runner.shutil, "which", return_value=None),
            tempfile.TemporaryDirectory() as tmp,
        ):
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.execute("profile", Path(tmp) / "profile", None, None)
        self.assertIn("FAIL_CLOSED", str(ctx.exception))
        self.assertIn("ncu", str(ctx.exception))
        self.assertIn("nsys", str(ctx.exception))

    def test_dry_run_with_nsight_does_not_fail_without_nsight_binaries(self) -> None:
        with (
            mock.patch.object(runner.shutil, "which", return_value=None),
            tempfile.TemporaryDirectory() as tmp,
        ):
            out = Path(tmp) / "dry_nsight"
            rc = runner.execute("dry-run", out, MANIFEST_EXAMPLE, None, nsight=True)
            self.assertEqual(rc, 0)
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["status"], "DRY_RUN_VALIDATED")
        self.assertTrue(summary["nsight_requested"])
        self.assertTrue(summary["nsight_skipped_dry_run"])

    def test_profile_mode_executes_ncu_nsys_and_covers_artifacts_in_manifest(self) -> None:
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
        fake_paths = {
            "nvcc": "/usr/local/cuda/bin/nvcc",
            "ncu": "/usr/local/cuda/bin/ncu",
            "nsys": "/usr/local/cuda/bin/nsys",
        }
        fake_ncu_csv = (
            '"ID","Metric Name","Metric Unit","Metric Value"\n'
            '"0","sm__warps_active.avg.pct_of_peak_sustained_active","%","78.4"\n'
            '"0","gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed","%","66.2"\n'
            '"0","achieved_tflops","TFLOP/s","142.5"\n'
            '"0","smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct","%","11.3"\n'
        )
        fake_nsys_stats = (
            "CUDA API Statistics:\n"
            " Time (%)  Total Time (ns)  Num Calls   Avg (ns)   Med (ns)   Min (ns)   Max (ns)  StdDev (ns)  Name\n"
            " --------  ---------------  ---------  ---------  ---------  ---------  ---------  -----------  ----\n"
            "     45.0          125000         25     5000.0     4800.0     4200.0     6100.0        400.0  cudaLaunchKernel\n"
        )

        def fake_run(cmd: list[str], **kwargs: object) -> mock.Mock:
            proc = mock.Mock()
            proc.returncode = 0
            proc.stderr = ""
            if cmd[0] == "git":
                proc.stdout = "abcdef1234567890\n"
            elif "--version" in cmd:
                proc.stdout = f"{Path(cmd[0]).name} version 12.4.1\n"
            elif cmd[0] == fake_paths["ncu"]:
                out_prefix = Path(cmd[cmd.index("-o") + 1])
                Path(f"{out_prefix}.ncu-rep").write_bytes(b"NCU-REPORT-FIXTURE")
                proc.stdout = fake_ncu_csv
            elif cmd[0] == fake_paths["nsys"]:
                out_prefix = Path(cmd[cmd.index("-o") + 1])
                Path(f"{out_prefix}.nsys-rep").write_bytes(b"NSYS-REPORT-FIXTURE")
                proc.stdout = fake_nsys_stats
            else:
                raise AssertionError(f"comando inesperado: {cmd}")
            return proc

        with (
            mock.patch.object(runner, "probe_gpu", return_value=fake_gpu),
            mock.patch.object(
                runner.shutil, "which", side_effect=lambda name: fake_paths.get(name)
            ),
            mock.patch.object(runner.subprocess, "run", side_effect=fake_run),
            tempfile.TemporaryDirectory() as tmp,
        ):
            out = Path(tmp) / "profile_ok"
            rc = runner.execute(
                "profile",
                out,
                None,
                None,
                profile_cmd=["python3", "-c", "print('ok')"],
            )
            self.assertEqual(rc, 0)
            profile = json.loads((out / "nsight-profile.json").read_text(encoding="utf-8"))
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            manifest_txt = (out / "MANIFEST.sha256").read_text(encoding="utf-8")

        self.assertEqual(summary["status"], "PROFILE_COMPLETE")
        self.assertEqual(summary["nsight_profile"], "nsight-profile.json")
        self.assertEqual(profile["schema"], "arkhe-nsight-profile/v1")
        self.assertEqual(profile["metrics"]["sm_occupancy_pct"], 78.4)
        self.assertEqual(profile["metrics"]["dram_throughput_pct"], 66.2)
        self.assertEqual(profile["metrics"]["achieved_tflops"], 142.5)
        self.assertEqual(profile["metrics"]["warp_stall_long_scoreboard_pct"], 11.3)
        self.assertEqual(profile["metrics"]["kernel_launch_overhead_us"], 5.0)
        self.assertIn("  profile.ncu-rep\n", manifest_txt)
        self.assertIn("  profile.nsys-rep\n", manifest_txt)
        self.assertIn("  nsight-profile.json\n", manifest_txt)

    def test_dockerfile_gpu_uses_cuda_devel_with_nsight_packages(self) -> None:
        dockerfile = (REPO_ROOT / "ops" / "gpu" / "Dockerfile.gpu").read_text(encoding="utf-8")
        self.assertIn("FROM nvidia/cuda:12.4.1-devel-ubuntu22.04", dockerfile)
        self.assertNotIn("nvidia/cuda:12.4.1-runtime-ubuntu22.04", dockerfile)
        self.assertIn("cuda-nsight-compute-12-4", dockerfile)
        self.assertIn("cuda-nsight-systems-12-4", dockerfile)


if __name__ == "__main__":
    unittest.main()

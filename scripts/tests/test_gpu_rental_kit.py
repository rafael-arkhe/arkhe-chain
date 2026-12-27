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


if __name__ == "__main__":
    unittest.main()

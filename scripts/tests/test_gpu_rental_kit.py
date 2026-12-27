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

    def test_kernel_parity_contract_rejects_unverified_or_divergent_results(self) -> None:
        valid_record = {
            "schema": "arkhe-gpu-kernel-parity/v1",
            "backend": "cuda",
            "M": 129,
            "N": 131,
            "K": 67,
            "tile_m": 32,
            "tile_n": 32,
            "tile_k": 32,
            "shared_mem_bytes": 8448,
            "atol": 1e-3,
            "rtol": 1e-3,
            "max_abs_err": 1.2e-5,
            "tflops": 1.42,
            "gb_s": 210.5,
            "verified": True,
        }
        validated = runner.validate_kernel_parity_record(valid_record)
        self.assertEqual(validated["schema"], "arkhe-gpu-kernel-parity/v1")

        # Rejeita resultado nao verificado (fail-closed)
        unverified = dict(valid_record, verified=False)
        with self.assertRaises(runner.ValidationError) as ctx:
            runner.validate_kernel_parity_record(unverified)
        self.assertIn("nao verificado", str(ctx.exception))

        # Rejeita divergencia numerica acima de atol mesmo se verified=True
        divergent = dict(valid_record, max_abs_err=2.5e-3, verified=True)
        with self.assertRaises(runner.ValidationError) as ctx:
            runner.validate_kernel_parity_record(divergent)
        self.assertIn("max_abs_err", str(ctx.exception))

        # Rejeita NaN, backend desconhecido, campo extra e CUDA sem shared_mem_bytes
        for bad_patch in (
            {"max_abs_err": float("nan")},
            {"backend": "opencl"},
            {"extra_field": 1},
            {"shared_mem_bytes": 0},
            {"M": True},
        ):
            bad = dict(valid_record, **bad_patch)
            with self.assertRaises(runner.ValidationError):
                runner.validate_kernel_parity_record(bad)

        # Rejeita JSON com chave duplicada via load_strict_kernel_parity
        with tempfile.TemporaryDirectory() as tmp:
            dup_path = Path(tmp) / "dup_parity.json"
            raw = json.dumps(valid_record).replace('"M": 129,', '"M": 129, "M": 130,', 1)
            dup_path.write_text(raw, encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_kernel_parity(dup_path)
            self.assertIn("duplicada", str(ctx.exception))

    def test_kernel_parity_mode_runs_cpu_reference_and_emits_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "parity"
            rc = runner.execute(
                "kernel-parity", out, None, None, kernel_m=33, kernel_n=35, kernel_k=19
            )
            self.assertEqual(rc, 0)
            self.assertTrue((out / "kernel-parity.json").is_file())
            self.assertTrue((out / "MANIFEST.sha256").is_file())
            payload = json.loads((out / "kernel-parity.json").read_text(encoding="utf-8"))
            self.assertEqual(payload["record_schema"], "arkhe-gpu-kernel-parity/v1")
            self.assertEqual(payload["records"][0]["backend"], "cpu-ref")
            self.assertTrue(payload["records"][0]["verified"])
            self.assertLessEqual(payload["records"][0]["max_abs_err"], 1e-3)
            manifest_text = (out / "MANIFEST.sha256").read_text(encoding="utf-8")
            self.assertIn("kernel-parity.json", manifest_text)

    def test_cuda_tiled_matmul_source_invariants_and_nvcc_integration(self) -> None:
        cu_path = REPO_ROOT / "ops" / "gpu" / "kernels" / "tiled_matmul.cu"
        self.assertTrue(cu_path.is_file())
        source = cu_path.read_text(encoding="utf-8")
        self.assertIn("constexpr int TILE = 32;", source)
        self.assertIn("__shared__ float As[32][33];", source)
        self.assertIn("__shared__ float Bs[32][33];", source)
        self.assertGreaterEqual(source.count("__syncthreads();"), 2)
        self.assertIn("if (row < M && col < N)", source)
        self.assertIn("arkhe-gpu-kernel-parity/v1", source)

        fake_cuda_json = json.dumps(
            {
                "schema": "arkhe-gpu-kernel-parity/v1",
                "backend": "cuda",
                "reference_backend": "cpu-ref",
                "M": 129,
                "N": 131,
                "K": 67,
                "tile_m": 32,
                "tile_n": 32,
                "tile_k": 32,
                "shared_mem_bytes": 8448,
                "atol": 1e-3,
                "rtol": 1e-3,
                "max_abs_err": 1.5e-5,
                "tflops": 2.35,
                "gb_s": 180.0,
                "latency_ms": 0.095,
                "verified": True,
            }
        )
        fake_ok = mock.Mock(returncode=0, stdout=fake_cuda_json, stderr="")
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(runner.shutil, "which", return_value="/usr/local/cuda/bin/nvcc"),
            mock.patch.object(
                runner.subprocess,
                "run",
                side_effect=[mock.Mock(returncode=0, stdout="", stderr=""), fake_ok],
            ),
        ):
            rec = runner.run_cuda_tiled_matmul_parity(129, 131, 67, output_dir=Path(tmp))
        self.assertEqual(rec["backend"], "cuda")
        self.assertEqual(rec["shared_mem_bytes"], 8448)
        self.assertLessEqual(rec["max_abs_err"], 1e-3)
        self.assertTrue(rec["verified"])
        self.assertEqual(len(rec["kernel_sha256"]), 64)

    def test_tiled_matmul_cuda_and_triton_parity(self) -> None:
        triton_path = REPO_ROOT / "ops" / "gpu" / "kernels" / "triton_matmul.py"
        self.assertTrue(triton_path.is_file())
        triton_src = triton_path.read_text(encoding="utf-8")
        for token in (
            "@triton.autotune",
            "@triton.jit",
            "BLOCK_SIZE_M",
            "BLOCK_SIZE_N",
            "BLOCK_SIZE_K",
            "num_warps",
            "num_stages",
            "torch.matmul",
            "a_mask",
            "b_mask",
            "c_mask",
        ):
            self.assertIn(token, triton_src)

        # Valida fail-closed quando --require-gpu e exigido sem GPU disponivel
        no_gpu_env = {
            "gpu": {"available": False, "gpus": [], "reason": "sem GPU"},
            "optional_runtimes": {"torch": False, "triton": False},
        }
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(runner.ValidationError):
                runner.run_kernel_parity_suite(
                    Path(tmp),
                    m=129,
                    n=131,
                    k=67,
                    require_gpu_backends=True,
                    env=no_gpu_env,
                )

        # Se GPU + nvcc + torch + triton estiverem disponiveis, executa paridade real em GPU
        real_env = runner.collect_environment(Path(tempfile.gettempdir()))
        real_gpu = (
            bool(real_env["gpu"]["available"])
            and bool(runner.shutil.which("nvcc"))
            and bool(real_env["optional_runtimes"].get("torch"))
            and bool(real_env["optional_runtimes"].get("triton"))
        )
        if real_gpu:
            with tempfile.TemporaryDirectory() as tmp:
                suite = runner.run_kernel_parity_suite(
                    Path(tmp),
                    m=129,
                    n=131,
                    k=67,
                    require_gpu_backends=True,
                )
            self.assertTrue(suite["gpu_kernels_verified"])
            by_backend = {r["backend"]: r for r in suite["records"]}
            self.assertLessEqual(by_backend["cuda"]["max_abs_err"], 1e-3)
            self.assertLessEqual(by_backend["triton"]["max_abs_err"], 1e-3)
            return

        # Em CI CPU-only: valida referencia CPU real (M=129, N=131, K=67) + orquestracao CUDA e Triton
        fake_gpu_env = {
            "gpu": {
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
            },
            "optional_runtimes": {"torch": True, "triton": True},
        }
        fake_cuda = {
            "schema": "arkhe-gpu-kernel-parity/v1",
            "backend": "cuda",
            "reference_backend": "cpu-ref",
            "M": 129,
            "N": 131,
            "K": 67,
            "tile_m": 32,
            "tile_n": 32,
            "tile_k": 32,
            "shared_mem_bytes": 8448,
            "atol": 1e-3,
            "rtol": 1e-3,
            "max_abs_err": 2.4e-5,
            "tflops": 2.1,
            "gb_s": 175.0,
            "latency_ms": 0.11,
            "verified": True,
        }
        fake_triton = {
            "schema": "arkhe-gpu-kernel-parity/v1",
            "backend": "triton",
            "reference_backend": "torch",
            "M": 129,
            "N": 131,
            "K": 67,
            "tile_m": 64,
            "tile_n": 64,
            "tile_k": 32,
            "shared_mem_bytes": 49152,
            "atol": 1e-3,
            "rtol": 1e-3,
            "max_abs_err": 1.8e-5,
            "tflops": 2.8,
            "gb_s": 210.0,
            "latency_ms": 0.082,
            "verified": True,
            "autotune_config": {
                "BLOCK_SIZE_M": 64,
                "BLOCK_SIZE_N": 64,
                "BLOCK_SIZE_K": 32,
                "num_warps": 4,
                "num_stages": 3,
            },
            "cuda_comparison": {
                "cuda_latency_ms": 0.11,
                "triton_latency_ms": 0.082,
                "speedup_vs_cuda": 1.3415,
            },
        }
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(runner.shutil, "which", return_value="/usr/local/cuda/bin/nvcc"),
            mock.patch.object(runner, "run_cuda_tiled_matmul_parity", return_value=fake_cuda),
            mock.patch.object(runner, "run_triton_matmul_parity", return_value=fake_triton),
        ):
            suite = runner.run_kernel_parity_suite(
                Path(tmp),
                m=129,
                n=131,
                k=67,
                require_gpu_backends=True,
                env=fake_gpu_env,
            )
        self.assertTrue(suite["gpu_kernels_verified"])
        by_backend = {r["backend"]: r for r in suite["records"]}
        self.assertEqual(set(by_backend), {"cpu-ref", "cuda", "triton"})
        for backend_name, rec in by_backend.items():
            validated = runner.validate_kernel_parity_record(rec, require_verified=True)
            self.assertLessEqual(validated["max_abs_err"], 1e-3, msg=backend_name)
            self.assertEqual((validated["M"], validated["N"], validated["K"]), (129, 131, 67))


if __name__ == "__main__":
    unittest.main()

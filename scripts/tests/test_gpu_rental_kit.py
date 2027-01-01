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

    def test_manifest_and_parser_reject_f01_overflow_nfc_and_surrogates(self) -> None:
        """Teste consumidor fail-first (F0.1): run_gpu_validation delega ao helper compartilhado sem duplicar hooks locais."""
        for removed_helper in ("_reject_non_finite_constant", "_reject_duplicate_keys"):
            self.assertFalse(
                hasattr(runner, removed_helper),
                f"helper JSON F0.1 duplicado ainda presente em run_gpu_validation.py: {removed_helper}",
            )

        raw_example = MANIFEST_EXAMPLE.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Overflow IEEE-754 (1e309, -1e309)
            for literal in ("1e309", "-1e309"):
                overflow_raw = raw_example.replace('"seed": 42,', f'"seed": {literal},', 1)
                p_overflow = tmp_path / f"overflow_{literal.replace('-', 'neg_')}.json"
                p_overflow.write_text(overflow_raw, encoding="utf-8")
                with self.assertRaises(runner.ValidationError):
                    runner.load_strict_manifest(p_overflow)

            # 2. Colisão Unicode NFC vs NFD ("caf\u00e9" vs "cafe\u0301")
            nfc_raw = raw_example.replace(
                '"seed": 42,',
                '"seed": 42,\n  "caf\\u00e9": 1,\n  "cafe\\u0301": 2,',
                1,
            )
            p_nfc = tmp_path / "nfc_collision.json"
            p_nfc.write_text(nfc_raw, encoding="utf-8")
            with self.assertRaises(runner.ValidationError) as nfc_ctx:
                runner.load_strict_manifest(p_nfc)
            self.assertIn("NFC", str(nfc_ctx.exception))

            # 3. Surrogate isolado via escape JSON (\\ud800)
            surrogate_raw = raw_example.replace(
                '"seed": 42,',
                '"seed": 42,\n  "note": "\\ud800",',
                1,
            )
            p_surrogate = tmp_path / "surrogate.json"
            p_surrogate.write_text(surrogate_raw, encoding="utf-8")
            with self.assertRaises(runner.ValidationError):
                runner.load_strict_manifest(p_surrogate)

    def test_manifest_rejects_benchmark_path_traversal_and_empty_list(self) -> None:
        base_manifest = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
        invalid_benchmarks: list[object] = [
            ["../../../../etc/passwd"],
            ["/etc/passwd"],
            [""],
            [],
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            for idx, bad_benchmarks in enumerate(invalid_benchmarks):
                manifest_data = json.loads(json.dumps(base_manifest))
                manifest_data["benchmarks"] = bad_benchmarks
                manifest_path = tmp_path / f"bad_benchmarks_{idx}.json"
                manifest_path.write_text(json.dumps(manifest_data), encoding="utf-8")

                with self.subTest(case="load_strict_manifest", benchmarks=bad_benchmarks):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(manifest_path)

                with self.subTest(case="execute_dry_run", benchmarks=bad_benchmarks):
                    with self.assertRaises(runner.ValidationError):
                        runner.execute("dry-run", tmp_path / f"out_{idx}", manifest_path, None)

                with self.subTest(case="verify_benchmark_files", benchmarks=bad_benchmarks):
                    with self.assertRaises(runner.ValidationError):
                        runner.verify_benchmark_files(manifest_data)

    def test_manifest_rejects_invalid_numeric_epistemic_and_profile_fields(self) -> None:
        base_manifest = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            def write_manifest(name: str, mutate: object) -> Path:
                payload = json.loads(json.dumps(base_manifest))
                if not callable(mutate):
                    raise TypeError("mutate deve ser callable")
                mutate(payload)
                path = tmp_path / f"{name}.json"
                path.write_text(json.dumps(payload), encoding="utf-8")
                return path

            # 1. budget.max_tool_calls: apenas int nao-bool >= 0
            for idx, bad_val in enumerate((True, False, -1, "0")):
                p = write_manifest(
                    f"bad_max_tool_calls_{idx}",
                    lambda d, v=bad_val: d["budget"].__setitem__("max_tool_calls", v),
                )
                with self.subTest(field="budget.max_tool_calls", value=bad_val):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)
                    with self.assertRaises(runner.ValidationError):
                        runner.execute("dry-run", tmp_path / f"out_mtc_{idx}", p, None)

            # 2. seed: apenas int nao-bool >= 0
            for idx, bad_val in enumerate((True, False, "abc", -1, 1.5)):
                p = write_manifest(
                    f"bad_seed_{idx}",
                    lambda d, v=bad_val: d.__setitem__("seed", v),
                )
                with self.subTest(field="seed", value=bad_val):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

            # 3. temperature: apenas int|float nao-bool finito em [0.0, 2.0]
            for idx, bad_val in enumerate((True, False, "0.0", -0.1, 2.5)):
                p = write_manifest(
                    f"bad_temperature_{idx}",
                    lambda d, v=bad_val: d.__setitem__("temperature", v),
                )
                with self.subTest(field="temperature", value=bad_val):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

            # 4. epistemic_limits: capability_demonstrated=False e requires_independent_external_review=True
            p_cap = write_manifest(
                "bad_capability_demonstrated",
                lambda d: d["epistemic_limits"].__setitem__("capability_demonstrated", True),
            )
            with self.assertRaises(runner.ValidationError):
                runner.load_strict_manifest(p_cap)

            p_rev = write_manifest(
                "bad_independent_review",
                lambda d: d["epistemic_limits"].__setitem__(
                    "requires_independent_external_review", False
                ),
            )
            with self.assertRaises(runner.ValidationError):
                runner.load_strict_manifest(p_rev)

            # 5. run_profile: str nao vazia sem caracteres de controle
            for idx, bad_profile in enumerate(("", "   ", 123, None, "bad\nprofile")):
                p = write_manifest(
                    f"bad_run_profile_{idx}",
                    lambda d, v=bad_profile: d.__setitem__("run_profile", v),
                )
                with self.subTest(field="run_profile", value=bad_profile):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

    def test_manifest_and_verify_benchmark_files_reject_path_traversal_and_empty_benchmarks(
        self,
    ) -> None:
        base_manifest = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. benchmarks vazio ou malformado deve falhar fechado no loader e em verify_benchmark_files
            for bad_benchmarks in ([], "", None, {}, [""], ["   "], [123]):
                broken = json.loads(json.dumps(base_manifest))
                broken["benchmarks"] = bad_benchmarks
                p_bad = tmp_path / "bad_benchmarks.json"
                p_bad.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(bad_benchmarks=bad_benchmarks):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p_bad)
                    with self.assertRaises(runner.ValidationError):
                        runner.verify_benchmark_files(broken)

            # 2. Path traversal e caminhos absolutos em benchmarks devem ser bloqueados em ambos
            for traversal in (
                "../README.md",
                "../../etc/passwd",
                "ops/gpu/../../../etc/passwd",
                "/etc/passwd",
                ".",
            ):
                broken = json.loads(json.dumps(base_manifest))
                broken["benchmarks"] = [traversal]
                p_trav = tmp_path / "traversal.json"
                p_trav.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(traversal=traversal):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p_trav)
                    with self.assertRaises(runner.ValidationError):
                        runner.verify_benchmark_files(broken)

            # 3. Symlink dentro de REPO_ROOT apontando para fora do repositorio deve ser bloqueado
            fake_repo = tmp_path / "fake_repo"
            fake_repo.mkdir()
            outside_file = tmp_path / "outside.jsonl"
            outside_file.write_text('{"id": 1}\n', encoding="utf-8")
            escape_link = fake_repo / "escape.jsonl"
            escape_link.symlink_to(outside_file)

            symlink_manifest = json.loads(json.dumps(base_manifest))
            symlink_manifest["benchmarks"] = ["escape.jsonl"]
            p_sym = tmp_path / "symlink_manifest.json"
            p_sym.write_text(json.dumps(symlink_manifest), encoding="utf-8")
            with mock.patch.object(runner, "REPO_ROOT", fake_repo):
                with self.assertRaises(runner.ValidationError):
                    runner.load_strict_manifest(p_sym)
                with self.assertRaises(runner.ValidationError):
                    runner.verify_benchmark_files(symlink_manifest)

            # 4. model_pin_ref com path traversal, caminho absoluto ou tipo invalido deve falhar fechado
            for bad_pin in ("../secret.toml", "/etc/hosts", "", "   ", 123, None):
                broken = json.loads(json.dumps(base_manifest))
                broken["model_pin_ref"] = bad_pin
                p_pin = tmp_path / "bad_pin.json"
                p_pin.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(bad_pin=bad_pin):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p_pin)

    def test_manifest_rejects_bool_negative_and_invalid_numeric_or_epistemic_fields(self) -> None:
        base_manifest = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. seed nao pode ser bool, negativo, float ou string
            for bad_seed in (True, False, -1, 1.5, "42", None):
                broken = json.loads(json.dumps(base_manifest))
                broken["seed"] = bad_seed
                p = tmp_path / "bad_seed.json"
                p.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(bad_seed=bad_seed):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

            # 2. temperature nao pode ser bool, negativo ou string
            for bad_temp in (True, False, -0.1, -1, "0.0", None):
                broken = json.loads(json.dumps(base_manifest))
                broken["temperature"] = bad_temp
                p = tmp_path / "bad_temp.json"
                p.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(bad_temp=bad_temp):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

            # 3. budget.max_tool_calls nao pode ser bool, negativo, float, string ou None
            for bad_calls in (True, False, -1, 1.5, "0", None):
                broken = json.loads(json.dumps(base_manifest))
                broken["budget"]["max_tool_calls"] = bad_calls
                p = tmp_path / "bad_tool_calls.json"
                p.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(bad_calls=bad_calls):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

            # 4. run_profile deve ser string nao vazia
            for bad_profile in ("", "   ", 123, True, None):
                broken = json.loads(json.dumps(base_manifest))
                broken["run_profile"] = bad_profile
                p = tmp_path / "bad_profile.json"
                p.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(bad_profile=bad_profile):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

            # 5. epistemic_limits deve impor limites fail-closed estritos sem coercoes
            epistemic_mutations: list[tuple[str, dict[str, object]]] = [
                ("capability_true", {"capability_demonstrated": True}),
                ("capability_int", {"capability_demonstrated": 0}),
                ("capability_str", {"capability_demonstrated": "false"}),
                ("agi_true", {"agi_established": True}),
                ("agi_int", {"agi_established": 0}),
                ("review_false", {"requires_independent_external_review": False}),
                ("review_int", {"requires_independent_external_review": 1}),
                ("review_str", {"requires_independent_external_review": "true"}),
            ]
            for label, patch in epistemic_mutations:
                broken = json.loads(json.dumps(base_manifest))
                broken["epistemic_limits"].update(patch)
                p = tmp_path / f"bad_ep_{label}.json"
                p.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(epistemic=label):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

            for missing_key in (
                "capability_demonstrated",
                "agi_established",
                "requires_independent_external_review",
            ):
                broken = json.loads(json.dumps(base_manifest))
                del broken["epistemic_limits"][missing_key]
                p = tmp_path / f"missing_ep_{missing_key}.json"
                p.write_text(json.dumps(broken), encoding="utf-8")
                with self.subTest(missing_epistemic_key=missing_key):
                    with self.assertRaises(runner.ValidationError):
                        runner.load_strict_manifest(p)

    def test_gpu_eval_manifest_typed_validator_enforces_strict_extra_forbid_and_canonical_dict(
        self,
    ) -> None:
        self.assertTrue(hasattr(runner, "GpuEvalManifest"))
        manifest_cls = runner.GpuEvalManifest
        self.assertTrue(getattr(manifest_cls, "strict", False))
        self.assertEqual(getattr(manifest_cls, "extra", None), "forbid")

        raw_example = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
        typed = manifest_cls.from_dict(raw_example)
        self.assertIsInstance(typed, manifest_cls)
        self.assertEqual(typed.to_dict(), runner.load_strict_manifest(MANIFEST_EXAMPLE))

        # Rejeita temperatura NaN/Inf mesmo quando chamado diretamente via dict Python
        for non_finite in (float("nan"), float("inf"), float("-inf")):
            broken = json.loads(json.dumps(raw_example))
            broken["temperature"] = non_finite
            with self.assertRaises(runner.ValidationError):
                manifest_cls.from_dict(broken)

    def test_kernel_parity_contract_rejects_unverified_or_divergent_results(self) -> None:
        valid_record = {
            "schema": "arkhe-gpu-kernel-parity/v1",
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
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
        self.assertFalse(validated["authority"])
        self.assertFalse(validated["capability_demonstrated"])
        self.assertFalse(validated["agi_established"])

        # Rejeita elevacao epistemica ou de autoridade
        for flag in ("authority", "capability_demonstrated", "agi_established"):
            bad_flag = dict(valid_record, **{flag: True})
            with self.assertRaises(runner.ValidationError):
                runner.validate_kernel_parity_record(bad_flag)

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
            self.assertFalse(payload["records"][0]["authority"])
            self.assertFalse(payload["records"][0]["capability_demonstrated"])
            self.assertFalse(payload["records"][0]["agi_established"])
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
        self.assertIn('\\"authority\\": false', source)
        self.assertIn('\\"capability_demonstrated\\": false', source)
        self.assertIn('\\"agi_established\\": false', source)

        fake_cuda_json = json.dumps(
            {
                "schema": "arkhe-gpu-kernel-parity/v1",
                "authority": False,
                "capability_demonstrated": False,
                "agi_established": False,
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
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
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
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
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
            self.assertNotIn("nsight_summary", summary_host)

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
            for binary in ("nvcc", "ncu", "nsys"):
                self.assertEqual(env_mocked["toolchain"][binary]["path"], fake_bins[binary])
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

    def test_nsight_profile_external_valid_accepted_in_probe(self) -> None:
        nsight_payload = {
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
                "sm_occupancy_pct": 81.2,
                "dram_throughput_pct": 74.0,
                "achieved_tflops": 118.4,
                "warp_stall_long_scoreboard_pct": 14.2,
                "kernel_launch_overhead_us": 6.8,
            },
            "artifacts": {
                "ncu_report": "profile.ncu-rep",
                "nsys_report": "profile.nsys-rep",
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nsight_file = tmp_path / "nsight-profile.json"
            nsight_file.write_text(json.dumps(nsight_payload), encoding="utf-8")
            out = tmp_path / "probe-nsight"
            rc = runner.execute("probe", out, None, None, nsight_file)
            self.assertEqual(rc, 0)
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["nsight_schema"], "arkhe-nsight-profile/v1")
            self.assertEqual(summary["nsight_profile"], nsight_file.name)
            self.assertEqual(
                summary["nsight_profile_sha256"],
                hashlib.sha256(nsight_file.read_bytes()).hexdigest(),
            )

    def test_nsight_profile_loader_rejects_legacy_summary_and_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with self.assertRaises(runner.ValidationError):
                runner.load_strict_nsight_profile(tmp_path / "missing.json")

            legacy_summary = {
                "schema": "arkhe-nsight-summary/v1",
                "profiler": "ncu",
                "tool_version": "2024.1.1.0",
                "report_sha256": "b" * 64,
                "kernel_count": 5,
                "total_gpu_time_ms": 10.5,
            }
            p_legacy = tmp_path / "legacy-summary.json"
            p_legacy.write_text(json.dumps(legacy_summary), encoding="utf-8")
            with self.assertRaises(runner.ValidationError):
                runner.load_strict_nsight_profile(p_legacy)

    def test_bootstrap_script_syntax_and_toolchain_forwarding(self) -> None:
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
            "ARKHE_NSIGHT_PROFILE_PATH",
            "--nsight-profile",
        ):
            self.assertIn(token, bootstrap_text)
        self.assertNotIn("--nsight-summary", bootstrap_text)
        self.assertNotIn("ARKHE_NSIGHT_SUMMARY_PATH", bootstrap_text)

    def test_single_canonical_kernel_parity_and_nsight_schema_validators(self) -> None:
        """Teste consumidor fail-closed: garante contrato unico para kernel-parity e Nsight."""
        # 1. Apenas um validador canonico de paridade de kernel e um schema Nsight canonico.
        self.assertTrue(callable(getattr(runner, "validate_kernel_parity_record", None)))
        self.assertTrue(callable(getattr(runner, "validate_nsight_profile", None)))
        self.assertTrue(callable(getattr(runner, "load_strict_nsight_profile", None)))
        for removed_symbol in (
            "validate_kernel_parity_report",
            "NSIGHT_SUMMARY_SCHEMA",
            "load_strict_nsight_summary",
            "default_nsight_summary_report",
            "detect_cuda_toolchain",
        ):
            self.assertFalse(
                hasattr(runner, removed_symbol),
                f"simbolo duplicado/legado ainda presente em run_gpu_validation.py: {removed_symbol}",
            )

        runner_src = RUNNER_PATH.read_text(encoding="utf-8")
        self.assertNotIn("arkhe-nsight-summary/v1", runner_src)
        self.assertNotIn("--kernel-parity", runner_src)
        self.assertNotIn("--nsight-summary", runner_src)

        # 2. Flags CLI legadas falham fechado; --mode kernel-parity permanece ativo.
        with self.assertRaises(SystemExit):
            runner.parse_args(["--output-dir", "/tmp/out", "--kernel-parity"])
        with self.assertRaises(SystemExit):
            runner.parse_args(["--output-dir", "/tmp/out", "--nsight-summary", "/tmp/s.json"])
        parsed = runner.parse_args(["--mode", "kernel-parity", "--output-dir", "/tmp/out"])
        self.assertEqual(parsed.mode, "kernel-parity")

        # 3. Contrato canonico arkhe-gpu-kernel-parity/v1 exige flags epistemicas + metricas.
        for required_key in (
            "schema",
            "authority",
            "capability_demonstrated",
            "agi_established",
            "backend",
            "M",
            "N",
            "K",
            "tile_m",
            "tile_n",
            "tile_k",
            "shared_mem_bytes",
            "atol",
            "rtol",
            "max_abs_err",
            "tflops",
            "gb_s",
            "verified",
        ):
            self.assertIn(required_key, runner.REQUIRED_KERNEL_PARITY_RECORD_KEYS)

        # 4. Modulo Triton expoe apenas o entrypoint canonico run_triton_parity.
        triton_mod = runner.load_triton_matmul_module()
        self.assertTrue(callable(getattr(triton_mod, "run_triton_parity", None)))
        self.assertFalse(hasattr(triton_mod, "run_parity_check"))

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

        # Fail-closed quando GPU/Triton nao esta disponivel no entrypoint canonico
        if not (mod.TRITON_AVAILABLE and mod.TORCH_AVAILABLE and mod.torch.cuda.is_available()):
            with self.assertRaises(runner.ValidationError):
                runner.run_triton_matmul_parity(64, 64, 64, seed=42)

        # Fail-closed se o modulo Triton for removido
        with mock.patch.object(
            runner, "TRITON_MATMUL_PATH", REPO_ROOT / "ops" / "gpu" / "kernels" / "missing.py"
        ):
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_triton_matmul_module()
            self.assertIn("FAIL_CLOSED:", str(ctx.exception))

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
            '"ID","Kernel Name","Metric Name","Metric Unit","Metric Value"\n'
            '"0","ampere_sgemm_128x128_tn","sm__warps_active.avg.pct_of_peak_sustained_active","%","78.4"\n'
            '"0","ampere_sgemm_128x128_tn","gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed","%","66.2"\n'
            '"0","ampere_sgemm_128x128_tn","achieved_tflops","TFLOP/s","142.5"\n'
            '"0","ampere_sgemm_128x128_tn","smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct","%","11.3"\n'
        )
        fake_nsys_stats = (
            "CUDA API Statistics:\n"
            " Time (%)  Total Time (ns)  Num Calls   Avg (ns)   Med (ns)   Min (ns)   Max (ns)  StdDev (ns)  Name\n"
            " --------  ---------------  ---------  ---------  ---------  ---------  ---------  -----------  ----\n"
            "     45.0          125000         25     5000.0     4800.0     4200.0     6100.0        400.0  cudaLaunchKernel\n"
        )
        ncu_calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: object) -> mock.Mock:
            proc = mock.Mock()
            proc.returncode = 0
            proc.stderr = ""
            if cmd[0] == "git":
                proc.stdout = "abcdef1234567890\n"
            elif "--version" in cmd:
                proc.stdout = f"{Path(cmd[0]).name} version 12.4.1\n"
            elif cmd[0] == fake_paths["ncu"]:
                ncu_calls.append(list(cmd))
                if "-o" in cmd:
                    # No Nsight Compute real, -o grava o binario .ncu-rep e nao emite CSV no stdout.
                    self.assertNotIn("--csv", cmd)
                    out_prefix = Path(cmd[cmd.index("-o") + 1])
                    Path(f"{out_prefix}.ncu-rep").write_bytes(b"NCU-REPORT-FIXTURE")
                    proc.stdout = (
                        "==PROF== Connected to process 12345\n"
                        f"==PROF== Report: {out_prefix}.ncu-rep\n"
                    )
                elif "--import" in cmd:
                    self.assertIn("--csv", cmd)
                    self.assertIn("--page", cmd)
                    self.assertEqual(cmd[cmd.index("--page") + 1], "raw")
                    report_path = Path(cmd[cmd.index("--import") + 1])
                    self.assertTrue(report_path.is_file())
                    proc.stdout = fake_ncu_csv
                else:
                    raise AssertionError(f"invocacao ncu inesperada: {cmd}")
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
            ncu_csv_txt = (out / "ncu-metrics.csv").read_text(encoding="utf-8")

        self.assertEqual(len(ncu_calls), 2)
        self.assertIn("-o", ncu_calls[0])
        self.assertIn("--import", ncu_calls[1])
        self.assertEqual(ncu_csv_txt, fake_ncu_csv)
        self.assertEqual(summary["status"], "PROFILE_COMPLETE")
        self.assertEqual(summary["nsight_profile"], "nsight-profile.json")
        self.assertEqual(profile["schema"], "arkhe-nsight-profile/v1")
        self.assertEqual(profile["artifacts"]["ncu_csv"], "ncu-metrics.csv")
        self.assertEqual(profile["metrics"]["sm_occupancy_pct"], 78.4)
        self.assertEqual(profile["metrics"]["dram_throughput_pct"], 66.2)
        self.assertEqual(profile["metrics"]["achieved_tflops"], 142.5)
        self.assertEqual(profile["metrics"]["warp_stall_long_scoreboard_pct"], 11.3)
        self.assertEqual(profile["metrics"]["kernel_launch_overhead_us"], 5.0)
        self.assertIn("  profile.ncu-rep\n", manifest_txt)
        self.assertIn("  ncu-metrics.csv\n", manifest_txt)
        self.assertIn("  profile.nsys-rep\n", manifest_txt)
        self.assertIn("  nsight-profile.json\n", manifest_txt)

    def test_ncu_parser_sets_achieved_tflops_none_when_sm_throughput_present_without_ffma(
        self,
    ) -> None:
        # Tensor Cores podem reportar sm_throughput_pct sem ffma_per_cycle;
        # parse_ncu_csv_metrics deve definir achieved_tflops=None explicitamente para validate_nsight_profile().
        csv_tensor_core = (
            '"ID","Kernel Name","Metric Name","Metric Unit","Metric Value"\n'
            '"0","ampere_fp16_s16816gemm_fp16_128x128","sm__warps_active.avg.pct_of_peak_sustained_active","%","81.2"\n'
            '"0","ampere_fp16_s16816gemm_fp16_128x128","gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed","%","68.5"\n'
            '"0","ampere_fp16_s16816gemm_fp16_128x128","sm__throughput.avg.pct_of_peak_sustained_elapsed","%","74.0"\n'
            '"0","ampere_fp16_s16816gemm_fp16_128x128","smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct","%","12.1"\n'
        )
        parsed = runner.parse_ncu_csv_metrics(csv_tensor_core)
        self.assertIn("achieved_tflops", parsed)
        self.assertIsNone(parsed["achieved_tflops"])
        self.assertEqual(parsed["sm_throughput_pct"], 74.0)

        payload = {
            "schema": "arkhe-nsight-profile/v1",
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
            "collected_at_utc": "2026-12-27T00:00:00Z",
            "toolchain": {
                "triton": {"available": True, "version": "3.0.0"},
                "nvcc": {"available": True, "version": "12.4"},
                "ncu": {"available": True, "version": "2024.1"},
                "nsys": {"available": True, "version": "2024.1"},
            },
            "metrics": {**parsed, "kernel_launch_overhead_us": 4.2},
            "artifacts": {
                "ncu_report": "profile.ncu-rep",
                "nsys_report": "profile.nsys-rep",
                "ncu_csv": "ncu-metrics.csv",
            },
        }
        validated = runner.validate_nsight_profile(payload)
        self.assertIsNone(validated["metrics"]["achieved_tflops"])
        self.assertEqual(validated["metrics"]["sm_throughput_pct"], 74.0)

    def test_ncu_parser_isolates_metrics_by_kernel_id_without_cross_kernel_mixing(self) -> None:
        # Multi-kernel: ID=0 (matmul completo) e ID=1 (kernel auxiliar sem achieved_tflops).
        # Nao pode misturar sm_occupancy_pct=12.0 do ID=1 com achieved_tflops=120.0 do ID=0.
        multi_kernel_csv = (
            '"ID","Kernel Name","Metric Name","Metric Unit","Metric Value"\n'
            '"0","ampere_sgemm_128x128_tn","sm__warps_active.avg.pct_of_peak_sustained_active","%","84.0"\n'
            '"0","ampere_sgemm_128x128_tn","gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed","%","72.0"\n'
            '"0","ampere_sgemm_128x128_tn","achieved_tflops","TFLOP/s","120.0"\n'
            '"0","ampere_sgemm_128x128_tn","sm__throughput.avg.pct_of_peak_sustained_elapsed","%","88.0"\n'
            '"0","ampere_sgemm_128x128_tn","smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct","%","9.0"\n'
            '"1","vectorized_elementwise_kernel","sm__warps_active.avg.pct_of_peak_sustained_active","%","12.0"\n'
            '"1","vectorized_elementwise_kernel","gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed","%","5.0"\n'
            '"1","vectorized_elementwise_kernel","smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct","%","10.0"\n'
        )
        parsed = runner.parse_ncu_csv_metrics(multi_kernel_csv)
        self.assertEqual(parsed["sm_occupancy_pct"], 84.0)
        self.assertEqual(parsed["dram_throughput_pct"], 72.0)
        self.assertEqual(parsed["achieved_tflops"], 120.0)
        self.assertEqual(parsed["warp_stall_long_scoreboard_pct"], 9.0)

        # Filtro explicito seleciona apenas o kernel correspondente sem herdar metricas do ID=0.
        filtered = runner.parse_ncu_csv_metrics(
            multi_kernel_csv, kernel_filter="vectorized_elementwise"
        )
        self.assertEqual(filtered["sm_occupancy_pct"], 12.0)
        self.assertEqual(filtered["dram_throughput_pct"], 5.0)
        self.assertEqual(filtered["warp_stall_long_scoreboard_pct"], 10.0)
        self.assertNotIn("achieved_tflops", filtered)

        # Filtro que nao casa nenhum kernel deve falhar fail-closed.
        with self.assertRaises(runner.ValidationError) as ctx:
            runner.parse_ncu_csv_metrics(multi_kernel_csv, kernel_filter="kernel_inexistente")
        self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # Tambem suporta saida larga real de `ncu --import <rep> --csv --page raw` com linha de unidades.
        raw_page_csv = (
            '"ID","Kernel Name","sm__warps_active.avg.pct_of_peak_sustained_active",'
            '"gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed",'
            '"sm__throughput.avg.pct_of_peak_sustained_elapsed",'
            '"smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct"\n'
            '"","","%","%","%","%"\n'
            '"0","curand_randn_kernel","15.0","8.0","6.0","22.0"\n'
            '"1","ampere_sgemm_128x128_tn","79.5","64.0","86.0","11.5"\n'
        )
        parsed_raw = runner.parse_ncu_csv_metrics(raw_page_csv)
        self.assertEqual(parsed_raw["sm_occupancy_pct"], 79.5)
        self.assertEqual(parsed_raw["dram_throughput_pct"], 64.0)
        self.assertEqual(parsed_raw["sm_throughput_pct"], 86.0)
        self.assertEqual(parsed_raw["warp_stall_long_scoreboard_pct"], 11.5)
        self.assertIn("achieved_tflops", parsed_raw)
        self.assertIsNone(parsed_raw["achieved_tflops"])

    def test_profile_mode_fails_closed_when_ncu_import_fails_or_returns_empty_csv(self) -> None:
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

        for scenario, import_rc, import_stdout, import_stderr in (
            ("nonzero_exit", 1, "", "ERR: corrupted ncu-rep"),
            ("empty_stdout", 0, "   \n", ""),
        ):
            with self.subTest(scenario=scenario):

                def fake_run(
                    cmd: list[str],
                    *,
                    _rc: int = import_rc,
                    _out: str = import_stdout,
                    _err: str = import_stderr,
                    **kwargs: object,
                ) -> mock.Mock:
                    proc = mock.Mock()
                    proc.returncode = 0
                    proc.stderr = ""
                    if cmd[0] == "git":
                        proc.stdout = "abcdef1234567890\n"
                    elif "--version" in cmd:
                        proc.stdout = f"{Path(cmd[0]).name} version 12.4.1\n"
                    elif cmd[0] == fake_paths["ncu"] and "-o" in cmd:
                        out_prefix = Path(cmd[cmd.index("-o") + 1])
                        Path(f"{out_prefix}.ncu-rep").write_bytes(b"NCU-REPORT-FIXTURE")
                        proc.stdout = "==PROF== Report generated\n"
                    elif cmd[0] == fake_paths["ncu"] and "--import" in cmd:
                        proc.returncode = _rc
                        proc.stdout = _out
                        proc.stderr = _err
                    elif cmd[0] == fake_paths["nsys"]:
                        out_prefix = Path(cmd[cmd.index("-o") + 1])
                        Path(f"{out_prefix}.nsys-rep").write_bytes(b"NSYS-REPORT-FIXTURE")
                        proc.stdout = "kernel_launch_overhead_us: 5.0\n"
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
                    with self.assertRaises(runner.ValidationError) as ctx:
                        runner.execute(
                            "profile",
                            Path(tmp) / f"profile_{scenario}",
                            None,
                            None,
                            profile_cmd=["python3", "-c", "print('ok')"],
                        )
                    self.assertIn("FAIL_CLOSED", str(ctx.exception))
                    self.assertIn("ncu --import", str(ctx.exception))

    def test_dockerfile_gpu_uses_cuda_devel_with_nsight_packages(self) -> None:
        dockerfile = (REPO_ROOT / "ops" / "gpu" / "Dockerfile.gpu").read_text(encoding="utf-8")
        self.assertIn("FROM nvidia/cuda:12.4.1-devel-ubuntu22.04", dockerfile)
        self.assertNotIn("nvidia/cuda:12.4.1-runtime-ubuntu22.04", dockerfile)
        self.assertIn("cuda-nsight-compute-12-4", dockerfile)
        self.assertIn("cuda-nsight-systems-12-4", dockerfile)

    def test_dockerfile_gpu_declares_healthcheck(self) -> None:
        dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
        self.assertIn("HEALTHCHECK ", dockerfile)
        self.assertIn("ops/gpu/run_gpu_validation.py", dockerfile)
        self.assertRegex(
            dockerfile,
            r"HEALTHCHECK\s+--interval=30s\s+--timeout=5s\s+--start-period=10s\s+--retries=3\s+CMD\s+",
        )

    def test_nsight_parser_does_not_treat_ffma_per_cycle_as_tflops(self) -> None:
        # Alias enganoso deve ser removido: FFMA/ciclo nao equivale a TFLOP/s.
        self.assertNotEqual(
            runner.NCU_METRIC_ALIASES.get(
                "sm__sass_thread_inst_executed_op_ffma_pred_on.sum.per_cycle_elapsed"
            ),
            "achieved_tflops",
        )

        # Sem clock SM (sm__cycles_elapsed.avg.per_second), achieved_tflops deve ficar None
        # e ffma_per_cycle deve ser registrado separadamente.
        csv_without_clock = (
            '"ID","Metric Name","Metric Unit","Metric Value"\n'
            '"0","sm__warps_active.avg.pct_of_peak_sustained_active","%","75.0"\n'
            '"0","gpu__dram_throughput.avg.pct_of_peak_sustained_elapsed","%","60.0"\n'
            '"0","sm__sass_thread_inst_executed_op_ffma_pred_on.sum.per_cycle_elapsed","inst/cycle","1024.0"\n'
            '"0","sm__throughput.avg.pct_of_peak_sustained_elapsed","%","82.5"\n'
            '"0","smsp__warp_issue_stalled_long_scoreboard_per_warp_active.pct","%","9.5"\n'
        )
        parsed_no_clock = runner.parse_ncu_csv_metrics(csv_without_clock)
        self.assertEqual(parsed_no_clock.get("ffma_per_cycle"), 1024.0)
        self.assertEqual(parsed_no_clock.get("sm_throughput_pct"), 82.5)
        self.assertIsNone(parsed_no_clock.get("achieved_tflops"))

        # Com clock SM presente, achieved_tflops = ffma_per_cycle * 2.0 * sm_clock_hz / 1e12.
        csv_with_clock = (
            csv_without_clock + '"0","sm__cycles_elapsed.avg.per_second","GHz","1.41"\n'
        )
        parsed_with_clock = runner.parse_ncu_csv_metrics(csv_with_clock)
        expected_tflops = round(1024.0 * 2.0 * 1.41e9 / 1e12, 4)
        self.assertEqual(parsed_with_clock.get("ffma_per_cycle"), 1024.0)
        self.assertEqual(parsed_with_clock.get("achieved_tflops"), expected_tflops)

        # Preflight de ERR_NVGPUCTRPERM deve detectar RmProfilingAdminOnly: 1 para usuario nao-root.
        with tempfile.TemporaryDirectory() as tmp:
            params_file = Path(tmp) / "params"
            params_file.write_text("RmProfilingAdminOnly: 1\n", encoding="utf-8")
            perm = runner.check_ncu_profiling_permissions(params_file, euid=10001)
            self.assertFalse(perm["allowed"])
            self.assertIn("ERR_NVGPUCTRPERM", perm["reason"])
            self.assertIn("NVreg_RestrictProfilingToAdminUsers=0", perm["reason"])

    def test_triton_autotune_configs_respect_shared_memory_budget_and_ieee_fp32(self) -> None:
        triton_path = REPO_ROOT / "ops" / "gpu" / "kernels" / "triton_matmul.py"
        triton_src = triton_path.read_text(encoding="utf-8")

        # tl.dot deve exigir input_precision="ieee" para evitar truncamento TF32 em fp32.
        self.assertIn('input_precision="ieee"', triton_src)
        # shared_mem_bytes em run_triton_parity nao pode usar multiplicador fixo "* 4".
        self.assertNotIn("(tile_m * tile_k + tile_k * tile_n) * 4 * num_stages", triton_src)
        self.assertIn("element_size()", triton_src)

        mod = runner.load_triton_matmul_module()
        self.assertLessEqual(mod.MAX_SHARED_MEM_BYTES_FP32, 99 * 1024)
        configs = mod.get_autotune_config_specs()
        self.assertGreaterEqual(len(configs), 4)
        for idx, cfg in enumerate(configs):
            smem_fp32 = mod.estimate_shared_mem_bytes(cfg, element_size=4)
            self.assertLessEqual(
                smem_fp32,
                mod.MAX_SHARED_MEM_BYTES_FP32,
                msg=f"config[{idx}] excede teto de shared memory fp32 ({smem_fp32} > {mod.MAX_SHARED_MEM_BYTES_FP32}): {cfg}",
            )

    def test_tiled_matmul_uses_64bit_indexing_and_dockerfile_installs_torch_triton(self) -> None:
        cu_path = REPO_ROOT / "ops" / "gpu" / "kernels" / "tiled_matmul.cu"
        cu_src = cu_path.read_text(encoding="utf-8")

        # Nao deve manter multiplicacoes int32 nos indices globais de A, B e C.
        self.assertNotIn("A[row * K + a_col]", cu_src)
        self.assertNotIn("B[b_row * N + col]", cu_src)
        self.assertNotIn("C[row * N + col]", cu_src)
        self.assertIn("static_cast<size_t>(row)", cu_src)
        self.assertIn("static_cast<size_t>(b_row)", cu_src)

        # Dockerfile.gpu deve instalar torch e triton versionados e documentar ERR_NVGPUCTRPERM.
        dockerfile = DOCKERFILE_PATH.read_text(encoding="utf-8")
        self.assertRegex(dockerfile, r"torch==[0-9]+\.[0-9]+|TORCH_VERSION=[0-9]+\.[0-9]+")
        self.assertRegex(dockerfile, r"triton==[0-9]+\.[0-9]+|TRITON_VERSION=[0-9]+\.[0-9]+")
        self.assertIn("ERR_NVGPUCTRPERM", dockerfile)
        self.assertIn("NVreg_RestrictProfilingToAdminUsers=0", dockerfile)

        # docker-compose.gpu.yml tambem deve documentar ERR_NVGPUCTRPERM / NVreg_RestrictProfilingToAdminUsers=0.
        compose = (REPO_ROOT / "ops" / "gpu" / "docker-compose.gpu.yml").read_text(encoding="utf-8")
        self.assertIn("ERR_NVGPUCTRPERM", compose)
        self.assertIn("NVreg_RestrictProfilingToAdminUsers=0", compose)

    def test_probe_gpu_topology_parses_nvlink_pcie_rdma_and_degrades_honestly(self) -> None:
        nvlink_rdma_topo = (
            "\tGPU0\tGPU1\tGPU2\tGPU3\tNIC0\tCPU Affinity\tNUMA Affinity\tGPU NUMA ID\n"
            "GPU0\t X \tNV12\tNV12\tNV12\tPIX\t0-31\t0\t\tN/A\n"
            "GPU1\tNV12\t X \tNV12\tNV12\tPIX\t0-31\t0\t\tN/A\n"
            "GPU2\tNV12\tNV12\t X \tNV12\tNODE\t32-63\t1\t\tN/A\n"
            "GPU3\tNV12\tNV12\tNV12\t X \tNODE\t32-63\t1\t\tN/A\n"
            "NIC0\tPIX\tPIX\tNODE\tNODE\t X \n\n"
            "Legend:\n\n"
            "  X    = Self\n"
            "  NV#  = Connection traversing a bonded set of # NVLinks\n"
        )
        parsed_nvlink = runner.parse_nvidia_smi_topo(nvlink_rdma_topo)
        self.assertTrue(parsed_nvlink["available"])
        self.assertEqual(parsed_nvlink["gpu_count"], 4)
        self.assertEqual(parsed_nvlink["interconnect_class"], "NVLink")
        self.assertTrue(parsed_nvlink["interconnects"]["nvlink"])
        self.assertFalse(parsed_nvlink["interconnects"]["nvswitch"])
        self.assertFalse(parsed_nvlink["interconnects"]["pcie"])
        self.assertTrue(parsed_nvlink["interconnects"]["rdma_ib"])
        self.assertEqual(parsed_nvlink["nvlink_links"], 6)
        self.assertEqual(parsed_nvlink["pcie_links"], 0)
        self.assertEqual(parsed_nvlink["rdma_devices"], ["NIC0"])
        self.assertEqual(parsed_nvlink["gpu_pair_links"]["GPU0-GPU1"], "NV12")

        nvswitch_topo = (
            "\tGPU0\tGPU1\tIB0\n"
            "GPU0\t X \tNVSwitch\tPIX\n"
            "GPU1\tNVSwitch\t X \tPIX\n"
            "IB0\tPIX\tPIX\t X \n"
        )
        parsed_nvswitch = runner.parse_nvidia_smi_topo(nvswitch_topo)
        self.assertTrue(parsed_nvswitch["available"])
        self.assertEqual(parsed_nvswitch["interconnect_class"], "NVSwitch")
        self.assertTrue(parsed_nvswitch["interconnects"]["nvswitch"])
        self.assertTrue(parsed_nvswitch["interconnects"]["nvlink"])
        self.assertTrue(parsed_nvswitch["interconnects"]["rdma_ib"])
        self.assertEqual(parsed_nvswitch["rdma_devices"], ["IB0"])

        pcie_topo = "\tGPU0\tGPU1\tCPU Affinity\nGPU0\t X \tPHB\t0-15\nGPU1\tPHB\t X \t0-15\n"
        parsed_pcie = runner.parse_nvidia_smi_topo(pcie_topo)
        self.assertTrue(parsed_pcie["available"])
        self.assertEqual(parsed_pcie["interconnect_class"], "PCIe")
        self.assertTrue(parsed_pcie["interconnects"]["pcie"])
        self.assertFalse(parsed_pcie["interconnects"]["nvlink"])
        self.assertFalse(parsed_pcie["interconnects"]["rdma_ib"])
        self.assertEqual(parsed_pcie["pcie_links"], 1)

        # Degradacao honesta quando nvidia-smi nao esta disponivel
        with mock.patch.object(runner.shutil, "which", return_value=None):
            degraded = runner.probe_gpu_topology()
        self.assertFalse(degraded["available"])
        self.assertEqual(degraded["gpu_count"], 0)
        self.assertEqual(degraded["interconnect_class"], "NONE")
        self.assertIn("nvidia-smi", degraded["reason"])

        # Integracao em collect_environment() com nvidia-smi topo -m mockado
        fake_topo_proc = subprocess.CompletedProcess(
            args=["/usr/bin/nvidia-smi", "topo", "-m"],
            returncode=0,
            stdout=nvlink_rdma_topo,
            stderr="",
        )
        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(
                runner.shutil,
                "which",
                side_effect=lambda name: "/usr/bin/nvidia-smi" if name == "nvidia-smi" else None,
            ),
            mock.patch.object(
                runner, "probe_gpu", return_value={"available": True, "gpus": [], "reason": "ok"}
            ),
            mock.patch.object(runner.subprocess, "run", return_value=fake_topo_proc),
        ):
            env = runner.collect_environment(Path(tmp))
        self.assertIn("gpu_topology", env)
        self.assertTrue(env["gpu_topology"]["available"])
        self.assertEqual(env["gpu_topology"]["interconnect_class"], "NVLink")
        self.assertEqual(env["gpu_topology"]["rdma_devices"], ["NIC0"])

    def test_nccl_collective_contract_rejects_invalid_and_permissive_inputs(self) -> None:
        valid_report = {
            "schema": "arkhe-nccl-collective/v1",
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
            "world_size": 4,
            "collectives": {
                "all_reduce": {
                    "busbw_gb_s": 148.2,
                    "algbw_gb_s": 98.8,
                    "latency_ms": 1.35,
                    "max_rank_ms": 1.44,
                    "median_rank_ms": 1.20,
                    "message_bytes": 134217728,
                    "iterations": 50,
                },
                "all_gather": {
                    "busbw_gb_s": 132.5,
                    "algbw_gb_s": 176.7,
                    "latency_ms": 1.52,
                    "max_rank_ms": 1.68,
                    "median_rank_ms": 1.40,
                    "message_bytes": 134217728,
                    "iterations": 50,
                },
            },
            "overlap_ratio": 0.72,
            "anti_deadlock": {
                "torch_nccl_async_error_handling": True,
                "nccl_timeout_sec": 600,
                "shm_size": "2gb",
            },
        }
        validated = runner.validate_nccl_collective_report(
            valid_report,
            min_overlap_ratio=0.5,
            max_straggler_ratio=1.5,
        )
        self.assertEqual(validated["schema"], "arkhe-nccl-collective/v1")

        # (a) Rejeita falta de all_reduce ou all_gather
        for missing_op in ("all_reduce", "all_gather"):
            broken = json.loads(json.dumps(valid_report))
            del broken["collectives"][missing_op]
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.validate_nccl_collective_report(broken)
            self.assertIn(missing_op, str(ctx.exception))

        # (b) Rejeita straggler_ratio acima do teto (1.80 > 1.50)
        high_straggler = json.loads(json.dumps(valid_report))
        high_straggler["collectives"]["all_reduce"]["max_rank_ms"] = 2.16
        high_straggler["collectives"]["all_reduce"]["median_rank_ms"] = 1.20
        with self.assertRaises(runner.ValidationError) as ctx:
            runner.validate_nccl_collective_report(high_straggler, max_straggler_ratio=1.5)
        self.assertIn("straggler_ratio", str(ctx.exception))

        # (c) Rejeita overlap_ratio fora de [0, 1] ou abaixo do piso configuravel
        for bad_overlap in (-0.01, 1.05, float("nan"), True):
            broken = json.loads(json.dumps(valid_report))
            broken["overlap_ratio"] = bad_overlap
            with self.assertRaises(runner.ValidationError):
                runner.validate_nccl_collective_report(broken)
        with self.assertRaises(runner.ValidationError) as ctx:
            runner.validate_nccl_collective_report(valid_report, min_overlap_ratio=0.8)
        self.assertIn("overlap_ratio", str(ctx.exception))

        # (d) Rejeita guardas anti-deadlock ausentes/desabilitadas ou timeout invalido
        bad_async = json.loads(json.dumps(valid_report))
        bad_async["anti_deadlock"]["torch_nccl_async_error_handling"] = False
        with self.assertRaises(runner.ValidationError) as ctx:
            runner.validate_nccl_collective_report(bad_async)
        self.assertIn("torch_nccl_async_error_handling", str(ctx.exception))

        for bad_timeout in (0, -10, 1801, float("inf"), True):
            bad_to = json.loads(json.dumps(valid_report))
            bad_to["anti_deadlock"]["nccl_timeout_sec"] = bad_timeout
            with self.assertRaises(runner.ValidationError):
                runner.validate_nccl_collective_report(bad_to)

        # Rejeita world_size < 2 e metricas <= 0
        bad_ws = json.loads(json.dumps(valid_report))
        bad_ws["world_size"] = 1
        with self.assertRaises(runner.ValidationError):
            runner.validate_nccl_collective_report(bad_ws)

        for metric_key in ("busbw_gb_s", "algbw_gb_s", "latency_ms"):
            bad_metric = json.loads(json.dumps(valid_report))
            bad_metric["collectives"]["all_gather"][metric_key] = 0.0
            with self.assertRaises(runner.ValidationError):
                runner.validate_nccl_collective_report(bad_metric)

        # (e) Rejeita JSON permissivo (chave duplicada / NaN) via load_strict_nccl_collective
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            raw_valid = json.dumps(valid_report)

            dup_path = tmp_path / "nccl_dup.json"
            dup_path.write_text(
                raw_valid.replace('"world_size": 4,', '"world_size": 4, "world_size": 8,', 1),
                encoding="utf-8",
            )
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_nccl_collective(dup_path)
            self.assertIn("duplicada", str(ctx.exception))

            nan_path = tmp_path / "nccl_nan.json"
            nan_path.write_text(
                raw_valid.replace('"overlap_ratio": 0.72', '"overlap_ratio": NaN', 1),
                encoding="utf-8",
            )
            with self.assertRaises(runner.ValidationError) as ctx:
                runner.load_strict_nccl_collective(nan_path)
            self.assertIn("nao finito", str(ctx.exception))

    def test_nccl_collective_report_accepted_in_probe_summary(self) -> None:
        valid_report = {
            "schema": "arkhe-nccl-collective/v1",
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
            "world_size": 8,
            "collectives": {
                "all_reduce": {
                    "busbw_gb_s": 210.0,
                    "algbw_gb_s": 120.0,
                    "latency_ms": 0.95,
                    "max_rank_ms": 1.05,
                    "median_rank_ms": 0.95,
                },
                "all_gather": {
                    "busbw_gb_s": 195.0,
                    "algbw_gb_s": 222.8,
                    "latency_ms": 1.02,
                    "max_rank_ms": 1.12,
                    "median_rank_ms": 1.00,
                },
            },
            "overlap_ratio": 0.65,
            "anti_deadlock": {
                "torch_nccl_async_error_handling": True,
                "nccl_timeout_sec": 300,
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            nccl_file = tmp_path / "nccl-collective.json"
            nccl_file.write_text(json.dumps(valid_report), encoding="utf-8")
            out = tmp_path / "probe-nccl"
            rc = runner.execute("probe", out, None, None, nccl_collective_path=nccl_file)
            self.assertEqual(rc, 0)
            summary = json.loads((out / "run-summary.json").read_text(encoding="utf-8"))
            self.assertTrue(summary["nccl_collective"]["provided"])
            self.assertTrue(summary["nccl_collective"]["validated"])
            self.assertEqual(summary["nccl_collective"]["schema"], "arkhe-nccl-collective/v1")
            self.assertEqual(summary["nccl_collective"]["world_size"], 8)
            self.assertEqual(
                summary["nccl_collective"]["sha256"],
                hashlib.sha256(nccl_file.read_bytes()).hexdigest(),
            )

    def test_docker_compose_gpu_enforces_shm_size_and_nccl_async_error_handling(self) -> None:
        compose = (REPO_ROOT / "ops" / "gpu" / "docker-compose.gpu.yml").read_text(encoding="utf-8")
        self.assertIn("shm_size: ${ARKHE_SHM_SIZE:-2gb}", compose)
        self.assertIn('TORCH_NCCL_ASYNC_ERROR_HANDLING: "1"', compose)

    def test_sha256_and_topology_regexes_reject_trailing_newline_and_zero_sha_with_and_without_arkhe_runtime(
        self,
    ) -> None:
        """Teste consumidor fail-first: SHA-256 SSOT/fallback e regexes de topologia \\A...\\Z sob python3 -O."""
        import os

        self.assertFalse(
            hasattr(runner, "SHA256_RE"),
            "SHA256_RE ad-hoc deve ser removido em favor de is_strict_sha256_hex (SSOT + fallback)",
        )

        base_manifest = json.loads(MANIFEST_EXAMPLE.read_text(encoding="utf-8"))
        for bad_weights_sha in ("a" * 64 + "\n", "0" * 64, "A" * 64, "a" * 63):
            broken_manifest = json.loads(json.dumps(base_manifest))
            broken_manifest["expected_weights_sha256"] = bad_weights_sha
            with self.subTest(expected_weights_sha256=bad_weights_sha):
                with self.assertRaises(runner.ValidationError):
                    runner.GpuEvalManifest.from_dict(broken_manifest)

        base_parity = runner.run_cpu_ref_matmul_parity(16, 16, 16)
        for bad_kernel_sha in ("b" * 64 + "\n", "0" * 64, "B" * 64, "b" * 63):
            broken_parity = dict(base_parity)
            broken_parity["kernel_sha256"] = bad_kernel_sha
            with self.subTest(kernel_sha256=bad_kernel_sha):
                with self.assertRaises(runner.ValidationError):
                    runner.validate_kernel_parity_record(broken_parity)

        for regex_attr, bad_tokens, good_tokens in (
            ("GPU_TOPO_DEV_RE", ("GPU0\n", "GPU1\r\n", "\nGPU0"), ("GPU0", "GPU15")),
            (
                "RDMA_TOPO_DEV_RE",
                ("NIC0\n", "IB0\n", "HCA1\n", "mlx5_0\n"),
                ("NIC0", "IB0", "HCA1", "mlx5_0"),
            ),
            ("NVLINK_TOKEN_RE", ("NV12\n", "nv4\r\n", "\nNV8"), ("NV12", "nv4")),
        ):
            pattern = getattr(runner, regex_attr)
            self.assertTrue(
                pattern.pattern.startswith(r"\A") and pattern.pattern.endswith(r"\Z"),
                msg=f"{regex_attr} deve usar ancoras \\A...\\Z, obtido {pattern.pattern!r}",
            )
            for bad_tok in bad_tokens:
                with self.subTest(regex=regex_attr, bad_token=bad_tok):
                    self.assertIsNone(pattern.match(bad_tok))
                    self.assertIsNone(pattern.fullmatch(bad_tok))
            for good_tok in good_tokens:
                with self.subTest(regex=regex_attr, good_token=good_tok):
                    self.assertIsNotNone(pattern.fullmatch(good_tok))

        self.assertFalse(runner._is_topo_device("GPU0\n"))
        self.assertFalse(runner._is_topo_device("NIC0\n"))
        self.assertFalse(runner._is_topo_device("mlx5_0\n"))

        runtime_dir = str(REPO_ROOT / "cognition" / "arkhe-runtime")
        probe_template = (
            "import importlib.util, json, pathlib, sys\n"
            "block_runtime = {block_runtime!r}\n"
            "if block_runtime:\n"
            "    class _BlockArkheRuntime:\n"
            "        def find_spec(self, fullname, path=None, target=None):\n"
            "            if fullname == 'arkhe_runtime' or fullname.startswith('arkhe_runtime.'):\n"
            "                raise ImportError('arkhe_runtime bloqueado para teste de fallback')\n"
            "            return None\n"
            "    sys.meta_path.insert(0, _BlockArkheRuntime())\n"
            "    sys.path = [p for p in sys.path if 'arkhe-runtime' not in p]\n"
            "else:\n"
            "    sys.path.insert(0, {runtime_dir!r})\n"
            "spec = importlib.util.spec_from_file_location('run_gpu_ssot_probe', pathlib.Path({runner_path!r}))\n"
            "if spec is None or spec.loader is None:\n"
            "    raise SystemExit('spec invalido')\n"
            "mod = importlib.util.module_from_spec(spec)\n"
            "sys.modules['run_gpu_ssot_probe'] = mod\n"
            "spec.loader.exec_module(mod)\n"
            "if hasattr(mod, 'SHA256_RE'):\n"
            "    raise SystemExit('SHA256_RE deveria ter sido removido')\n"
            "if block_runtime:\n"
            "    if getattr(mod, '_ssot_is_strict_sha256_hex', object()) is not None:\n"
            "        raise SystemExit('fallback deveria ter _ssot_is_strict_sha256_hex=None')\n"
            "else:\n"
            "    from arkhe_runtime.f01_jcs_core import is_strict_sha256_hex as ssot_sha\n"
            "    if getattr(mod, '_ssot_is_strict_sha256_hex', None) is not ssot_sha:\n"
            "        raise SystemExit('esperada delegacao direta a arkhe_runtime.f01_jcs_core.is_strict_sha256_hex')\n"
            "manifest = json.loads(pathlib.Path({manifest_path!r}).read_text(encoding='utf-8'))\n"
            "for bad_sha in ('a' * 64 + '\\n', '0' * 64):\n"
            "    m = dict(manifest)\n"
            "    m['expected_weights_sha256'] = bad_sha\n"
            "    try:\n"
            "        mod.GpuEvalManifest.from_dict(m)\n"
            "    except mod.ValidationError:\n"
            "        continue\n"
            "    raise SystemExit(f'expected_weights_sha256 invalido aceito: {{bad_sha!r}}')\n"
            "parity = mod.run_cpu_ref_matmul_parity(16, 16, 16)\n"
            "for bad_sha in ('b' * 64 + '\\n', '0' * 64):\n"
            "    p = dict(parity)\n"
            "    p['kernel_sha256'] = bad_sha\n"
            "    try:\n"
            "        mod.validate_kernel_parity_record(p)\n"
            "    except mod.ValidationError:\n"
            "        continue\n"
            "    raise SystemExit(f'kernel_sha256 invalido aceito: {{bad_sha!r}}')\n"
            "valid_parity = dict(parity)\n"
            "valid_parity['kernel_sha256'] = 'c' * 64\n"
            "mod.validate_kernel_parity_record(valid_parity)\n"
            "if mod.GPU_TOPO_DEV_RE.fullmatch('GPU0\\n') is not None:\n"
            "    raise SystemExit('GPU_TOPO_DEV_RE aceitou newline')\n"
            "if mod.RDMA_TOPO_DEV_RE.fullmatch('NIC0\\n') is not None:\n"
            "    raise SystemExit('RDMA_TOPO_DEV_RE aceitou newline')\n"
            "if mod.NVLINK_TOKEN_RE.fullmatch('NV12\\n') is not None:\n"
            "    raise SystemExit('NVLINK_TOKEN_RE aceitou newline')\n"
            "print('OK')\n"
        )

        for mode, block_runtime in (("with_arkhe_runtime", False), ("without_arkhe_runtime", True)):
            with self.subTest(mode=mode):
                env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
                if not block_runtime:
                    env["PYTHONPATH"] = runtime_dir
                probe = probe_template.format(
                    block_runtime=block_runtime,
                    runtime_dir=runtime_dir,
                    runner_path=str(RUNNER_PATH),
                    manifest_path=str(MANIFEST_EXAMPLE),
                )
                proc = subprocess.run(
                    [sys.executable, "-O", "-c", probe],
                    cwd="/tmp",
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"modo={mode} stdout={proc.stdout!r} stderr={proc.stderr!r}",
                )
                self.assertEqual(proc.stdout.strip(), "OK")

    def test_regexes_and_validators_reject_trailing_newline_and_zero_kernel_sha256(self) -> None:
        manifest = runner.load_strict_manifest(MANIFEST_EXAMPLE)
        manifest["expected_weights_sha256"] = ("a" * 64) + "\n"
        with self.assertRaises(runner.ValidationError):
            runner.GpuEvalManifest.from_dict(manifest)

        valid_parity = {
            "schema": "arkhe-gpu-kernel-parity/v1",
            "authority": False,
            "capability_demonstrated": False,
            "agi_established": False,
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
            "kernel_sha256": "b" * 64,
        }
        self.assertEqual(
            runner.validate_kernel_parity_record(valid_parity)["kernel_sha256"],
            "b" * 64,
        )
        for bad_ksha in (("b" * 64) + "\n", "0" * 64):
            with self.subTest(kernel_sha256=bad_ksha):
                bad_parity = dict(valid_parity, kernel_sha256=bad_ksha)
                with self.assertRaises(runner.ValidationError):
                    runner.validate_kernel_parity_record(bad_parity)

        self.assertTrue(runner.is_strict_sha256_hex("a" * 64, allow_zero=False))
        self.assertFalse(runner.is_strict_sha256_hex(("a" * 64) + "\n", allow_zero=False))
        self.assertFalse(runner.is_strict_sha256_hex("0" * 64, allow_zero=False))

        for regex, valid_tok, trailing_nl_tok in (
            (runner.GPU_TOPO_DEV_RE, "GPU0", "GPU0\n"),
            (runner.RDMA_TOPO_DEV_RE, "NIC0", "NIC0\n"),
            (runner.NVLINK_TOKEN_RE, "NV12", "NV12\n"),
        ):
            with self.subTest(token=trailing_nl_tok):
                self.assertIsNotNone(regex.fullmatch(valid_tok))
                self.assertIsNone(regex.match(trailing_nl_tok))
                self.assertIsNone(regex.fullmatch(trailing_nl_tok))

        self.assertTrue(runner._is_topo_device("GPU0"))
        self.assertTrue(runner._is_topo_device("NIC0"))
        self.assertFalse(runner._is_topo_device("GPU0\n"))
        self.assertFalse(runner._is_topo_device("NIC0\n"))


if __name__ == "__main__":
    unittest.main()

"""Regression and fail-closed tests for triage review verification and evaluation scripts."""

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evaluate_triage  # noqa: E402
import prepare_triage_review  # noqa: E402

EXPECTED_RUNNER_SHA256 = "b02edda4cf00a6ec98af2533a966fe78f923f11f4496e9c6960d3be7e88835aa"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _rehash_package_manifest(package: Path) -> None:
    manifest_path = package / "package-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    for rel_name in list(manifest["package_sha256"]):
        manifest["package_sha256"][rel_name] = _sha256(package / rel_name)
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


class PrepareTriageReviewTests(unittest.TestCase):
    def _copy_run(self) -> tuple[Path, Path]:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        run_copy = Path(temp.name) / "run-01"
        shutil.copytree(prepare_triage_review.RUN, run_copy)
        return run_copy, run_copy / "review-package"

    def _run_verify_optimized(
        self, run_dir: Path, package_dir: Path
    ) -> subprocess.CompletedProcess:
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import prepare_triage_review as m; "
            f"m.verify(Path({str(run_dir)!r}), Path({str(package_dir)!r}))"
        )
        return subprocess.run(
            [sys.executable, "-O", "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_no_assert_statements_in_triage_scripts(self):
        for script_name in ("prepare_triage_review.py", "evaluate_triage.py"):
            script_path = SCRIPTS_DIR / script_name
            tree = ast.parse(script_path.read_text(encoding="utf-8"))
            assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                assert_lines,
                [],
                f"{script_name} must not use assert statements (found at lines {assert_lines})",
            )

    def test_real_run_01_runner_seal_and_verify_pass(self):
        runner_path = prepare_triage_review.RUN / "runner.py"
        self.assertEqual(_sha256(runner_path), EXPECTED_RUNNER_SHA256)
        prepare_triage_review.verify(
            prepare_triage_review.RUN, prepare_triage_review.RUN / "review-package"
        )
        proc = self._run_verify_optimized(
            prepare_triage_review.RUN, prepare_triage_review.RUN / "review-package"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("PASS:", proc.stdout)

    def test_source_sha256_tampering_raises_value_error_under_opt(self):
        manifest = json.loads(
            (prepare_triage_review.RUN / "review-package/package-manifest.json").read_text(
                encoding="utf-8-sig"
            )
        )
        for name in manifest["source_sha256"]:
            with self.subTest(source=name):
                run_copy, package_copy = self._copy_run()
                manifest_path = package_copy / "package-manifest.json"
                data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
                data["source_sha256"][name] = "0" * 64
                manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

                with self.assertRaises(ValueError):
                    prepare_triage_review.verify(run_copy, package_copy)

                proc = self._run_verify_optimized(run_copy, package_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_package_sha256_tampering_raises_value_error_under_opt(self):
        manifest = json.loads(
            (prepare_triage_review.RUN / "review-package/package-manifest.json").read_text(
                encoding="utf-8-sig"
            )
        )
        for name in manifest["package_sha256"]:
            with self.subTest(package_file=name):
                run_copy, package_copy = self._copy_run()
                manifest_path = package_copy / "package-manifest.json"
                data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
                data["package_sha256"][name] = "f" * 64
                manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

                with self.assertRaises(ValueError):
                    prepare_triage_review.verify(run_copy, package_copy)

                proc = self._run_verify_optimized(run_copy, package_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_tampered_dataset_json_raises_value_error_under_opt(self):
        mutations = [
            (
                "extra_key",
                lambda d: d["cases"][0].__setitem__("expected_support", True),
            ),
            (
                "body_mismatch",
                lambda d: d["cases"][0].__setitem__("body", "tampered body"),
            ),
            (
                "duplicate_id",
                lambda d: d["cases"][1].__setitem__("id", d["cases"][0]["id"]),
            ),
            (
                "wrong_case_count",
                lambda d: d["cases"].pop(),
            ),
        ]
        for label, mutate in mutations:
            with self.subTest(mutation=label):
                run_copy, package_copy = self._copy_run()
                dataset_path = package_copy / "dataset.json"
                data = json.loads(dataset_path.read_text(encoding="utf-8-sig"))
                mutate(data)
                dataset_path.write_text(
                    json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                )
                _rehash_package_manifest(package_copy)

                with self.assertRaises(ValueError):
                    prepare_triage_review.verify(run_copy, package_copy)

                proc = self._run_verify_optimized(run_copy, package_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_tampered_labels_sealed_json_raises_value_error_under_opt(self):
        mutations = [
            (
                "id_mismatch",
                lambda d: d["cases"][0].__setitem__("id", "case-99"),
            ),
            (
                "expected_support_flipped",
                lambda d: d["cases"][0].__setitem__(
                    "expected_support", not d["cases"][0]["expected_support"]
                ),
            ),
        ]
        for label, mutate in mutations:
            with self.subTest(mutation=label):
                run_copy, package_copy = self._copy_run()
                labels_path = package_copy / "labels-sealed.json"
                data = json.loads(labels_path.read_text(encoding="utf-8-sig"))
                mutate(data)
                labels_path.write_text(
                    json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                )
                _rehash_package_manifest(package_copy)

                with self.assertRaises(ValueError):
                    prepare_triage_review.verify(run_copy, package_copy)

                proc = self._run_verify_optimized(run_copy, package_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_tampered_analysis_txt_raises_value_error_under_opt(self):
        run_copy, package_copy = self._copy_run()
        analysis_path = package_copy / "origin-corrected-blind/analysis.txt"
        analysis_path.write_text("tampered analysis\n", encoding="utf-8")
        _rehash_package_manifest(package_copy)

        with self.assertRaises(ValueError):
            prepare_triage_review.verify(run_copy, package_copy)

        proc = self._run_verify_optimized(run_copy, package_copy)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ValueError", proc.stderr)

    def test_tampered_stdout_raw_json_raises_value_error_under_opt(self):
        run_copy, package_copy = self._copy_run()
        stdout_raw_path = package_copy / "origin-corrected-blind/stdout-raw.json"
        stdout_raw_path.write_bytes(stdout_raw_path.read_bytes() + b"\n")
        _rehash_package_manifest(package_copy)

        with self.assertRaises(ValueError):
            prepare_triage_review.verify(run_copy, package_copy)

        proc = self._run_verify_optimized(run_copy, package_copy)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ValueError", proc.stderr)

    def test_prepare_rejects_tampered_historical_manifest_under_opt(self):
        run_copy, package_copy = self._copy_run()
        shutil.rmtree(package_copy)
        manifest_path = run_copy / "manifest.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        data["runner_sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

        with self.assertRaises(ValueError):
            prepare_triage_review.prepare(run_copy, package_copy)


class EvaluateTriageExplicitChecksTests(unittest.TestCase):
    def _write_dataset_and_config(self, root: Path, cases: list[dict]) -> tuple[Path, Path]:
        dataset_path = root / "dataset.json"
        dataset_path.write_text(json.dumps({"cases": cases}), encoding="utf-8")
        config_path = root / "config.json"
        config_path.write_text(
            json.dumps(
                {
                    "model": "test-model",
                    "model_digest": "sha256:expected",
                    "timeout_seconds": 5,
                }
            ),
            encoding="utf-8",
        )
        return dataset_path, config_path

    def test_duplicate_case_ids_and_non_bool_expected_support_raise_value_error(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            base_case = {
                "id": "case-1",
                "severity": "High",
                "title": "T",
                "body": "B",
                "family": "F",
                "rationale": "R",
                "expected_support": True,
            }
            for name, cases in (
                ("duplicate_id", [base_case, dict(base_case)]),
                ("non_bool_expected", [{**base_case, "expected_support": 1}]),
            ):
                with self.subTest(case=name):
                    dataset_path, config_path = self._write_dataset_and_config(root, cases)
                    output_dir = root / f"out-{name}"
                    argv = [
                        "evaluate_triage.py",
                        "--dataset",
                        str(dataset_path),
                        "--config",
                        str(config_path),
                        "--output",
                        str(output_dir),
                    ]
                    with mock.patch.object(sys, "argv", argv):
                        with self.assertRaises(ValueError):
                            evaluate_triage.main()

    def test_invalid_cli_payload_marks_error_even_under_opt(self):
        bad_payloads = [
            (
                "bad_status",
                {
                    "status": "TRUSTED_OVERRIDE",
                    "provider": {"model_digest": "sha256:expected"},
                    "assessment": {
                        "supports_proposal": True,
                        "reason": "ok",
                        "confidence_bps": 9000,
                    },
                },
            ),
            (
                "bad_digest",
                {
                    "status": "UNTRUSTED_PROPOSAL",
                    "provider": {"model_digest": "sha256:wrong"},
                    "assessment": {
                        "supports_proposal": True,
                        "reason": "ok",
                        "confidence_bps": 9000,
                    },
                },
            ),
            (
                "non_bool_prediction",
                {
                    "status": "UNTRUSTED_PROPOSAL",
                    "provider": {"model_digest": "sha256:expected"},
                    "assessment": {
                        "supports_proposal": "yes",
                        "reason": "ok",
                        "confidence_bps": 9000,
                    },
                },
            ),
        ]
        for label, payload in bad_payloads:
            with self.subTest(payload=label):
                with tempfile.TemporaryDirectory() as temp_dir:
                    root = Path(temp_dir)
                    bin_rel = (
                        "target/debug/ollama_triage.exe"
                        if os.name == "nt"
                        else "target/debug/ollama_triage"
                    )
                    fake_bin = root / bin_rel
                    fake_bin.parent.mkdir(parents=True, exist_ok=True)
                    fake_bin.write_bytes(b"fake-binary")

                    cases = [
                        {
                            "id": "case-1",
                            "severity": "High",
                            "title": "T",
                            "body": "B",
                            "family": "F",
                            "rationale": "R",
                            "expected_support": True,
                        }
                    ]
                    dataset_path, config_path = self._write_dataset_and_config(root, cases)
                    output_dir = root / "out"
                    argv = [
                        "evaluate_triage.py",
                        "--dataset",
                        str(dataset_path),
                        "--config",
                        str(config_path),
                        "--output",
                        str(output_dir),
                    ]
                    fake_completed = subprocess.CompletedProcess(
                        args=[str(fake_bin)],
                        returncode=0,
                        stdout=json.dumps(payload),
                        stderr="",
                    )
                    with (
                        mock.patch.object(evaluate_triage, "ROOT", root),
                        mock.patch.object(sys, "argv", argv),
                        mock.patch.object(subprocess, "run", return_value=fake_completed),
                    ):
                        evaluate_triage.main()

                    results = json.loads((output_dir / "results.json").read_text(encoding="utf-8"))
                    self.assertEqual(results["cases"][0]["outcome"], "ERROR")
                    self.assertIn("error", results["cases"][0])


if __name__ == "__main__":
    unittest.main()

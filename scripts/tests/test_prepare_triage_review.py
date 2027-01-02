"""Regression and fail-closed tests for triage review integrity under python -O."""

import ast
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_triage_candidates  # noqa: E402
import evaluate_triage  # noqa: E402
import prepare_triage_review  # noqa: E402
import summarize_triage_run  # noqa: E402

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


def _run_python_optimize(code: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-O", "-c", code],
        cwd=cwd or prepare_triage_review.ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class TriageReviewIntegrityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp_root = Path(self.temp.name)

    def _copy_run01(self, include_review_package: bool = True) -> tuple[Path, Path]:
        dest = self.tmp_root / "run-01"
        ignore = None if include_review_package else shutil.ignore_patterns("review-package")
        shutil.copytree(prepare_triage_review.RUN, dest, ignore=ignore)
        return dest, dest / "review-package"

    def _copy_run_fresh(self) -> tuple[Path, Path]:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        run_copy = Path(temp.name) / "run-01"
        shutil.copytree(prepare_triage_review.RUN, run_copy)
        return run_copy, run_copy / "review-package"

    def _run_verify_optimized(
        self, run_dir: Path, package_dir: Path
    ) -> subprocess.CompletedProcess[str]:
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import prepare_triage_review as m; "
            f"m.verify(Path({str(run_dir)!r}), Path({str(package_dir)!r}))"
        )
        return _run_python_optimize(code)

    def test_no_runtime_assert_statements_in_triage_scripts(self) -> None:
        for script_name in (
            "prepare_triage_review.py",
            "evaluate_triage.py",
            "summarize_triage_run.py",
            "check_triage_candidates.py",
        ):
            script_path = SCRIPTS_DIR / script_name
            tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
            assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
            self.assertEqual(
                assert_lines,
                [],
                f"{script_name} still contains runtime assert statements at lines {assert_lines}",
            )

    def test_require_helper_contract_under_optimize(self) -> None:
        prepare_triage_review._require(True, "should not raise")
        evaluate_triage._require(True, "should not raise")
        with self.assertRaisesRegex(ValueError, "prepare-failure"):
            prepare_triage_review._require(False, "prepare-failure")
        with self.assertRaisesRegex(ValueError, "evaluate-failure"):
            evaluate_triage._require(False, "evaluate-failure")

    def test_real_run01_verify_and_runner_sha256_under_optimize(self) -> None:
        run_dir = prepare_triage_review.RUN
        manifest = prepare_triage_review.load(run_dir / "manifest.json")
        self.assertEqual(
            prepare_triage_review.sha(run_dir / "runner.py"),
            EXPECTED_RUNNER_SHA256,
            "Historical run-01/runner.py SHA-256 must match sealed digest",
        )
        self.assertEqual(
            prepare_triage_review.sha(run_dir / "runner.py"),
            manifest["runner_sha256"],
            "Historical run-01/runner.py SHA-256 must match run-01/manifest.json",
        )
        proc = subprocess.run(
            [sys.executable, "-O", str(SCRIPTS_DIR / "prepare_triage_review.py"), "--verify"],
            cwd=prepare_triage_review.ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertEqual(
            proc.returncode,
            0,
            f"--verify under python -O failed: stdout={proc.stdout!r} stderr={proc.stderr!r}",
        )
        self.assertIn("PASS: 12 cases", proc.stdout)

    def test_verify_rejects_tampered_source_runner_under_optimize(self) -> None:
        run_dir, package_dir = self._copy_run01(include_review_package=True)
        with (run_dir / "runner.py").open("a", encoding="utf-8") as stream:
            stream.write("\n# tampered\n")
        proc = self._run_verify_optimized(run_dir, package_dir)
        self.assertNotEqual(proc.returncode, 0, "verify() must fail closed under python -O")
        self.assertIn("ValueError", proc.stderr)
        self.assertIn("Historical source changed: runner.py", proc.stderr)

    def test_verify_rejects_tampered_package_file_under_optimize(self) -> None:
        run_dir, package_dir = self._copy_run01(include_review_package=True)
        with (package_dir / "README.md").open("a", encoding="utf-8") as stream:
            stream.write("\ntampered\n")
        proc = self._run_verify_optimized(run_dir, package_dir)
        self.assertNotEqual(proc.returncode, 0, "verify() must fail closed on package tamper")
        self.assertIn("ValueError", proc.stderr)
        self.assertIn("Package changed: README.md", proc.stderr)

    def test_source_sha256_tampering_raises_value_error_under_opt(self) -> None:
        manifest = json.loads(
            (prepare_triage_review.RUN / "review-package/package-manifest.json").read_text(
                encoding="utf-8-sig"
            )
        )
        for name in manifest["source_sha256"]:
            with self.subTest(source=name):
                run_copy, package_copy = self._copy_run_fresh()
                manifest_path = package_copy / "package-manifest.json"
                data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
                data["source_sha256"][name] = "0" * 64
                manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

                with self.assertRaises(ValueError):
                    prepare_triage_review.verify(run_copy, package_copy)

                proc = self._run_verify_optimized(run_copy, package_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_package_sha256_tampering_raises_value_error_under_opt(self) -> None:
        manifest = json.loads(
            (prepare_triage_review.RUN / "review-package/package-manifest.json").read_text(
                encoding="utf-8-sig"
            )
        )
        for name in manifest["package_sha256"]:
            with self.subTest(package_file=name):
                run_copy, package_copy = self._copy_run_fresh()
                manifest_path = package_copy / "package-manifest.json"
                data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
                data["package_sha256"][name] = "f" * 64
                manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

                with self.assertRaises(ValueError):
                    prepare_triage_review.verify(run_copy, package_copy)

                proc = self._run_verify_optimized(run_copy, package_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_verify_rejects_leaked_label_field_even_with_resigned_manifest_under_optimize(
        self,
    ) -> None:
        run_dir, package_dir = self._copy_run01(include_review_package=True)
        dataset_path = package_dir / "dataset.json"
        dataset = prepare_triage_review.load(dataset_path)
        dataset["cases"][0]["expected_support"] = True
        prepare_triage_review.write(dataset_path, dataset)

        manifest_path = package_dir / "package-manifest.json"
        manifest = prepare_triage_review.load(manifest_path)
        manifest["package_sha256"]["dataset.json"] = prepare_triage_review.sha(dataset_path)
        prepare_triage_review.write(manifest_path, manifest)

        proc = self._run_verify_optimized(run_dir, package_dir)
        self.assertNotEqual(proc.returncode, 0, "verify() must reject leaked fields under -O")
        self.assertIn("ValueError", proc.stderr)
        self.assertIn("Unexpected fields", proc.stderr)

    def test_tampered_dataset_json_raises_value_error_under_opt(self) -> None:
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
                run_copy, package_copy = self._copy_run_fresh()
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

    def test_tampered_labels_sealed_json_raises_value_error_under_opt(self) -> None:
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
                run_copy, package_copy = self._copy_run_fresh()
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

    def test_tampered_analysis_txt_raises_value_error_under_opt(self) -> None:
        run_copy, package_copy = self._copy_run_fresh()
        analysis_path = package_copy / "origin-corrected-blind/analysis.txt"
        analysis_path.write_text("tampered analysis\n", encoding="utf-8")
        _rehash_package_manifest(package_copy)

        with self.assertRaises(ValueError):
            prepare_triage_review.verify(run_copy, package_copy)

        proc = self._run_verify_optimized(run_copy, package_copy)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ValueError", proc.stderr)

    def test_tampered_stdout_raw_json_raises_value_error_under_opt(self) -> None:
        run_copy, package_copy = self._copy_run_fresh()
        stdout_raw_path = package_copy / "origin-corrected-blind/stdout-raw.json"
        stdout_raw_path.write_bytes(stdout_raw_path.read_bytes() + b"\n")
        _rehash_package_manifest(package_copy)

        with self.assertRaises(ValueError):
            prepare_triage_review.verify(run_copy, package_copy)

        proc = self._run_verify_optimized(run_copy, package_copy)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ValueError", proc.stderr)

    def test_prepare_rejects_tampered_runner_and_roundtrips_clean_copy_under_optimize(self) -> None:
        run_dir, package_dir = self._copy_run01(include_review_package=False)
        with (run_dir / "runner.py").open("a", encoding="utf-8") as stream:
            stream.write("\n# tampered\n")
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import prepare_triage_review as m; "
            f"m.prepare(Path({str(run_dir)!r}), Path({str(package_dir)!r}))"
        )
        proc = _run_python_optimize(code)
        self.assertNotEqual(proc.returncode, 0, "prepare() must reject corrupted runner under -O")
        self.assertIn("ValueError", proc.stderr)

        clean_run = self.tmp_root / "run-01-clean"
        shutil.copytree(
            prepare_triage_review.RUN,
            clean_run,
            ignore=shutil.ignore_patterns("review-package"),
        )
        clean_pkg = clean_run / "review-package"
        roundtrip_code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import prepare_triage_review as m; "
            f"m.prepare(Path({str(clean_run)!r}), Path({str(clean_pkg)!r}))"
        )
        ok_proc = _run_python_optimize(roundtrip_code)
        self.assertEqual(
            ok_proc.returncode,
            0,
            f"prepare() on clean run-01 copy failed: stderr={ok_proc.stderr!r}",
        )
        self.assertIn("PASS: 12 cases", ok_proc.stdout)

    def test_prepare_rejects_tampered_historical_manifest_under_opt(self) -> None:
        run_copy, package_copy = self._copy_run_fresh()
        shutil.rmtree(package_copy)
        manifest_path = run_copy / "manifest.json"
        data = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        data["runner_sha256"] = "0" * 64
        manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

        with self.assertRaises(ValueError):
            prepare_triage_review.prepare(run_copy, package_copy)

    def test_evaluate_triage_rejects_invalid_dataset_under_optimize(self) -> None:
        config_path = self.tmp_root / "ollama.json"
        config_path.write_text(
            json.dumps(
                {
                    "model": "test-model",
                    "model_digest": "digest-1",
                    "timeout_seconds": 5,
                }
            ),
            encoding="utf-8",
        )
        dup_dataset = self.tmp_root / "dup-dataset.json"
        dup_dataset.write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "id": "dup-1",
                            "severity": "High",
                            "title": "t1",
                            "body": "b1",
                            "expected_support": True,
                            "family": "f",
                            "rationale": "r",
                        },
                        {
                            "id": "dup-1",
                            "severity": "High",
                            "title": "t2",
                            "body": "b2",
                            "expected_support": False,
                            "family": "f",
                            "rationale": "r",
                        },
                    ]
                }
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(SCRIPTS_DIR / "evaluate_triage.py"),
                "--dataset",
                str(dup_dataset),
                "--config",
                str(config_path),
                "--output",
                str(self.tmp_root / "out-dup"),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ValueError", proc.stderr)

        non_bool_dataset = self.tmp_root / "non-bool-dataset.json"
        non_bool_dataset.write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "id": "case-1",
                            "severity": "High",
                            "title": "t1",
                            "body": "b1",
                            "expected_support": 1,
                            "family": "f",
                            "rationale": "r",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        proc_non_bool = subprocess.run(
            [
                sys.executable,
                "-O",
                str(SCRIPTS_DIR / "evaluate_triage.py"),
                "--dataset",
                str(non_bool_dataset),
                "--config",
                str(config_path),
                "--output",
                str(self.tmp_root / "out-non-bool"),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        self.assertNotEqual(proc_non_bool.returncode, 0)
        self.assertIn("ValueError", proc_non_bool.stderr)

    def test_evaluate_triage_marks_error_on_invalid_cli_payload_under_optimize(self) -> None:
        fake_root = self.tmp_root / "fake-root"
        bin_dir = fake_root / "target" / "debug"
        bin_dir.mkdir(parents=True)
        binary_path = bin_dir / ("ollama_triage.exe" if os.name == "nt" else "ollama_triage")
        binary_path.write_text(
            f"#!{sys.executable}\n"
            "import json\n"
            "print(json.dumps({\n"
            '  "status": "TAMPERED_STATUS",\n'
            '  "provider": {"model_digest": "wrong-digest"},\n'
            '  "assessment": {"supports_proposal": 1, "reason": "x", "confidence_bps": 5000},\n'
            "}))\n",
            encoding="utf-8",
        )
        binary_path.chmod(binary_path.stat().st_mode | stat.S_IXUSR)

        config_path = self.tmp_root / "ollama-cli.json"
        config_path.write_text(
            json.dumps(
                {
                    "model": "test-model",
                    "model_digest": "expected-digest",
                    "timeout_seconds": 5,
                }
            ),
            encoding="utf-8",
        )
        dataset_path = self.tmp_root / "single-case.json"
        dataset_path.write_text(
            json.dumps(
                {
                    "cases": [
                        {
                            "id": "case-1",
                            "severity": "High",
                            "title": "t1",
                            "body": "b1",
                            "expected_support": True,
                            "family": "f",
                            "rationale": "r",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        out_dir = self.tmp_root / "eval-out"
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import evaluate_triage as m; "
            f"m.ROOT = Path({str(fake_root)!r}); "
            "sys.argv = ['evaluate_triage.py', "
            f"'--dataset', {str(dataset_path)!r}, "
            f"'--config', {str(config_path)!r}, "
            f"'--output', {str(out_dir)!r}]; "
            "m.main()"
        )
        proc = _run_python_optimize(code, cwd=fake_root)
        self.assertEqual(proc.returncode, 0, f"evaluate_triage crashed: stderr={proc.stderr!r}")
        results = json.loads((out_dir / "results.json").read_text(encoding="utf-8"))
        self.assertEqual(results["metrics"]["ERROR"], 1)
        self.assertEqual(results["metrics"]["TP"], 0)
        self.assertEqual(results["cases"][0]["outcome"], "ERROR")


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

    def test_duplicate_case_ids_and_non_bool_expected_support_raise_value_error(self) -> None:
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

    def test_invalid_cli_payload_marks_error_even_under_opt(self) -> None:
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


class SummarizeTriageRunFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp_root = Path(self.temp.name)

    def _copy_run01(self) -> Path:
        dest = self.tmp_root / "run-01"
        shutil.copytree(summarize_triage_run.RUN, dest)
        return dest

    def _run_summarize_optimized(self, run_dir: Path) -> subprocess.CompletedProcess[str]:
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import summarize_triage_run as m; "
            f"m.verify_triage_run_summary(Path({str(run_dir)!r}))"
        )
        return _run_python_optimize(code)

    def test_clean_run01_succeeds_under_optimize(self) -> None:
        proc = self._run_summarize_optimized(summarize_triage_run.RUN)
        self.assertEqual(
            proc.returncode,
            0,
            f"verify_triage_run_summary failed on clean run-01 under -O: stderr={proc.stderr!r}",
        )

    def test_tampered_metrics_tp_raises_value_error_under_optimize(self) -> None:
        run_copy = self._copy_run01()
        results_path = run_copy / "results.json"
        data = json.loads(results_path.read_text(encoding="utf-8"))
        data["metrics"]["TP"] = data["metrics"]["TP"] + 1
        results_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        proc = self._run_summarize_optimized(run_copy)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_run_summary() must fail closed on tampered metrics['TP'] under -O",
        )
        self.assertIn("ValueError", proc.stderr)

    def test_tampered_case_outcome_raises_value_error_under_optimize(self) -> None:
        run_copy = self._copy_run01()
        results_path = run_copy / "results.json"
        data = json.loads(results_path.read_text(encoding="utf-8"))
        target = next(c for c in data["cases"] if c["exit_code"] == 0)
        target["outcome"] = "FP" if target["outcome"] != "FP" else "TP"
        results_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        proc = self._run_summarize_optimized(run_copy)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_run_summary() must fail closed on tampered case outcome under -O",
        )
        self.assertIn("ValueError", proc.stderr)

    def test_non_bool_prediction_raises_value_error_under_optimize(self) -> None:
        run_copy = self._copy_run01()
        results = json.loads((run_copy / "results.json").read_text(encoding="utf-8"))
        target_id = next(c["id"] for c in results["cases"] if c["exit_code"] == 0)
        stdout_path = run_copy / target_id / "stdout.txt"
        payload = json.loads(stdout_path.read_text(encoding="utf-8"))
        payload["assessment"]["supports_proposal"] = 1
        stdout_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

        proc = self._run_summarize_optimized(run_copy)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_run_summary() must fail closed on non-bool supports_proposal under -O",
        )
        self.assertIn("ValueError", proc.stderr)


class CheckTriageCandidatesFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp_root = Path(self.temp.name)

    def _prepare_candidate_root(
        self,
        *,
        profile_digest_override: str | None = None,
        registry_digest_override: str | None = None,
        verify_files_exit_code: int = 1,
    ) -> tuple[Path, Path]:
        fake_root = self.tmp_root / "candidate-root"
        src_profile = check_triage_candidates.ROOT / "governance/profiles/triage-report-v1"
        src_registry = check_triage_candidates.ROOT / "governance/trust-registry"
        dst_profile = fake_root / "governance/profiles/triage-report-v1"
        dst_registry = fake_root / "governance/trust-registry"
        dst_profile.mkdir(parents=True, exist_ok=True)
        dst_registry.mkdir(parents=True, exist_ok=True)

        for name in ("profile.json", "PROFILE-DIGEST.txt", "profile.sig.example.json"):
            shutil.copy2(src_profile / name, dst_profile / name)
        for name in ("public-keys.json", "REGISTRY-DIGEST.txt"):
            shutil.copy2(src_registry / name, dst_registry / name)

        expected_profile_digest = (
            (dst_profile / "PROFILE-DIGEST.txt").read_text(encoding="utf-8").strip()
        )
        expected_registry_digest = (
            (dst_registry / "REGISTRY-DIGEST.txt").read_text(encoding="utf-8").strip()
        )

        profile_digest = (
            profile_digest_override
            if profile_digest_override is not None
            else expected_profile_digest
        )
        registry_digest = (
            registry_digest_override
            if registry_digest_override is not None
            else expected_registry_digest
        )

        bin_dir = fake_root / "target/debug"
        bin_dir.mkdir(parents=True, exist_ok=True)
        fake_bin = bin_dir / ("triage_policy.exe" if os.name == "nt" else "triage_policy")
        fake_bin.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'profile-digest':\n"
            f"    print(json.dumps({{'profile_digest': {profile_digest!r}}}))\n"
            "    sys.exit(0)\n"
            "if cmd == 'registry-digest':\n"
            f"    print(json.dumps({{'registry_digest': {registry_digest!r}}}))\n"
            "    sys.exit(0)\n"
            "if cmd == 'verify-files':\n"
            f"    sys.exit({verify_files_exit_code})\n"
            "sys.exit(2)\n",
            encoding="utf-8",
        )
        fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
        return fake_root, fake_bin

    def _run_check_optimized(self, root: Path, binary: Path) -> subprocess.CompletedProcess[str]:
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import check_triage_candidates as m; "
            f"m.verify_triage_candidates(Path({str(root)!r}), Path({str(binary)!r}))"
        )
        return _run_python_optimize(code, cwd=root)

    def test_valid_unsigned_candidate_succeeds_under_optimize(self) -> None:
        fake_root, fake_bin = self._prepare_candidate_root()
        proc = self._run_check_optimized(fake_root, fake_bin)
        self.assertEqual(
            proc.returncode,
            0,
            f"verify_triage_candidates failed on valid unsigned candidate under -O: stderr={proc.stderr!r}",
        )

    def test_divergent_digest_raises_value_error_under_optimize(self) -> None:
        fake_root, fake_bin = self._prepare_candidate_root(profile_digest_override="0" * 64)
        proc = self._run_check_optimized(fake_root, fake_bin)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_candidates() must fail closed on divergent digest under -O",
        )
        self.assertIn("ValueError", proc.stderr)

    def test_unsigned_candidate_accepted_raises_value_error_under_optimize(self) -> None:
        fake_root, fake_bin = self._prepare_candidate_root(verify_files_exit_code=0)
        proc = self._run_check_optimized(fake_root, fake_bin)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_candidates() must fail closed when verify-files returns 0 under -O",
        )
        self.assertIn("ValueError", proc.stderr)

    def test_unexpected_signature_files_and_invalid_registry_raise_value_error_under_optimize(
        self,
    ) -> None:
        for case_name in ("profile_sig", "registry_sig", "non_empty_keys", "low_threshold"):
            with self.subTest(case=case_name):
                temp_sub = tempfile.TemporaryDirectory()
                self.addCleanup(temp_sub.cleanup)
                old_tmp = self.tmp_root
                self.tmp_root = Path(temp_sub.name)
                try:
                    fake_root, fake_bin = self._prepare_candidate_root()
                finally:
                    self.tmp_root = old_tmp

                profile_dir = fake_root / "governance/profiles/triage-report-v1"
                registry_dir = fake_root / "governance/trust-registry"
                if case_name == "profile_sig":
                    (profile_dir / "profile.sig").write_text("{}", encoding="utf-8")
                elif case_name == "registry_sig":
                    (registry_dir / "public-keys.sig").write_text("{}", encoding="utf-8")
                elif case_name == "non_empty_keys":
                    reg_path = registry_dir / "public-keys.json"
                    reg = json.loads(reg_path.read_text(encoding="utf-8"))
                    reg["keys"] = [{"id": "k1"}]
                    reg_path.write_text(json.dumps(reg), encoding="utf-8")
                elif case_name == "low_threshold":
                    reg_path = registry_dir / "public-keys.json"
                    reg = json.loads(reg_path.read_text(encoding="utf-8"))
                    reg["threshold"] = 1
                    reg_path.write_text(json.dumps(reg), encoding="utf-8")

                proc = self._run_check_optimized(fake_root, fake_bin)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)


if __name__ == "__main__":
    unittest.main()

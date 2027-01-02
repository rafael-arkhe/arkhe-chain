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


class SummarizeTriageRunExplicitChecksTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp_root = Path(self.temp.name)

    def _copy_run01(self) -> Path:
        dest = self.tmp_root / "run-01"
        shutil.copytree(summarize_triage_run.RUN, dest)
        return dest

    def _run_summary_optimized(self, run_dir: Path) -> subprocess.CompletedProcess[str]:
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import summarize_triage_run as m; "
            f"m.verify_triage_run_summary(Path({str(run_dir)!r}))"
        )
        return _run_python_optimize(code)

    def test_verify_triage_run_summary_real_run01_under_optimize(self) -> None:
        proc = self._run_summary_optimized(summarize_triage_run.RUN)
        self.assertEqual(
            proc.returncode,
            0,
            f"verify_triage_run_summary(RUN) failed under -O: stderr={proc.stderr!r}",
        )
        summary = summarize_triage_run.verify_triage_run_summary(summarize_triage_run.RUN)
        self.assertIn("independently_recomputed_counts", summary)

    def test_verify_triage_run_summary_rejects_non_bool_prediction_under_optimize(self) -> None:
        run_dir = self._copy_run01()
        recorded = json.loads((run_dir / "results.json").read_text(encoding="utf-8"))
        first_ok = next(r for r in recorded["cases"] if r["exit_code"] == 0)
        stdout_path = run_dir / first_ok["id"] / "stdout.txt"
        payload = json.loads(stdout_path.read_text(encoding="utf-8"))
        payload["assessment"]["supports_proposal"] = 1
        stdout_path.write_text(json.dumps(payload), encoding="utf-8")

        proc = self._run_summary_optimized(run_dir)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_run_summary must reject non-bool supports_proposal under python -O",
        )
        self.assertIn("ValueError", proc.stderr)

    def test_verify_triage_run_summary_rejects_outcome_mismatch_under_optimize(self) -> None:
        run_dir = self._copy_run01()
        results_path = run_dir / "results.json"
        recorded = json.loads(results_path.read_text(encoding="utf-8"))
        first_ok = next(r for r in recorded["cases"] if r["exit_code"] == 0)
        first_ok["outcome"] = "FP" if first_ok["outcome"] != "FP" else "FN"
        results_path.write_text(json.dumps(recorded, indent=2), encoding="utf-8")

        proc = self._run_summary_optimized(run_dir)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_run_summary must reject outcome mismatch under python -O",
        )
        self.assertIn("ValueError", proc.stderr)

    def test_verify_triage_run_summary_rejects_metrics_mismatch_under_optimize(self) -> None:
        run_dir = self._copy_run01()
        results_path = run_dir / "results.json"
        recorded = json.loads(results_path.read_text(encoding="utf-8"))
        recorded["metrics"]["TP"] += 1
        results_path.write_text(json.dumps(recorded, indent=2), encoding="utf-8")

        proc = self._run_summary_optimized(run_dir)
        self.assertNotEqual(
            proc.returncode,
            0,
            "verify_triage_run_summary must reject metrics mismatch under python -O",
        )
        self.assertIn("ValueError", proc.stderr)


class CheckTriageCandidatesExplicitChecksTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp_root = Path(self.temp.name)

    def _build_fake_workspace(
        self,
        *,
        profile_digest: str = "a" * 64,
        registry_digest: str = "b" * 64,
        reported_profile_digest: str | None = None,
        reported_registry_digest: str | None = None,
        verify_exit_code: int = 1,
        keys: list | None = None,
        threshold: int = 2,
        create_profile_sig: bool = False,
        create_registry_sig: bool = False,
    ) -> Path:
        root = self.tmp_root / f"ws-{len(list(self.tmp_root.iterdir()))}"
        profile = root / "governance/profiles/triage-report-v1"
        registry = root / "governance/trust-registry"
        bin_dir = root / "target/debug"
        profile.mkdir(parents=True)
        registry.mkdir(parents=True)
        bin_dir.mkdir(parents=True)

        (profile / "profile.json").write_text(
            json.dumps({"id": "triage-report-v1"}), encoding="utf-8"
        )
        (profile / "profile.sig.example.json").write_text(
            json.dumps({"signatures": []}), encoding="utf-8"
        )
        (profile / "PROFILE-DIGEST.txt").write_text(profile_digest + "\n", encoding="utf-8")
        if create_profile_sig:
            (profile / "profile.sig").write_text("unexpected-approval\n", encoding="utf-8")

        (registry / "public-keys.json").write_text(
            json.dumps({"keys": [] if keys is None else keys, "threshold": threshold}),
            encoding="utf-8",
        )
        (registry / "REGISTRY-DIGEST.txt").write_text(registry_digest + "\n", encoding="utf-8")
        if create_registry_sig:
            (registry / "public-keys.sig").write_text("unexpected-admin-sig\n", encoding="utf-8")

        rep_profile = profile_digest if reported_profile_digest is None else reported_profile_digest
        rep_registry = (
            registry_digest if reported_registry_digest is None else reported_registry_digest
        )
        binary = bin_dir / ("triage_policy.exe" if os.name == "nt" else "triage_policy")
        binary.write_text(
            f"#!{sys.executable}\n"
            "import json, sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'profile-digest':\n"
            f"    print(json.dumps({{'profile_digest': {rep_profile!r}}}))\n"
            "elif cmd == 'registry-digest':\n"
            f"    print(json.dumps({{'registry_digest': {rep_registry!r}}}))\n"
            "elif cmd == 'verify-files':\n"
            f"    sys.exit({verify_exit_code})\n"
            "else:\n"
            "    sys.exit(2)\n",
            encoding="utf-8",
        )
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR)
        return root

    def _run_candidates_optimized(self, root: Path) -> subprocess.CompletedProcess[str]:
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import check_triage_candidates as m; "
            f"print(m.verify_triage_candidates(Path({str(root)!r})))"
        )
        return _run_python_optimize(code, cwd=root)

    def test_verify_triage_candidates_valid_unprovisioned_passes_under_optimize(self) -> None:
        root = self._build_fake_workspace()
        proc = self._run_candidates_optimized(root)
        self.assertEqual(
            proc.returncode,
            0,
            f"verify_triage_candidates failed on valid workspace: stderr={proc.stderr!r}",
        )
        self.assertIn("PASS candidate identities match", proc.stdout)
        self.assertIn(
            "PASS candidate identities match",
            check_triage_candidates.verify_triage_candidates(root),
        )

    def test_verify_triage_candidates_rejects_all_failure_modes_under_optimize(self) -> None:
        failure_cases = [
            ("profile_digest_mismatch", {"reported_profile_digest": "f" * 64}),
            ("registry_digest_mismatch", {"reported_registry_digest": "f" * 64}),
            ("unexpected_profile_sig", {"create_profile_sig": True}),
            ("unexpected_registry_sig", {"create_registry_sig": True}),
            ("non_empty_registry_keys", {"keys": [{"id": "k1"}]}),
            ("low_registry_threshold", {"threshold": 1}),
            ("unsigned_candidate_accepted", {"verify_exit_code": 0}),
        ]
        for label, kwargs in failure_cases:
            with self.subTest(case=label):
                root = self._build_fake_workspace(**kwargs)
                proc = self._run_candidates_optimized(root)
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    f"verify_triage_candidates must fail closed for {label} under python -O",
                )
                self.assertIn("ValueError", proc.stderr)


class StrictJsonF01GuardTests(unittest.TestCase):
    TRIAGE_SCRIPTS = (
        "prepare_triage_review.py",
        "evaluate_triage.py",
        "summarize_triage_run.py",
        "check_triage_candidates.py",
    )

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp_root = Path(self.temp.name)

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

    def _run_summary_optimized(self, run_dir: Path) -> subprocess.CompletedProcess[str]:
        code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {str(SCRIPTS_DIR)!r}); "
            "import summarize_triage_run as m; "
            f"m.verify_triage_run_summary(Path({str(run_dir)!r}))"
        )
        return _run_python_optimize(code)

    def test_parse_strict_json_rejects_duplicate_nfc_nonfinite_and_surrogates(self) -> None:
        self.assertEqual(
            prepare_triage_review.parse_strict_json('{"ok": [1, true, null]}'),
            {"ok": [1, True, None]},
        )
        self.assertEqual(prepare_triage_review.parse_strict_json("[1, 2, 3]"), [1, 2, 3])

        invalid_payloads = [
            ("duplicate_key", '{"expected_support": false, "expected_support": true}'),
            ("nfc_collision_literal", '{"revis\u00e3o": 1, "revisa\u0303o": 2}'),
            ("nfc_collision_escaped", r'{"revis\u00e3o": 1, "revisa\u0303o": 2}'),
            ("nan_constant", '{"score": NaN}'),
            ("pos_infinity_constant", '{"score": Infinity}'),
            ("neg_infinity_constant", '{"score": -Infinity}'),
            ("float_overflow", '{"score": 1e500}'),
            ("surrogate_value", r'{"bad": "\ud800"}'),
        ]
        for label, payload in invalid_payloads:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    prepare_triage_review.parse_strict_json(payload)

    def test_verify_rejects_duplicate_key_in_labels_sealed_json_under_opt(self) -> None:
        run_copy, package_copy = self._copy_run_fresh()
        labels_path = package_copy / "labels-sealed.json"
        raw = labels_path.read_text(encoding="utf-8-sig")
        target = '"expected_support": true'
        self.assertIn(target, raw)
        mutated = raw.replace(target, '"expected_support": false, "expected_support": true', 1)
        labels_path.write_text(mutated, encoding="utf-8")
        _rehash_package_manifest(package_copy)

        with self.assertRaises(ValueError):
            prepare_triage_review.verify(run_copy, package_copy)

        proc = self._run_verify_optimized(run_copy, package_copy)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ValueError", proc.stderr)

    def test_verify_rejects_duplicate_key_in_package_manifest_json_under_opt(self) -> None:
        run_copy, package_copy = self._copy_run_fresh()
        manifest_path = package_copy / "package-manifest.json"
        raw = manifest_path.read_text(encoding="utf-8-sig")
        target = '"version": 1'
        self.assertIn(target, raw)
        mutated = raw.replace(target, '"version": 999, "version": 1', 1)
        manifest_path.write_text(mutated, encoding="utf-8")

        with self.assertRaises(ValueError):
            prepare_triage_review.verify(run_copy, package_copy)

        proc = self._run_verify_optimized(run_copy, package_copy)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("ValueError", proc.stderr)

    def test_verify_rejects_nfc_collision_and_nonfinite_in_package_manifest_under_opt(self) -> None:
        injections = [
            ("nfc_collision", '"version": 1, "revis\u00e3o": 1, "revisa\u0303o": 2'),
            ("nan_input", '"version": 1, "metric": NaN'),
            ("infinity_input", '"version": 1, "metric": Infinity'),
        ]
        for label, replacement in injections:
            with self.subTest(case=label):
                run_copy, package_copy = self._copy_run_fresh()
                manifest_path = package_copy / "package-manifest.json"
                raw = manifest_path.read_text(encoding="utf-8-sig")
                self.assertIn('"version": 1', raw)
                manifest_path.write_text(
                    raw.replace('"version": 1', replacement, 1), encoding="utf-8"
                )

                with self.assertRaises(ValueError):
                    prepare_triage_review.verify(run_copy, package_copy)

                proc = self._run_verify_optimized(run_copy, package_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_summarize_rejects_duplicate_outcome_and_nonfinite_in_results_json_under_opt(
        self,
    ) -> None:
        cases = [
            (
                "duplicate_outcome",
                '"outcome": "TP"',
                '"outcome": "FP", "outcome": "TP"',
            ),
            (
                "nan_elapsed_seconds",
                '"outcome": "TP"',
                '"outcome": "TP", "extra_nan": NaN',
            ),
            (
                "infinity_elapsed_seconds",
                '"outcome": "TP"',
                '"outcome": "TP", "extra_inf": Infinity',
            ),
        ]
        for label, target, replacement in cases:
            with self.subTest(case=label):
                run_copy, _ = self._copy_run_fresh()
                results_path = run_copy / "results.json"
                raw = results_path.read_text(encoding="utf-8")
                self.assertIn(target, raw)
                results_path.write_text(raw.replace(target, replacement, 1), encoding="utf-8")

                with self.assertRaises(ValueError):
                    summarize_triage_run.verify_triage_run_summary(run_copy)

                proc = self._run_summary_optimized(run_copy)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("ValueError", proc.stderr)

    def test_evaluate_triage_marks_error_on_duplicate_or_nan_cli_stdout(self) -> None:
        bad_raw_payloads = [
            (
                "duplicate_supports_proposal",
                '{"status": "UNTRUSTED_PROPOSAL", "provider": {"model_digest": "sha256:expected"}, '
                '"assessment": {"supports_proposal": false, "supports_proposal": true, '
                '"reason": "ok", "confidence_bps": 9000}}',
            ),
            (
                "nan_confidence",
                '{"status": "UNTRUSTED_PROPOSAL", "provider": {"model_digest": "sha256:expected"}, '
                '"assessment": {"supports_proposal": true, "reason": "ok", "confidence_bps": NaN}}',
            ),
        ]
        for label, raw_stdout in bad_raw_payloads:
            with self.subTest(case=label):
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

                    dataset_path = root / "dataset.json"
                    dataset_path.write_text(
                        json.dumps(
                            {
                                "cases": [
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
                            },
                            allow_nan=False,
                        ),
                        encoding="utf-8",
                    )
                    config_path = root / "config.json"
                    config_path.write_text(
                        json.dumps(
                            {
                                "model": "test-model",
                                "model_digest": "sha256:expected",
                                "timeout_seconds": 5,
                            },
                            allow_nan=False,
                        ),
                        encoding="utf-8",
                    )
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
                        stdout=raw_stdout,
                        stderr="",
                    )
                    with (
                        mock.patch.object(evaluate_triage, "ROOT", root),
                        mock.patch.object(sys, "argv", argv),
                        mock.patch.object(subprocess, "run", return_value=fake_completed),
                    ):
                        evaluate_triage.main()

                    results = prepare_triage_review.parse_strict_json(
                        (output_dir / "results.json").read_text(encoding="utf-8")
                    )
                    self.assertEqual(results["cases"][0]["outcome"], "ERROR")
                    self.assertIn("error", results["cases"][0])

    def test_check_triage_candidates_rejects_duplicate_and_nan_registry_json(self) -> None:
        helper = CheckTriageCandidatesExplicitChecksTests()
        helper.setUp()
        self.addCleanup(helper.temp.cleanup)
        mutations = [
            ("duplicate_threshold", '{"keys": [], "threshold": 1, "threshold": 2}'),
            ("nan_extra", '{"keys": [], "threshold": 2, "score": NaN}'),
            (
                "nfc_collision",
                '{"keys": [], "threshold": 2, "revis\u00e3o": 1, "revisa\u0303o": 2}',
            ),
        ]
        for label, content in mutations:
            with self.subTest(case=label):
                root = helper._build_fake_workspace()
                registry_json = root / "governance/trust-registry/public-keys.json"
                registry_json.write_text(content, encoding="utf-8")
                with self.assertRaises(ValueError):
                    check_triage_candidates.verify_triage_candidates(root)

    def test_output_serialization_rejects_nan_and_infinity(self) -> None:
        for label, bad_value in (
            ("nan", float("nan")),
            ("pos_inf", float("inf")),
            ("neg_inf", float("-inf")),
        ):
            with self.subTest(case=label):
                out_path = self.tmp_root / f"bad-{label}.json"
                with self.assertRaises(ValueError):
                    prepare_triage_review.write(out_path, {"metric": bad_value})

        fake_run = self.tmp_root / "fake-run" / "run-01"
        fake_run.mkdir(parents=True)
        with (
            mock.patch.object(summarize_triage_run, "RUN", fake_run),
            mock.patch.object(
                summarize_triage_run,
                "verify_triage_run_summary",
                return_value={"metric": float("nan")},
            ),
        ):
            with self.assertRaises(ValueError):
                summarize_triage_run.main()

    def test_ast_guard_forbids_bare_json_loads_and_unbounded_json_dumps(self) -> None:
        required_loads_hooks = {"object_pairs_hook", "parse_constant", "parse_float"}

        for script_name in self.TRIAGE_SCRIPTS:
            script_path = SCRIPTS_DIR / script_name
            tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))

            # Track parent function name for every node so json.loads is only permitted
            # inside prepare_triage_review.py::parse_strict_json with all strict hooks.
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "json":
                    imported = [alias.name for alias in node.names]
                    self.fail(
                        f"{script_name}:{node.lineno} imports directly from json ({imported}); "
                        "use parse_strict_json / json.dumps(..., allow_nan=False)."
                    )

            def _check_calls(node: ast.AST, enclosing_func: str | None) -> None:
                current_func = (
                    node.name
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    else enclosing_func
                )
                if isinstance(node, ast.Call):
                    func = node.func
                    if (
                        isinstance(func, ast.Attribute)
                        and isinstance(func.value, ast.Name)
                        and func.value.id == "json"
                    ):
                        if func.attr in {"loads", "load"}:
                            kw_names = {kw.arg for kw in node.keywords if kw.arg is not None}
                            is_allowed = (
                                script_name == "prepare_triage_review.py"
                                and current_func == "parse_strict_json"
                                and func.attr == "loads"
                                and required_loads_hooks.issubset(kw_names)
                            )
                            if not is_allowed:
                                self.fail(
                                    f"{script_name}:{node.lineno} calls bare json.{func.attr}; "
                                    "must use parse_strict_json."
                                )
                        elif func.attr in {"dumps", "dump"}:
                            allow_nan_kw = next(
                                (kw for kw in node.keywords if kw.arg == "allow_nan"),
                                None,
                            )
                            is_strict = (
                                allow_nan_kw is not None
                                and isinstance(allow_nan_kw.value, ast.Constant)
                                and allow_nan_kw.value.value is False
                            )
                            if not is_strict:
                                self.fail(
                                    f"{script_name}:{node.lineno} calls json.{func.attr} "
                                    "without allow_nan=False."
                                )
                for child in ast.iter_child_nodes(node):
                    _check_calls(child, current_func)

            _check_calls(tree, None)


if __name__ == "__main__":
    unittest.main()

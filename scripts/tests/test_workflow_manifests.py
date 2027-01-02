"""Testes de auditoria para garantir que manifestos Cargo referenciados em workflows existem no disco."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_cargo_manifests as ccm  # noqa: E402

WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
ACTIONS_DIR = REPO_ROOT / ".github" / "actions"

MANIFEST_PATH_RE = re.compile(r"""--manifest-path(?:=|\s+)(?:"([^"]+)"|'([^']+)'|([^\s"'\\]+))""")
STALE_METACOGNITION_RE = re.compile(r"cognition/arkhe-metacognition-py|arkhe_metacognition_py")


def iter_workflow_files(repo_root: Path = REPO_ROOT) -> list[Path]:
    """Retorna todos os arquivos YAML de workflows e composite actions sob `.github/`."""
    files: list[Path] = []
    workflows_dir = repo_root / ".github" / "workflows"
    if workflows_dir.is_dir():
        files.extend(sorted(workflows_dir.glob("*.yml")))
        files.extend(sorted(workflows_dir.glob("*.yaml")))
    actions_dir = repo_root / ".github" / "actions"
    if actions_dir.is_dir():
        files.extend(sorted(actions_dir.rglob("action.yml")))
        files.extend(sorted(actions_dir.rglob("action.yaml")))
    return files


def audit_workflow_manifests(workflow_path: Path, repo_root: Path = REPO_ROOT) -> list[str]:
    """Audita um arquivo de workflow/action em busca de `--manifest-path` inexistentes ou referências obsoletas."""
    violations: list[str] = []
    rel_workflow = (
        workflow_path.relative_to(repo_root).as_posix()
        if workflow_path.is_relative_to(repo_root)
        else str(workflow_path)
    )
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    external_checkout_paths = ccm._extract_external_checkout_paths(lines)

    for line_no, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue

        if STALE_METACOGNITION_RE.search(line):
            violations.append(
                f"{rel_workflow}:{line_no}: referência obsoleta encontrada: {line.strip()}"
            )

        for match in MANIFEST_PATH_RE.finditer(line):
            manifest_arg = match.group(1) or match.group(2) or match.group(3)
            if not manifest_arg or "$" in manifest_arg or "{{" in manifest_arg:
                continue
            if ccm._is_under_external_checkout(manifest_arg, external_checkout_paths):
                continue
            target = repo_root / manifest_arg
            if not target.is_file():
                violations.append(
                    f"{rel_workflow}:{line_no}: --manifest-path não encontrado no disco: {manifest_arg}"
                )

    return violations


class WorkflowManifestsAuditTests(unittest.TestCase):
    def test_all_workflow_manifest_paths_exist_and_no_stale_metacognition_refs(self) -> None:
        workflow_files = iter_workflow_files(REPO_ROOT)
        self.assertGreater(len(workflow_files), 0, "Nenhum arquivo de workflow encontrado")

        all_violations: list[str] = []
        for wf_path in workflow_files:
            all_violations.extend(audit_workflow_manifests(wf_path, REPO_ROOT))

        self.assertEqual(
            all_violations,
            [],
            "Violações de manifesto/referência em workflows:\n" + "\n".join(all_violations),
        )

    def test_detects_missing_manifest_path_with_exact_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            wf = tmp_root / ".github" / "workflows" / "broken.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "jobs:\n  build:\n    steps:\n"
                "      - run: cargo test --manifest-path crates/missing/Cargo.toml\n",
                encoding="utf-8",
            )
            violations = audit_workflow_manifests(wf, tmp_root)
            self.assertEqual(len(violations), 1)
            self.assertIn("crates/missing/Cargo.toml", violations[0])

    def test_detects_stale_metacognition_py_reference(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            wf = tmp_root / ".github" / "workflows" / "stale.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "on:\n  pull_request:\n    paths:\n      - 'cognition/arkhe-metacognition-py/**'\n",
                encoding="utf-8",
            )
            violations = audit_workflow_manifests(wf, tmp_root)
            self.assertEqual(len(violations), 1)
            self.assertIn("cognition/arkhe-metacognition-py", violations[0])

    def test_ignores_shell_variable_manifest_path_and_accepts_existing_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            manifest = tmp_root / "python" / "arkhe-native" / "Cargo.toml"
            manifest.parent.mkdir(parents=True)
            manifest.write_text("[package]\nname = 'arkhe-native'\n", encoding="utf-8")
            wf = tmp_root / ".github" / "workflows" / "valid.yml"
            wf.parent.mkdir(parents=True)
            wf.write_text(
                "jobs:\n  build:\n    steps:\n"
                '      - run: cargo check --manifest-path "$MANIFEST_PATH"\n'
                "      - run: maturin build --manifest-path python/arkhe-native/Cargo.toml\n",
                encoding="utf-8",
            )
            self.assertEqual(audit_workflow_manifests(wf, tmp_root), [])

    def test_agievm_downstream_quadratic_agi_gate_contract(self) -> None:
        import check_workflow_permissions as cwp  # noqa: PLC0415

        wf_path = WORKFLOWS_DIR / "agievm-contracts.yml"
        doc = cwp._load_yaml_document(wf_path.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, dict)

        jobs = doc.get("jobs", {})
        self.assertIn("agievm-downstream-quadratic-agi", jobs)
        job = jobs["agievm-downstream-quadratic-agi"]

        self.assertEqual(job.get("permissions"), {"contents": "read"})
        self.assertEqual(job.get("needs"), "changes")
        self.assertIn("needs.changes.outputs.affected == 'true'", str(job.get("if", "")))

        steps = job.get("steps", [])
        self.assertIsInstance(steps, list)

        app_token_steps = [
            step
            for step in steps
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/create-github-app-token@")
        ]
        self.assertEqual(len(app_token_steps), 1)
        app_with = app_token_steps[0].get("with", {})
        self.assertEqual(app_with.get("owner"), "rafael-arkhe")
        self.assertEqual(app_with.get("repositories"), "quadratic-agi")
        self.assertEqual(app_with.get("permission-contents"), "read")

        downstream_checkouts = [
            step
            for step in steps
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/checkout@")
            and isinstance(step.get("with"), dict)
            and step["with"].get("repository") == "rafael-arkhe/quadratic-agi"
        ]
        self.assertEqual(len(downstream_checkouts), 1)
        self.assertIs(downstream_checkouts[0]["with"].get("persist-credentials"), False)
        self.assertEqual(downstream_checkouts[0]["with"].get("path"), ".downstream/quadratic-agi")

        run_scripts = "\n".join(
            str(step.get("run", "")) for step in steps if isinstance(step, dict) and step.get("run")
        )
        self.assertIn("scripts/check_agievm_abi_drift.py --canonical-manifest", run_scripts)
        self.assertIn("tools/agievm_verifier/tests/", run_scripts)
        self.assertIn("packages/agievm-client/tests/", run_scripts)
        self.assertIn("venv-agievm-verifier", run_scripts)
        self.assertIn("venv-agievm-client", run_scripts)

    def test_arkhe_agi_browser_tests_job_contract(self) -> None:
        import check_workflow_permissions as cwp  # noqa: PLC0415

        wf_path = WORKFLOWS_DIR / "js-lint.yml"
        doc = cwp._load_yaml_document(wf_path.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, dict)

        jobs = doc.get("jobs", {})
        self.assertIn("arkhe-agi-browser-tests", jobs)
        job = jobs["arkhe-agi-browser-tests"]
        self.assertEqual(job.get("runs-on"), "ubuntu-latest")
        timeout_raw = job.get("timeout-minutes")
        self.assertIsNotNone(timeout_raw)
        self.assertGreater(int(str(timeout_raw)), 0)
        self.assertNotEqual(job.get("continue-on-error"), True)

        steps = job.get("steps", [])
        self.assertIsInstance(steps, list)

        sha40_re = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
        checkout_steps = [
            step
            for step in steps
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/checkout@")
        ]
        self.assertEqual(len(checkout_steps), 1)
        self.assertRegex(str(checkout_steps[0].get("uses", "")), sha40_re)
        self.assertIs(checkout_steps[0].get("with", {}).get("persist-credentials"), False)

        setup_node_steps = [
            step
            for step in steps
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/setup-node@")
        ]
        self.assertEqual(len(setup_node_steps), 1)
        self.assertRegex(str(setup_node_steps[0].get("uses", "")), sha40_re)
        self.assertEqual(str(setup_node_steps[0].get("with", {}).get("node-version")), "24")

        run_scripts = "\n".join(
            str(step.get("run", "")) for step in steps if isinstance(step, dict) and step.get("run")
        )
        self.assertIn("browser/arkhe-agi-browser/tests/*.test.mjs", run_scripts)
        self.assertNotIn("*.playwright.test.mjs", run_scripts)
        self.assertIn('node --test "${test_files[@]}"', run_scripts)

        ci_path = WORKFLOWS_DIR / "ci.yml"
        ci_doc = cwp._load_yaml_document(ci_path.read_text(encoding="utf-8"))
        self.assertIsInstance(ci_doc, dict)
        pw_job = ci_doc.get("jobs", {}).get("playwright-e2e", {})
        pw_runs = "\n".join(
            str(step.get("run", ""))
            for step in pw_job.get("steps", [])
            if isinstance(step, dict) and step.get("run")
        )
        self.assertIn(
            "browser/arkhe-agi-browser/tests/playwright_webext_harness.playwright.mjs",
            pw_runs,
        )
        self.assertNotIn(
            "browser/arkhe-agi-browser/tests/chromium_mv3_e2e_harness.playwright.test.mjs",
            pw_runs,
        )
        self.assertNotIn(
            "browser/arkhe-agi-browser/tests/chromium_mv3_e2e_harness.playwright.mjs",
            pw_runs,
        )

    def test_reality_compiler_ci_unified_python_and_browser_bridge_contract(self) -> None:
        import check_workflow_permissions as cwp  # noqa: PLC0415

        wf_path = WORKFLOWS_DIR / "python-monorepo-ci.yml"
        doc = cwp._load_yaml_document(wf_path.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, dict)

        jobs = doc.get("jobs", {})
        self.assertIn("changes", jobs)
        self.assertIn("reality-compiler-tests", jobs)
        self.assertNotIn(
            "reality-compiler-browser-bridge-tests",
            jobs,
            "reality-compiler-browser-bridge-tests deve estar consolidado em reality-compiler-tests",
        )

        detect_steps = [
            step
            for step in jobs["changes"].get("steps", [])
            if isinstance(step, dict) and step.get("id") == "detect"
        ]
        self.assertEqual(len(detect_steps), 1)
        extra_paths = str(detect_steps[0].get("with", {}).get("extra-paths", ""))
        self.assertIn("browser/arkhe-agi-browser/cognitive_research_bridge.mjs", extra_paths)
        self.assertIn(
            "browser/arkhe-agi-browser/tests/cognitive_research_bridge.test.mjs",
            extra_paths,
        )

        sha40_re = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")

        rc_job = jobs["reality-compiler-tests"]
        self.assertEqual(rc_job.get("permissions"), {"contents": "read"})
        self.assertEqual(rc_job.get("needs"), "changes")
        self.assertIn("needs.changes.outputs.affected == 'true'", str(rc_job.get("if", "")))
        self.assertEqual(rc_job.get("runs-on"), "ubuntu-latest")
        self.assertGreater(int(str(rc_job.get("timeout-minutes", 0))), 0)
        self.assertNotEqual(rc_job.get("continue-on-error"), True)

        rc_steps = rc_job.get("steps", [])
        self.assertIsInstance(rc_steps, list)
        rc_checkout = [
            step
            for step in rc_steps
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/checkout@")
        ]
        rc_setup_python = [
            step
            for step in rc_steps
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/setup-python@")
        ]
        rc_setup_node = [
            step
            for step in rc_steps
            if isinstance(step, dict)
            and str(step.get("uses", "")).startswith("actions/setup-node@")
        ]
        self.assertEqual(len(rc_checkout), 1)
        self.assertRegex(str(rc_checkout[0].get("uses", "")), sha40_re)
        self.assertIs(rc_checkout[0].get("with", {}).get("persist-credentials"), False)
        self.assertEqual(len(rc_setup_python), 1)
        self.assertRegex(str(rc_setup_python[0].get("uses", "")), sha40_re)
        self.assertEqual(len(rc_setup_node), 1)
        self.assertRegex(str(rc_setup_node[0].get("uses", "")), sha40_re)
        self.assertEqual(str(rc_setup_node[0].get("with", {}).get("node-version")), "24")

        rc_runs = "\n".join(
            str(step.get("run", ""))
            for step in rc_steps
            if isinstance(step, dict) and step.get("run")
        )
        self.assertIn(
            "node --test browser/arkhe-agi-browser/tests/cognitive_research_bridge.test.mjs",
            rc_runs,
        )
        bridge_test_steps = [
            (job_name, step)
            for job_name, job_cfg in jobs.items()
            if isinstance(job_cfg, dict)
            for step in job_cfg.get("steps", [])
            if isinstance(step, dict)
            and "cognitive_research_bridge.test.mjs" in str(step.get("run", ""))
        ]
        self.assertEqual(
            len(bridge_test_steps),
            1,
            "cognitive_research_bridge.test.mjs deve ser executado em exatamente um passo no workflow",
        )
        self.assertEqual(bridge_test_steps[0][0], "reality-compiler-tests")

        rc_lab_002_steps = [
            step
            for step in rc_steps
            if isinstance(step, dict) and "run-lab --lab RC-LAB-002" in str(step.get("run", ""))
        ]
        self.assertEqual(
            len(rc_lab_002_steps),
            1,
            "Verificação de RC-LAB-002 deve estar deduplicada em um único passo",
        )
        rc_lab_002_run = str(rc_lab_002_steps[0].get("run", ""))
        self.assertEqual(
            len(
                re.findall(r"run-lab --lab RC-LAB-002 --seed 42(?!\s+--dimensions)", rc_lab_002_run)
            ),
            1,
        )
        self.assertEqual(
            rc_lab_002_run.count("run-lab --lab RC-LAB-002 --seed 42 --dimensions 3"),
            1,
        )

    def test_reality_compiler_ci_enforces_python_o_gate_for_emw_suites(self) -> None:
        import check_workflow_permissions as cwp  # noqa: PLC0415

        wf_path = WORKFLOWS_DIR / "python-monorepo-ci.yml"
        doc = cwp._load_yaml_document(wf_path.read_text(encoding="utf-8"))
        self.assertIsInstance(doc, dict)

        py_job = doc.get("jobs", {}).get("reality-compiler-tests", {})
        py_steps = py_job.get("steps", [])
        self.assertIsInstance(py_steps, list)

        expected_cmd = "PYTHONPATH=python python -O -m pytest -v python/reality_compiler/tests"
        matching_steps = [
            step
            for step in py_steps
            if isinstance(step, dict) and str(step.get("run", "")).strip() == expected_cmd
        ]
        self.assertEqual(
            len(matching_steps),
            1,
            "Job `reality-compiler-tests` deve executar toda a suíte "
            "`python/reality_compiler/tests` (incluindo `test_emw_*.py`) em passo único sob `python -O`.",
        )
        redundant_steps = [
            step
            for step in py_steps
            if isinstance(step, dict)
            and "python/reality_compiler/tests/test_" in str(step.get("run", ""))
        ]
        self.assertEqual(
            redundant_steps,
            [],
            "Job `reality-compiler-tests` não deve duplicar sub-suítes individuais de "
            "`python/reality_compiler/tests/` fora do passo único sob `python -O`.",
        )


if __name__ == "__main__":
    unittest.main()

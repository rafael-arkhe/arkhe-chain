"""Testes unitários e de regressão para `tools/scripts/guardrail_preflight.py`."""

from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "scripts"))

import guardrail_preflight as gp  # noqa: E402


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class GuardrailPreflightCiParityTests(unittest.TestCase):
    def test_real_repository_passes_ci_guardrail_parity(self) -> None:
        violations = gp.check_ci_guardrail_parity(ROOT)
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format_annotation() for v in violations),
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = gp.main(["--root", str(ROOT), "--only-ci-parity"])
        self.assertEqual(rc, 0, msg=stderr.getvalue())

    def test_removing_any_of_three_scripts_from_precommit_fails_closed(self) -> None:
        target_scripts = (
            "scripts/check_binary_hardening.py",
            "scripts/check_sensitive_port_exposure.py",
            "scripts/check_sql_migrations_zero_downtime.py",
        )
        workflows_src = ROOT / ".github" / "workflows"
        precommit_original = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
        agents_original = (ROOT / "AGENTS.md").read_text(encoding="utf-8")

        for script_rel in target_scripts:
            with self.subTest(removed_script=script_rel), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                shutil.copytree(workflows_src, repo / ".github" / "workflows")
                for discovered in gp.discover_ci_python_guardrails(ROOT):
                    dst = repo / discovered
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    dst.write_text("#!/usr/bin/env python3\n", encoding="utf-8")

                mutated_precommit = "\n".join(
                    line for line in precommit_original.splitlines() if script_rel not in line
                )
                (repo / ".pre-commit-config.yaml").write_text(
                    mutated_precommit + "\n", encoding="utf-8"
                )
                (repo / "AGENTS.md").write_text(agents_original, encoding="utf-8")

                violations = gp.check_ci_guardrail_parity(repo)
                self.assertTrue(
                    any(
                        v.script == script_rel and v.target == ".pre-commit-config.yaml"
                        for v in violations
                    ),
                    msg=f"Esperada violação [ci-parity] para '{script_rel}', obtido: {violations}",
                )

                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = gp.main(["--root", str(repo), "--only-ci-parity"])
                self.assertEqual(rc, 1)
                self.assertIn("[ci-parity]", stderr.getvalue())
                self.assertIn(script_rel, stderr.getvalue())

    def test_missing_agents_documentation_and_backslash_continuation_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write_files(
                repo,
                {
                    "scripts/check_sample_guardrail.py": "#!/usr/bin/env python3\n",
                    ".github/workflows/security.yml": (
                        "jobs:\n"
                        "  harden:\n"
                        "    steps:\n"
                        "      - run: |\n"
                        "          python3 scripts/check_sample_guardrail.py \\\n"
                        "            --profile rust-stable\n"
                    ),
                    ".pre-commit-config.yaml": (
                        "repos:\n"
                        "  - repo: local\n"
                        "    hooks:\n"
                        "      - id: sample\n"
                        "        name: Sample\n"
                        "        entry: python3 scripts/check_sample_guardrail.py --profile rust-stable\n"
                        "        language: system\n"
                    ),
                    "AGENTS.md": "# AGENTS\nSem registro do script.\n",
                },
            )
            violations = gp.check_ci_guardrail_parity(repo)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].file, ".github/workflows/security.yml")
            self.assertEqual(violations[0].line, 5)
            self.assertEqual(violations[0].script, "scripts/check_sample_guardrail.py")
            self.assertEqual(violations[0].target, "AGENTS.md")

    def test_ignores_dynamic_ci_invocations_like_hub_auditor(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write_files(
                repo,
                {
                    "scripts/check_dynamic_only.py": "#!/usr/bin/env python3\n",
                    ".github/workflows/ci.yml": (
                        "jobs:\n"
                        "  dyn:\n"
                        "    steps:\n"
                        "      - run: python3 scripts/check_dynamic_only.py --output /tmp/out.json\n"
                        "      - run: python3 scripts/check_dynamic_only.py --base ${{ github.base_ref }}\n"
                    ),
                    ".pre-commit-config.yaml": "repos: []\n",
                    "AGENTS.md": "# AGENTS\n",
                },
            )
            self.assertEqual(gp.check_ci_guardrail_parity(repo), [])

    def test_duplicate_precommit_hook_ids_fail_closed(self) -> None:
        self.assertEqual(gp.check_precommit_hook_uniqueness(ROOT), [])

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write_files(
                repo,
                {
                    ".pre-commit-config.yaml": (
                        "repos:\n"
                        "  - repo: local\n"
                        "    hooks:\n"
                        "      - id: check-binary-hardening\n"
                        "        name: Hardening canonico\n"
                        "        entry: python3 scripts/check_binary_hardening.py\n"
                        "        language: system\n"
                        "      - id: check-binary-hardening\n"
                        "        name: Hardening duplicado\n"
                        "        entry: python3 scripts/check_binary_hardening.py\n"
                        "        language: system\n"
                    ),
                    "AGENTS.md": "# AGENTS\n",
                },
            )
            violations = gp.check_precommit_hook_uniqueness(repo)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].category, "precommit")
            self.assertEqual(violations[0].file, ".pre-commit-config.yaml")
            self.assertEqual(violations[0].line, 8)
            self.assertEqual(violations[0].script, "check-binary-hardening")
            self.assertIn("linha 4", violations[0].message)

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = gp.main(["--root", str(repo), "--only-ci-parity"])
            self.assertEqual(rc, 1)
            self.assertIn("[precommit]", stderr.getvalue())
            self.assertIn("check-binary-hardening", stderr.getvalue())

    def test_real_repository_apps_lint_scripts_have_precommit_hooks(self) -> None:
        violations = gp.check_apps_lint_precommit_coverage(ROOT)
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format_annotation() for v in violations),
        )

    def test_removing_any_next_app_lint_hook_from_precommit_fails_closed(self) -> None:
        targets = (
            ("lint-enterprise", "@arkhe/enterprise", "apps/arkhe-enterprise/package.json"),
            ("lint-govtech", "@arkhe/govtech", "apps/arkhe-govtech/package.json"),
            ("lint-intra", "@arkhe/intra", "apps/arkhe-intra/package.json"),
        )
        precommit_original = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")

        for hook_id, pkg_name, rel_pkg in targets:
            with self.subTest(removed_hook=hook_id), tempfile.TemporaryDirectory() as td:
                repo = Path(td)
                for pkg_path in sorted((ROOT / "apps").glob("*/package.json")):
                    dst = repo / pkg_path.relative_to(ROOT)
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(pkg_path, dst)

                kept_lines: list[str] = []
                removed_block = False
                skipping = False
                for line in precommit_original.splitlines():
                    if line.strip() == f"- id: {hook_id}":
                        removed_block = True
                        skipping = True
                        continue
                    if skipping:
                        if line.lstrip().startswith("- id:") or line.lstrip().startswith("- repo:"):
                            skipping = False
                        else:
                            continue
                    kept_lines.append(line)

                self.assertTrue(
                    removed_block,
                    msg=f"Hook '{hook_id}' ({pkg_name}) não encontrado em .pre-commit-config.yaml.",
                )
                (repo / ".pre-commit-config.yaml").write_text(
                    "\n".join(kept_lines) + "\n", encoding="utf-8"
                )

                violations = gp.check_apps_lint_precommit_coverage(repo)
                self.assertTrue(
                    any(
                        v.category == "lint-coverage"
                        and v.file == rel_pkg
                        and v.target == ".pre-commit-config.yaml"
                        for v in violations
                    ),
                    msg=f"Esperada violação [lint-coverage] para '{rel_pkg}', obtido: {violations}",
                )

                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = gp.main(["--root", str(repo), "--only-ci-parity"])
                self.assertEqual(rc, 1)
                self.assertIn("[lint-coverage]", stderr.getvalue())
                self.assertIn(rel_pkg, stderr.getvalue())

    def test_apps_lint_coverage_ignores_apps_without_lint_and_flags_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            _write_files(
                repo,
                {
                    "apps/no-lint-app/package.json": '{"name": "@arkhe/no-lint", "scripts": {"build": "tsc"}}\n',
                    "apps/covered-app/package.json": '{"name": "@arkhe/covered", "scripts": {"lint": "eslint ."}}\n',
                    "apps/uncovered-app/package.json": '{"name": "@arkhe/uncovered", "scripts": {"lint": "eslint ."}}\n',
                    ".pre-commit-config.yaml": (
                        "repos:\n"
                        "  - repo: local\n"
                        "    hooks:\n"
                        "      - id: lint-covered\n"
                        "        name: ESLint (apps/covered-app)\n"
                        "        entry: pnpm --filter @arkhe/covered run lint\n"
                        "        language: system\n"
                        "        files: '^apps/covered-app/'\n"
                        "        pass_filenames: false\n"
                    ),
                },
            )
            violations = gp.check_apps_lint_precommit_coverage(repo)
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].category, "lint-coverage")
            self.assertEqual(violations[0].file, "apps/uncovered-app/package.json")
            self.assertEqual(violations[0].script, "lint")
            self.assertEqual(violations[0].target, ".pre-commit-config.yaml")

    def test_ci_precommit_validate_job_rejects_duplicate_hook_ids(self) -> None:
        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        job_match = re.search(
            r"(?ms)^  pre-commit-validate:\n(.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
            ci_text,
        )
        self.assertIsNotNone(
            job_match,
            msg="Job 'pre-commit-validate' não encontrado em .github/workflows/ci.yml.",
        )
        assert job_match is not None
        script_match = re.search(
            r"(?ms)python3 - <<'PY'\n(.*?)\n[ \t]+PY\b",
            job_match.group(1),
        )
        self.assertIsNotNone(
            script_match,
            msg="Script Python inline não encontrado no job 'pre-commit-validate'.",
        )
        assert script_match is not None
        script_src = textwrap.dedent(script_match.group(1))
        ast.parse(script_src)

        def _run_inline_script(precommit_payload: dict[str, object]) -> tuple[int, str, str]:
            with tempfile.TemporaryDirectory() as td:
                cfg_path = Path(td) / ".pre-commit-config.yaml"
                cfg_path.write_text(json.dumps(precommit_payload), encoding="utf-8")
                prev_cwd = os.getcwd()
                had_yaml = "yaml" in sys.modules
                prev_yaml = sys.modules.get("yaml")
                injected_stub = False
                try:
                    if not had_yaml:
                        try:
                            import yaml  # noqa: F401
                        except ModuleNotFoundError:
                            stub = types.ModuleType("yaml")
                            stub.safe_load = json.loads  # type: ignore[attr-defined]
                            sys.modules["yaml"] = stub
                            injected_stub = True
                    os.chdir(td)
                    stdout = io.StringIO()
                    stderr = io.StringIO()
                    rc = 0
                    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        try:
                            exec(
                                compile(script_src, "<ci.yml:pre-commit-validate>", "exec"),
                                {"__name__": "__main__"},
                            )
                        except SystemExit as exc:
                            rc = int(exc.code) if isinstance(exc.code, int) else 1
                    return rc, stdout.getvalue(), stderr.getvalue()
                finally:
                    os.chdir(prev_cwd)
                    if injected_stub:
                        sys.modules.pop("yaml", None)
                    elif had_yaml and prev_yaml is not None:
                        sys.modules["yaml"] = prev_yaml

        duplicate_payload: dict[str, object] = {
            "repos": [
                {
                    "repo": "https://github.com/astral-sh/ruff-pre-commit",
                    "rev": "9026c9127e153371d7a78dfcb0c45ae2046a3d10",
                    "hooks": [{"id": "ruff-check"}],
                },
                {
                    "repo": "local",
                    "hooks": [
                        {
                            "id": "check-boundaries",
                            "name": "Canonico",
                            "entry": "python3 scripts/check_boundaries.py",
                            "language": "system",
                        },
                        {
                            "id": "check-boundaries",
                            "name": "Duplicado",
                            "entry": "python3 scripts/check_boundaries.py",
                            "language": "system",
                        },
                    ],
                },
            ]
        }
        dup_rc, dup_out, dup_err = _run_inline_script(duplicate_payload)
        self.assertEqual(
            dup_rc,
            1,
            msg=(
                "Job 'pre-commit-validate' deve falhar fail-closed quando houver "
                f"hook.id duplicado. stdout={dup_out!r} stderr={dup_err!r}"
            ),
        )
        self.assertIn("::error::", dup_out)
        self.assertIn("check-boundaries", dup_out)

        valid_payload: dict[str, object] = {
            "repos": [
                {
                    "repo": "https://github.com/astral-sh/ruff-pre-commit",
                    "rev": "9026c9127e153371d7a78dfcb0c45ae2046a3d10",
                    "hooks": [{"id": "ruff-check"}],
                },
                {
                    "repo": "local",
                    "hooks": [
                        {
                            "id": "check-boundaries",
                            "name": "Canonico",
                            "entry": "python3 scripts/check_boundaries.py",
                            "language": "system",
                        },
                        {
                            "id": "check-architecture",
                            "name": "Arquitetura",
                            "entry": "python3 scripts/check_architecture.py",
                            "language": "system",
                        },
                    ],
                },
            ]
        }
        ok_rc, ok_out, ok_err = _run_inline_script(valid_payload)
        self.assertEqual(
            ok_rc,
            0,
            msg=f"Configuração válida rejeitada inesperadamente: stdout={ok_out!r} stderr={ok_err!r}",
        )

    def test_cognition_boundaries_step_is_registered_and_fail_closed(self) -> None:
        steps = dict(gp.PREFLIGHT_STEPS)
        self.assertIn(
            "cognition-boundaries",
            steps,
            msg=(
                "guardrail_preflight.PREFLIGHT_STEPS deve registrar o passo "
                "'cognition-boundaries' (scripts/check_boundaries.py)."
            ),
        )
        self.assertEqual(
            steps["cognition-boundaries"],
            [sys.executable, "scripts/check_boundaries.py"],
            msg="Passo 'cognition-boundaries' deve invocar scripts/check_boundaries.py com sys.executable.",
        )

        invoked_cmds: list[list[str]] = []

        def _fake_run(
            cmd: list[str], *, cwd: Path, check: bool = False
        ) -> subprocess.CompletedProcess[str]:
            invoked_cmds.append(list(cmd))
            rc = 1 if "scripts/check_boundaries.py" in cmd else 0
            return subprocess.CompletedProcess(args=cmd, returncode=rc)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(gp, "validate_cargo_tomls", return_value=0),
            mock.patch.object(gp, "validate_ci_guardrail_parity", return_value=0),
            mock.patch.object(gp, "validate_harness_manifest", return_value=0),
            mock.patch.object(gp.subprocess, "run", side_effect=_fake_run),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            rc = gp.main(["--root", str(ROOT)])

        self.assertEqual(
            rc,
            1,
            msg="guardrail_preflight.py deve falhar em modo fail-closed quando cognition-boundaries retornar erro.",
        )
        self.assertIn(
            [sys.executable, "scripts/check_boundaries.py"],
            invoked_cmds,
            msg="guardrail_preflight.main deve executar scripts/check_boundaries.py.",
        )
        self.assertIn("cognition-boundaries", stderr.getvalue())

    def test_ruff_up017_step_is_registered_matches_workflow_and_fail_closed(self) -> None:
        workflow_path = ROOT / ".github" / "workflows" / "python-lint.yml"
        workflow_text = workflow_path.read_text(encoding="utf-8")
        workflow_cmds = [
            shlex.split(cmd_line)
            for _line_no, cmd_line in gp._join_continued_lines(workflow_text)
            if cmd_line.startswith("ruff check ") and "UP017" in cmd_line
        ]
        self.assertEqual(
            len(workflow_cmds),
            1,
            msg=(
                "Esperado exatamente um comando `ruff check ... UP017` em "
                f".github/workflows/python-lint.yml, encontrado: {workflow_cmds!r}"
            ),
        )
        expected_cmd = workflow_cmds[0]

        steps = dict(gp.PREFLIGHT_STEPS)
        self.assertIn(
            "ruff-up017",
            steps,
            msg=(
                "guardrail_preflight.PREFLIGHT_STEPS deve registrar o passo 'ruff-up017' "
                "espelhando .github/workflows/python-lint.yml."
            ),
        )
        self.assertEqual(
            steps["ruff-up017"],
            expected_cmd,
            msg=(
                "Passo 'ruff-up017' em guardrail_preflight.PREFLIGHT_STEPS deve ter paridade "
                "exata de flags, excludes e diretórios com .github/workflows/python-lint.yml."
            ),
        )

        governance_wf_text = (
            ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
        ).read_text(encoding="utf-8")
        self.assertIn(
            "ruff==0.17.6",
            governance_wf_text,
            msg=(
                "governance-meta-gate.yml deve instalar ruff==0.17.6 antes de executar "
                "tools/scripts/guardrail_preflight.py."
            ),
        )

        invoked_cmds: list[list[str]] = []

        def _fake_run_fail(
            cmd: list[str], *, cwd: Path, check: bool = False
        ) -> subprocess.CompletedProcess[str]:
            invoked_cmds.append(list(cmd))
            rc = 1 if cmd[:2] == ["ruff", "check"] else 0
            return subprocess.CompletedProcess(args=cmd, returncode=rc)

        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            mock.patch.object(gp, "validate_cargo_tomls", return_value=0),
            mock.patch.object(gp, "validate_ci_guardrail_parity", return_value=0),
            mock.patch.object(gp, "validate_harness_manifest", return_value=0),
            mock.patch.object(gp.subprocess, "run", side_effect=_fake_run_fail),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            rc = gp.main(["--root", str(ROOT)])

        self.assertEqual(
            rc,
            1,
            msg="guardrail_preflight.py deve falhar em modo fail-closed quando ruff-up017 retornar erro.",
        )
        self.assertIn(
            expected_cmd,
            invoked_cmds,
            msg="guardrail_preflight.main deve executar o comando ruff-up017.",
        )
        self.assertIn("ruff-up017", stderr.getvalue())

        def _fake_run_missing(
            cmd: list[str], *, cwd: Path, check: bool = False
        ) -> subprocess.CompletedProcess[str]:
            if cmd[:2] == ["ruff", "check"]:
                raise FileNotFoundError("ruff")
            return subprocess.CompletedProcess(args=cmd, returncode=0)

        stdout_missing = io.StringIO()
        stderr_missing = io.StringIO()
        with (
            mock.patch.object(gp, "validate_cargo_tomls", return_value=0),
            mock.patch.object(gp, "validate_ci_guardrail_parity", return_value=0),
            mock.patch.object(gp, "validate_harness_manifest", return_value=0),
            mock.patch.object(gp.subprocess, "run", side_effect=_fake_run_missing),
            contextlib.redirect_stdout(stdout_missing),
            contextlib.redirect_stderr(stderr_missing),
        ):
            rc_missing = gp.main(["--root", str(ROOT)])

        self.assertEqual(
            rc_missing,
            1,
            msg="guardrail_preflight.py deve falhar em modo fail-closed quando executável ruff estiver ausente.",
        )
        self.assertIn("ruff-up017", stderr_missing.getvalue())


if __name__ == "__main__":
    unittest.main()

"""Testes de consumidor e integração fail-closed para guardas de workflows (actionlint e continue-on-error)."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
REUSABLE_GUARD_WORKFLOW = WORKFLOWS_DIR / "reusable-architecture-guard.yml"
GUARD_SCRIPT_PATH = SCRIPTS_DIR / "check_workflow_permissions.py"
SHA40_USES_RE = re.compile(r"^\s*uses:\s*[^@\s]+@[0-9a-f]{40}(?:\s+#.*)?$")


def _run_guard_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(GUARD_SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _write_workflow(tmp_dir: Path, name: str, content: str) -> Path:
    wf_dir = tmp_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)
    wf_path = wf_dir / name
    wf_path.write_text(content, encoding="utf-8")
    return wf_path


def test_rejects_continue_on_error_in_required_gates() -> None:
    """Teste consumidor/integração fail-closed: rejeita continue-on-error: true e exige actionlint no guarda."""
    rule = cwp.RequiredGateNoContinueOnErrorRule()

    # 1. O workflow reutilizável real deve acoplar actionlint pinado por SHA-256 e check_workflow_permissions.py
    assert REUSABLE_GUARD_WORKFLOW.is_file(), f"Workflow ausente: {REUSABLE_GUARD_WORKFLOW}"
    reusable_text = REUSABLE_GUARD_WORKFLOW.read_text(encoding="utf-8")
    assert "actionlint" in reusable_text, (
        "reusable-architecture-guard.yml deve instalar e executar actionlint"
    )
    assert "ACTIONLINT_SHA256" in reusable_text and "sha256sum -c -" in reusable_text, (
        "reusable-architecture-guard.yml deve verificar o SHA-256 do binário actionlint"
    )
    assert "scripts/check_workflow_permissions.py" in reusable_text, (
        "reusable-architecture-guard.yml deve invocar scripts/check_workflow_permissions.py"
    )
    assert "continue-on-error: true" not in reusable_text

    # Todas as actions em reusable-architecture-guard.yml continuam pinadas por SHA-40
    uses_lines = [line for line in reusable_text.splitlines() if line.lstrip().startswith("uses:")]
    assert uses_lines, "Esperada ao menos uma referência uses: no workflow reutilizável"
    for line in uses_lines:
        assert SHA40_USES_RE.match(line), f"Action não pinada em SHA-40: {line!r}"

    # O workflow real deve passar pela regra com zero violações
    real_reusable_violations = rule.evaluate_file(
        REUSABLE_GUARD_WORKFLOW,
        display_path=".github/workflows/reusable-architecture-guard.yml",
    )
    assert real_reusable_violations == [], (
        "reusable-architecture-guard.yml não deveria ter violações:\n"
        + "\n".join(v.format() for v in real_reusable_violations)
    )

    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)

        # 2. Job obrigatório em pull_request com continue-on-error: true no nível do job -> deve falhar
        job_level_wf = _write_workflow(
            tmp_root,
            "required-job-coe.yml",
            (
                "name: Required Job Gate\n"
                "on:\n"
                "  pull_request:\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  required-check:\n"
                "    runs-on: ubuntu-latest\n"
                "    continue-on-error: true\n"
                "    steps:\n"
                "      - name: Run gate\n"
                "        run: echo ok\n"
            ),
        )
        job_violations = rule.evaluate_file(job_level_wf, display_path="required-job-coe.yml")
        assert len(job_violations) == 1, f"Esperada 1 violação de job, obtido: {job_violations}"
        assert "continue-on-error" in job_violations[0].message
        assert job_violations[0].job == "required-check"

        cli_job = _run_guard_cli("--required-gates-only", str(job_level_wf))
        assert cli_job.returncode != 0, (
            f"CLI deveria retornar código != 0 para job com continue-on-error: true (stdout={cli_job.stdout})"
        )
        assert "continue-on-error" in cli_job.stderr

        # 3. Step obrigatório em workflow_call com continue-on-error: true -> deve falhar
        step_level_wf = _write_workflow(
            tmp_root,
            "reusable-step-coe.yml",
            (
                "name: Reusable Gate\n"
                "on:\n"
                "  workflow_call:\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  guard:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Run actionlint\n"
                "        continue-on-error: true\n"
                "        run: actionlint\n"
            ),
        )
        step_violations = rule.evaluate_file(step_level_wf, display_path="reusable-step-coe.yml")
        assert len(step_violations) == 1, f"Esperada 1 violação de step, obtido: {step_violations}"
        assert "continue-on-error" in step_violations[0].message
        assert "Run actionlint" in step_violations[0].message

        cli_step = _run_guard_cli("--required-gates-only", str(step_level_wf))
        assert cli_step.returncode != 0, (
            f"CLI deveria retornar código != 0 para step com continue-on-error: true (stdout={cli_step.stdout})"
        )
        assert "continue-on-error" in cli_step.stderr

        # 4. Expressão dinâmica em continue-on-error de portão obrigatório -> fail-closed
        dynamic_wf = _write_workflow(
            tmp_root,
            "dynamic-coe.yml",
            (
                "name: Dynamic Gate\n"
                "on:\n"
                "  workflow_call:\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  guard:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Conditional bypass\n"
                "        continue-on-error: ${{ inputs.allow_failure }}\n"
                "        run: echo bypass\n"
            ),
        )
        dyn_violations = rule.evaluate_file(dynamic_wf, display_path="dynamic-coe.yml")
        assert len(dyn_violations) == 1, (
            f"Esperada rejeição fail-closed de expressão dinâmica, obtido: {dyn_violations}"
        )

        # 5. Portão obrigatório limpo (sem continue-on-error ou explícito false) -> deve passar
        clean_wf = _write_workflow(
            tmp_root,
            "clean-gate.yml",
            (
                "name: Clean Gate\n"
                "on:\n"
                "  pull_request:\n"
                "  workflow_call:\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  guard:\n"
                "    runs-on: ubuntu-latest\n"
                "    continue-on-error: false\n"
                "    steps:\n"
                "      - name: Strict check\n"
                "        continue-on-error: false\n"
                "        run: echo strict\n"
            ),
        )
        assert rule.evaluate_file(clean_wf, display_path="clean-gate.yml") == []
        cli_clean = _run_guard_cli("--required-gates-only", str(clean_wf))
        assert cli_clean.returncode == 0, cli_clean.stdout + cli_clean.stderr

        # 6. Job explicitamente excluído de pull_request não gera falso positivo
        non_pr_job_wf = _write_workflow(
            tmp_root,
            "non-pr-job.yml",
            (
                "name: Post-merge Consolidation\n"
                "on:\n"
                "  pull_request:\n"
                "  push:\n"
                "    branches: [main]\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  post-merge-only:\n"
                "    if: github.event_name != 'pull_request'\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - name: Optional artifact fetch\n"
                "        continue-on-error: true\n"
                "        run: echo optional\n"
            ),
        )
        assert rule.evaluate_file(non_pr_job_wf, display_path="non-pr-job.yml") == []

    # 7. Todos os workflows reais do repositório devem passar na auditoria CLI fail-closed
    repo_cli = _run_guard_cli("--required-gates-only", "--workflows-dir", str(WORKFLOWS_DIR))
    assert repo_cli.returncode == 0, repo_cli.stdout + repo_cli.stderr


class WorkflowGuardsTests(unittest.TestCase):
    def test_rejects_continue_on_error_in_required_gates(self) -> None:
        test_rejects_continue_on_error_in_required_gates()


if __name__ == "__main__":
    unittest.main()

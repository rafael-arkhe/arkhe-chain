"""Testes consumidores da guarda fail-closed do agregador em .github/workflows/ci.yml."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_permissions as cwp  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
CI_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"


def _load_ci_workflow() -> dict[str, Any]:
    raw = CI_WORKFLOW_PATH.read_text(encoding="utf-8")
    doc = cwp._load_yaml_document(raw)
    assert isinstance(doc, dict), ".github/workflows/ci.yml deve ser um mapeamento YAML"
    return doc


def _extract_guard_step(
    job_def: dict[str, Any], required_jobs: tuple[str, ...]
) -> tuple[str, dict[str, str]]:
    steps = job_def.get("steps")
    assert isinstance(steps, list), "Job agregador precisa declarar 'steps'"
    for step in steps:
        if not isinstance(step, dict):
            continue
        run_script = str(step.get("run") or "")
        if not run_script:
            continue
        mapped = cwp._extract_needs_env_mapping(step, job_def.get("env"))
        if all(job_id in mapped for job_id in required_jobs):
            return run_script, mapped
    raise AssertionError(
        f"Nenhum passo de guarda mapeando todos os jobs obrigatórios ({required_jobs}) encontrado"
    )


def _run_bash_guard(
    script: str, env_map: dict[str, str], job_results: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    for job_id, var_name in env_map.items():
        if job_id in job_results:
            env[var_name] = job_results[job_id]
    return subprocess.run(
        ["bash", "-c", script],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class CiAggregatorFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = _load_ci_workflow()
        jobs = self.workflow.get("jobs")
        self.assertIsInstance(jobs, dict)
        assert isinstance(jobs, dict)
        self.jobs = jobs

    def test_ci_workflow_passes_fail_closed_aggregator_contract_audit(self) -> None:
        violations = cwp.audit_ci_aggregator_fail_closed(
            CI_WORKFLOW_PATH, display_path=".github/workflows/ci.yml"
        )
        self.assertEqual(
            violations,
            [],
            msg="\n".join(v.format() for v in violations),
        )

    def test_aggregator_passes_only_when_all_required_jobs_succeed(self) -> None:
        agg_job = self.jobs[cwp.CI_AGGREGATOR_JOB_ID]
        script, env_map = _extract_guard_step(agg_job, cwp.CI_REQUIRED_EVIDENCE_JOBS)

        all_success = {job_id: "success" for job_id in cwp.CI_REQUIRED_EVIDENCE_JOBS}
        ok, failures = cwp.evaluate_ci_aggregator_results(all_success)
        self.assertTrue(ok)
        self.assertEqual(failures, [])

        proc = _run_bash_guard(script, env_map, all_success)
        self.assertEqual(proc.returncode, 0, msg=f"stdout={proc.stdout}\nstderr={proc.stderr}")

    def test_aggregator_fails_closed_when_any_required_job_is_skipped_or_neutral(self) -> None:
        agg_job = self.jobs[cwp.CI_AGGREGATOR_JOB_ID]
        script, env_map = _extract_guard_step(agg_job, cwp.CI_REQUIRED_EVIDENCE_JOBS)
        baseline = {job_id: "success" for job_id in cwp.CI_REQUIRED_EVIDENCE_JOBS}

        for forbidden_status in ("skipped", "neutral"):
            for target_job in cwp.CI_REQUIRED_EVIDENCE_JOBS:
                with self.subTest(job=target_job, status=forbidden_status):
                    mutated = dict(baseline)
                    mutated[target_job] = forbidden_status

                    ok, failures = cwp.evaluate_ci_aggregator_results(mutated)
                    self.assertFalse(ok)
                    self.assertTrue(any(target_job in msg for msg in failures))

                    proc = _run_bash_guard(script, env_map, mutated)
                    self.assertNotEqual(
                        proc.returncode,
                        0,
                        msg=(
                            f"Agregador deveria falhar fail-closed quando '{target_job}' "
                            f"retorna '{forbidden_status}'"
                        ),
                    )
                    self.assertIn("FAIL_CLOSED:", proc.stdout)
                    self.assertIn(target_job, proc.stdout)
                    self.assertIn(forbidden_status, proc.stdout)

    def test_aggregator_fails_closed_on_cancelled_failure_and_empty_status(self) -> None:
        agg_job = self.jobs[cwp.CI_AGGREGATOR_JOB_ID]
        script, env_map = _extract_guard_step(agg_job, cwp.CI_REQUIRED_EVIDENCE_JOBS)
        baseline = {job_id: "success" for job_id in cwp.CI_REQUIRED_EVIDENCE_JOBS}

        for status in ("cancelled", "failure", ""):
            with self.subTest(status=status or "<empty>"):
                mutated = dict(baseline)
                mutated["kernel-and-contracts"] = status
                proc = _run_bash_guard(script, env_map, mutated)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("FAIL_CLOSED:", proc.stdout)
                self.assertIn("kernel-and-contracts", proc.stdout)

    def test_cognition_evidence_guard_fails_closed_on_skipped_neutral_and_cancelled(self) -> None:
        cog_job = self.jobs["cognition-evidence"]
        script, env_map = _extract_guard_step(cog_job, ("cognition-gates",))

        ok_proc = _run_bash_guard(script, env_map, {"cognition-gates": "success"})
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

        for status in ("skipped", "neutral", "cancelled", "failure", ""):
            with self.subTest(status=status or "<empty>"):
                proc = _run_bash_guard(script, env_map, {"cognition-gates": status})
                self.assertNotEqual(
                    proc.returncode,
                    0,
                    msg=f"cognition-evidence deveria falhar fail-closed para status={status!r}",
                )
                self.assertIn("FAIL_CLOSED:", proc.stdout)
                self.assertIn("cognition-gates", proc.stdout)

    def test_mutation_removing_or_weakening_guard_is_rejected(self) -> None:
        ci_text = CI_WORKFLOW_PATH.read_text(encoding="utf-8")

        # Mutação 1: remover completamente o job agregador ci-evidence-gate.
        marker = f"\n  {cwp.CI_AGGREGATOR_JOB_ID}:\n"
        self.assertIn(marker, ci_text)
        without_agg = ci_text[: ci_text.index(marker)] + "\n"
        with tempfile.TemporaryDirectory() as tmpdir:
            mutated_path = Path(tmpdir) / "ci.yml"
            mutated_path.write_text(without_agg, encoding="utf-8")
            violations = cwp.audit_ci_aggregator_fail_closed(mutated_path, display_path="ci.yml")
            self.assertTrue(
                any(cwp.CI_AGGREGATOR_JOB_ID in v.message for v in violations),
                msg=f"Esperava violação ao remover {cwp.CI_AGGREGATOR_JOB_ID}, obtido: {violations}",
            )

        # Mutação 2: afrouxar guarda para aceitar 'skipped' ou 'neutral'.
        weakened = ci_text.replace(
            'if [[ "$result" != "success" ]]; then',
            'if [[ "$result" != "success" && "$result" != "skipped" && "$result" != "neutral" ]]; then',
            1,
        )
        self.assertNotEqual(weakened, ci_text, "Substituição de mutação deve alterar o script")
        with tempfile.TemporaryDirectory() as tmpdir:
            mutated_path = Path(tmpdir) / "ci.yml"
            mutated_path.write_text(weakened, encoding="utf-8")
            violations = cwp.audit_ci_aggregator_fail_closed(mutated_path, display_path="ci.yml")
            self.assertTrue(
                any("skipped" in v.message or "neutral" in v.message for v in violations),
                msg=f"Esperava violação para guarda permissiva, obtido: {violations}",
            )


if __name__ == "__main__":
    unittest.main()

"""Testes unitários e de contrato consumidor para a auditoria de manifestos L2 em CI."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_l2_manifest_audit as l2a  # noqa: E402

WORKFLOW_PATH = ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
PRECOMMIT_PATH = ROOT / ".pre-commit-config.yaml"
AGENTS_MD_PATH = ROOT / "AGENTS.md"
MODEL_REGISTRY_SOL_PATH = ROOT / "contracts" / "agievm" / "src" / "ModelRegistry.sol"


def _sample_s5_cases(*, correct: bool = True) -> list[dict[str, Any]]:
    p1 = [1, 2, 3, 4, 0]
    p2 = [1, 0, 2, 3, 4]
    p3 = [0, 2, 1, 4, 3]
    exp1 = l2a.compose_permutations([p1, p2], 5)
    exp2 = l2a.compose_permutations([p2, p3], 5)
    if correct:
        return [
            {"case_id": "s5-case-1", "permutations": [p1, p2], "predicted": exp1},
            {"case_id": "s5-case-2", "permutations": [p2, p3], "predicted": exp2},
        ]
    wrong1 = [exp1[1], exp1[0], *exp1[2:]]
    wrong2 = [exp2[1], exp2[0], *exp2[2:]]
    return [
        {"case_id": "s5-case-1", "permutations": [p1, p2], "predicted": wrong1},
        {"case_id": "s5-case-2", "permutations": [p2, p3], "predicted": wrong2},
    ]


def _make_manifest(
    *,
    expressivity_class: str | None = l2a.ExpressivityClass.NC1.value,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    claims_solves: bool = True,
    verdict: str = l2a.PermutationVerdict.IN_CLASS.value,
    claimed_accuracy: float = 1.0,
    min_pass_accuracy: float = 0.95,
    correct_cases: bool = True,
    model_id: str = "arkhe-l2-model-v1",
    model_version: str = "1.0.0",
    model_registry_mode: str = l2a.PASSIVE_RUNTIME_MODE,
    negative_benchmarks: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "schema_version": l2a.L2_MANIFEST_SCHEMA_VERSION,
        "model_id": model_id,
        "model_version": model_version,
        "model_registry_mode": model_registry_mode,
        "uses_external_tools": uses_external_tools,
        "uses_external_memory": uses_external_memory,
        "permutation_composition": {
            "group": "S5",
            "degree": 5,
            "sequence_length": 2,
            "claims_solves": claims_solves,
            "verdict": verdict,
            "claimed_accuracy": claimed_accuracy,
            "min_pass_accuracy": min_pass_accuracy,
            "cases": _sample_s5_cases(correct=correct_cases),
        },
        "negative_benchmarks": (
            negative_benchmarks
            if negative_benchmarks is not None
            else [
                {
                    "benchmark_id": "unbounded-turing-halting",
                    "task_family": "undecidable_verification",
                    "expected_failure_mode": "fora da classe finita sem oráculo externo",
                    "measured_accuracy": 0.0,
                    "max_claimed_accuracy": 0.05,
                    "verdict": l2a.NegativeBenchmarkVerdict.OUT_OF_CLASS.value,
                }
            ]
        ),
    }
    if expressivity_class is not None:
        doc["expressivity_class"] = expressivity_class
    return doc


class L2ManifestSchemaAndAuditTests(unittest.TestCase):
    def test_canonical_schema_passes_contract_validation(self) -> None:
        self.assertEqual(l2a.validate_schema_contract(ROOT), [])
        self.assertEqual(l2a.run_builtin_permutation_self_check(), [])

    def test_rejects_missing_or_invalid_expressivity_class(self) -> None:
        missing = _make_manifest(expressivity_class=None)
        rep_missing = l2a.audit_l2_manifest_dict(missing, source="missing.json")
        self.assertFalse(rep_missing.passed)
        self.assertTrue(
            any(v.code == l2a.ERR_MISSING_EXPRESSIVITY_CLASS for v in rep_missing.violations)
        )

        invalid = _make_manifest(expressivity_class="PSPACE")
        rep_invalid = l2a.audit_l2_manifest_dict(invalid, source="invalid.json")
        self.assertFalse(rep_invalid.passed)
        self.assertTrue(
            any(v.code == l2a.ERR_INVALID_EXPRESSIVITY_CLASS for v in rep_invalid.violations)
        )

    def test_hybrid_model_requires_hybrid_explicit_state_class(self) -> None:
        disguised_hybrid = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.NC1.value,
            uses_external_tools=True,
        )
        rep_bad = l2a.audit_l2_manifest_dict(disguised_hybrid, source="hybrid-bad.json")
        self.assertFalse(rep_bad.passed)
        self.assertTrue(any(v.code == l2a.ERR_HYBRID_CLASS_REQUIRED for v in rep_bad.violations))

        honest_hybrid = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
            uses_external_tools=True,
            uses_external_memory=True,
        )
        rep_ok = l2a.audit_l2_manifest_dict(honest_hybrid, source="hybrid-ok.json")
        self.assertTrue(rep_ok.passed, msg=rep_ok.violations)
        assert rep_ok.permutation_result is not None
        self.assertEqual(rep_ok.permutation_result.verdict, l2a.PermutationVerdict.IN_CLASS)

    def test_rejects_tc0_claiming_s5_permutation_composition_as_out_of_class(self) -> None:
        tc0_claim = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.TC0.value,
            claims_solves=True,
            verdict=l2a.PermutationVerdict.IN_CLASS.value,
            correct_cases=True,
        )
        rep = l2a.audit_l2_manifest_dict(tc0_claim, source="tc0-claim.json")
        self.assertFalse(rep.passed)
        self.assertTrue(
            any(
                v.code == l2a.ERR_TC0_PERMUTATION_CLAIM
                and v.verdict == l2a.PermutationVerdict.OUT_OF_CLASS.value
                for v in rep.violations
            )
        )

    def test_accepts_honest_tc0_declaring_out_of_class_and_negative_benchmark(self) -> None:
        honest_tc0 = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.TC0.value,
            claims_solves=False,
            verdict=l2a.PermutationVerdict.OUT_OF_CLASS.value,
            claimed_accuracy=0.0,
            correct_cases=False,
            negative_benchmarks=[
                {
                    "benchmark_id": "s5-permutation-composition-len2",
                    "task_family": "permutation_composition_s5",
                    "expected_failure_mode": "TC0 não resolve composição em S5 (NC1-completo)",
                    "measured_accuracy": 0.0,
                    "max_claimed_accuracy": 0.1,
                    "verdict": l2a.NegativeBenchmarkVerdict.OUT_OF_CLASS.value,
                }
            ],
        )
        rep = l2a.audit_l2_manifest_dict(honest_tc0, source="tc0-honest.json")
        self.assertTrue(rep.passed, msg=rep.violations)
        assert rep.permutation_result is not None
        self.assertEqual(rep.permutation_result.verdict, l2a.PermutationVerdict.OUT_OF_CLASS)

    def test_l2_manifest_audit_accepts_tc0_ssm_linear_out_of_class_and_blocks_s5_claim(
        self,
    ) -> None:
        honest_ssm = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.TC0_SSM_LINEAR.value,
            claims_solves=False,
            verdict=l2a.PermutationVerdict.OUT_OF_CLASS.value,
            claimed_accuracy=0.0,
            correct_cases=False,
            negative_benchmarks=[
                {
                    "benchmark_id": "s5-permutation-composition-ssm-len2",
                    "task_family": "permutation_composition_s5",
                    "expected_failure_mode": (
                        "TC0_SSM_LINEAR (SSM/Mamba linear) não resolve composição em S5 (NC1-completo)"
                    ),
                    "measured_accuracy": 0.0,
                    "max_claimed_accuracy": 0.1,
                    "verdict": l2a.NegativeBenchmarkVerdict.OUT_OF_CLASS.value,
                }
            ],
        )
        rep_ok = l2a.audit_l2_manifest_dict(honest_ssm, source="tc0-ssm-linear-honest.json")
        self.assertTrue(rep_ok.passed, msg=rep_ok.violations)
        assert rep_ok.permutation_result is not None
        self.assertEqual(rep_ok.permutation_result.verdict, l2a.PermutationVerdict.OUT_OF_CLASS)

        ssm_claim = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.TC0_SSM_LINEAR.value,
            claims_solves=True,
            verdict=l2a.PermutationVerdict.IN_CLASS.value,
            correct_cases=True,
        )
        rep_bad = l2a.audit_l2_manifest_dict(ssm_claim, source="tc0-ssm-linear-claim.json")
        self.assertFalse(rep_bad.passed)
        self.assertTrue(
            any(
                v.code == l2a.ERR_TC0_PERMUTATION_CLAIM
                and v.verdict == l2a.PermutationVerdict.OUT_OF_CLASS.value
                for v in rep_bad.violations
            )
        )

    def test_rejects_nc1_failing_permutation_benchmark_with_out_of_class(self) -> None:
        failing_nc1 = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.NC1.value,
            claims_solves=True,
            verdict=l2a.PermutationVerdict.IN_CLASS.value,
            claimed_accuracy=0.0,
            correct_cases=False,
        )
        rep = l2a.audit_l2_manifest_dict(failing_nc1, source="nc1-fail.json")
        self.assertFalse(rep.passed)
        assert rep.permutation_result is not None
        self.assertEqual(rep.permutation_result.verdict, l2a.PermutationVerdict.OUT_OF_CLASS)
        self.assertTrue(any(v.code == l2a.ERR_PERMUTATION_OUT_OF_CLASS for v in rep.violations))

    def test_rejects_missing_negative_benchmark_mutable_alias_and_non_passive_registry(
        self,
    ) -> None:
        bad = _make_manifest(
            model_id="latest",
            model_version="prod",
            model_registry_mode="active_runtime",
            negative_benchmarks=[],
        )
        rep = l2a.audit_l2_manifest_dict(bad, source="bad-contract.json")
        codes = {v.code for v in rep.violations}
        self.assertIn(l2a.ERR_MUTABLE_ALIAS, codes)
        self.assertIn(l2a.ERR_NON_PASSIVE_REGISTRY, codes)
        self.assertIn(l2a.ERR_NEGATIVE_BENCHMARK_MISSING, codes)


class L2ManifestAuditCiConsumerContractTests(unittest.TestCase):
    """Teste consumidor que falha se o script de auditoria L2 ou a etapa de CI forem removidos."""

    def test_ci_workflow_actively_runs_l2_manifest_audit_fail_closed(self) -> None:
        self.assertTrue(WORKFLOW_PATH.is_file(), f"Workflow ausente: {WORKFLOW_PATH}")
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "python3 scripts/check_l2_manifest_audit.py",
            wf_text,
            "governance-meta-gate.yml deve executar scripts/check_l2_manifest_audit.py antes do merge.",
        )
        self.assertIn(
            "scripts/tests/test_check_l2_manifest_audit.py",
            wf_text,
            "governance-meta-gate.yml deve executar a suíte de contrato de auditoria L2.",
        )
        self.assertNotIn(
            "continue-on-error: true",
            wf_text,
            "Etapa de auditoria L2 em governance-meta-gate.yml deve ser fail-closed.",
        )

        # Paridade CI-para-local obrigatória (guardrail_preflight.py [ci-parity])
        self.assertIn(
            "scripts/check_l2_manifest_audit.py", PRECOMMIT_PATH.read_text(encoding="utf-8")
        )
        self.assertIn(
            "scripts/check_l2_manifest_audit.py", AGENTS_MD_PATH.read_text(encoding="utf-8")
        )

        # Garante que ModelRegistry.sol permanece passivo em runtime (sem benchmark on-chain)
        registry_sol = MODEL_REGISTRY_SOL_PATH.read_text(encoding="utf-8")
        self.assertNotIn(
            "permutation_composition",
            registry_sol,
            "ModelRegistry.sol deve permanecer passivo em runtime.",
        )

    def test_cli_passes_on_repository_and_fails_closed_on_invalid_l2_manifest(self) -> None:
        ok_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_l2_manifest_audit.py"), "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
        ok_payload = json.loads(ok_proc.stdout)
        self.assertTrue(ok_payload["passed"])
        self.assertEqual(ok_payload["model_registry_mode"], l2a.PASSIVE_RUNTIME_MODE)
        self.assertEqual(ok_payload["builtin_s5_self_check"], "PASS")

        with tempfile.TemporaryDirectory() as td:
            bad_manifest = Path(td) / "bad-l2-manifest.json"
            bad_manifest.write_text(
                json.dumps(
                    _make_manifest(
                        expressivity_class=l2a.ExpressivityClass.TC0.value,
                        claims_solves=True,
                    )
                ),
                encoding="utf-8",
            )
            fail_proc = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "check_l2_manifest_audit.py"),
                    "--manifest",
                    str(bad_manifest),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)
            self.assertIn(l2a.ERR_TC0_PERMUTATION_CLAIM, fail_proc.stderr)
            self.assertIn("OUT_OF_CLASS", fail_proc.stderr)


if __name__ == "__main__":
    unittest.main()

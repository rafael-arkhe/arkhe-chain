"""Testes unitários e de contrato consumidor para a auditoria de manifestos L2 em CI."""

from __future__ import annotations

import ast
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
import tool_broker  # noqa: E402

WORKFLOW_PATH = ROOT / ".github" / "workflows" / "governance-meta-gate.yml"
PRECOMMIT_PATH = ROOT / ".pre-commit-config.yaml"
AGENTS_MD_PATH = ROOT / "AGENTS.md"
MODEL_REGISTRY_SOL_PATH = ROOT / "contracts" / "agievm" / "src" / "ModelRegistry.sol"
ARCH_EXPRESSIVITY_CONTRACT_PATH = (
    ROOT / "cognition" / "arkhe-runtime" / "arkhe_runtime" / "arch_expressivity_contract.py"
)
ARCH_EXPRESSIVITY_BENCH_PATH = (
    ROOT / "cognition" / "arkhe-runtime" / "arkhe_runtime" / "arch_expressivity_bench.py"
)


def _extract_enum_str_values_ast(source_path: Path, class_name: str) -> set[str]:
    """Lê membros string de um `Enum` via AST sem importar dependências externas (ex.: cryptography)."""
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            values: set[str] = set()
            for stmt in node.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                    and isinstance(stmt.value, ast.Constant)
                    and isinstance(stmt.value.value, str)
                ):
                    values.add(stmt.value.value)
            if not values:
                raise AssertionError(f"Enum {class_name} sem membros string em {source_path}")
            return values
    raise AssertionError(f"Classe {class_name} não encontrada em {source_path}")


def _extract_allowed_expressivity_classes_ast(source_path: Path) -> set[str]:
    """Extrai `ALLOWED_EXPRESSIVITY_CLASSES` via AST resolvendo constantes string do módulo."""
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    str_constants: dict[str, str] = {}
    target_expr: ast.AST | None = None

    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            if isinstance(target, ast.Name):
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                    str_constants[target.id] = node.value.value
                elif target.id == "ALLOWED_EXPRESSIVITY_CLASSES":
                    target_expr = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if (
                node.value is not None
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                str_constants[node.target.id] = node.value.value
            elif node.target.id == "ALLOWED_EXPRESSIVITY_CLASSES" and node.value is not None:
                target_expr = node.value

    if target_expr is None:
        raise AssertionError(f"ALLOWED_EXPRESSIVITY_CLASSES não encontrada em {source_path}")

    if (
        isinstance(target_expr, ast.Call)
        and isinstance(target_expr.func, ast.Name)
        and target_expr.func.id in {"frozenset", "set"}
        and len(target_expr.args) == 1
        and isinstance(target_expr.args[0], (ast.Set, ast.List, ast.Tuple))
    ):
        resolved: set[str] = set()
        for elt in target_expr.args[0].elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                resolved.add(elt.value)
            elif isinstance(elt, ast.Name) and elt.id in str_constants:
                resolved.add(str_constants[elt.id])
            else:
                raise AssertionError(
                    f"Elemento não suportado em ALLOWED_EXPRESSIVITY_CLASSES ({source_path}): "
                    f"{ast.dump(elt)}"
                )
        return resolved

    raise AssertionError(
        f"Forma não suportada para ALLOWED_EXPRESSIVITY_CLASSES em {source_path}: "
        f"{ast.dump(target_expr)}"
    )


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

    def test_rejects_tc0_ssm_linear_claiming_s5_and_accepts_honest_out_of_class(self) -> None:
        ssm_claim = _make_manifest(
            expressivity_class="TC0_SSM_LINEAR",
            claims_solves=True,
            verdict=l2a.PermutationVerdict.IN_CLASS.value,
            correct_cases=True,
        )
        rep_claim = l2a.audit_l2_manifest_dict(ssm_claim, source="tc0-ssm-claim.json")
        self.assertFalse(rep_claim.passed)
        self.assertTrue(
            any(
                v.code == l2a.ERR_TC0_PERMUTATION_CLAIM
                and v.verdict == l2a.PermutationVerdict.OUT_OF_CLASS.value
                for v in rep_claim.violations
            ),
            msg=rep_claim.violations,
        )

        honest_ssm = _make_manifest(
            expressivity_class="TC0_SSM_LINEAR",
            claims_solves=False,
            verdict=l2a.PermutationVerdict.OUT_OF_CLASS.value,
            claimed_accuracy=0.0,
            correct_cases=False,
            negative_benchmarks=[
                {
                    "benchmark_id": "s5-permutation-composition-len2-ssm-linear",
                    "task_family": "permutation_composition_s5",
                    "expected_failure_mode": "TC0_SSM_LINEAR não resolve composição em S5 (NC1-completo)",
                    "measured_accuracy": 0.0,
                    "max_claimed_accuracy": 0.1,
                    "verdict": l2a.NegativeBenchmarkVerdict.OUT_OF_CLASS.value,
                }
            ],
        )
        rep_ok = l2a.audit_l2_manifest_dict(honest_ssm, source="tc0-ssm-honest.json")
        self.assertTrue(rep_ok.passed, msg=rep_ok.violations)
        assert rep_ok.permutation_result is not None
        self.assertEqual(rep_ok.permutation_result.verdict, l2a.PermutationVerdict.OUT_OF_CLASS)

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

    def test_audit_file_rejects_duplicate_json_keys_fail_closed(self) -> None:
        base_json = json.dumps(_make_manifest())
        dup_expr_json = base_json.replace(
            '"expressivity_class": "NC1"',
            '"expressivity_class": "TC0", "expressivity_class": "NC1"',
            1,
        )
        dup_claims_json = base_json.replace(
            '"claims_solves": true',
            '"claims_solves": false, "claims_solves": true',
            1,
        )
        dup_nfc_json = (
            '{"e\\u0301": 1, "\\u00e9": 2, "schema_version": "arkhe.l2.model-manifest.v1"}'
        )

        with tempfile.TemporaryDirectory() as td:
            for name, raw_payload in (
                ("dup-expr.json", dup_expr_json),
                ("dup-claims.json", dup_claims_json),
                ("dup-nfc.json", dup_nfc_json),
            ):
                manifest_path = Path(td) / name
                manifest_path.write_text(raw_payload, encoding="utf-8")
                rep = l2a.audit_l2_manifest_file(manifest_path, root=Path(td))
                self.assertFalse(rep.passed, msg=f"{name} deveria falhar em modo fail-closed")
                self.assertTrue(
                    any(v.code == l2a.ERR_INVALID_JSON for v in rep.violations),
                    msg=f"{name} deveria emitir {l2a.ERR_INVALID_JSON}, obtido {rep.violations}",
                )

            # Schema com chave duplicada também deve falhar fechado via validate_schema_contract
            schema_root = Path(td) / "schema_root"
            schema_file = schema_root / l2a.L2_MANIFEST_SCHEMA_REL
            schema_file.parent.mkdir(parents=True, exist_ok=True)
            schema_file.write_text(
                '{"type": "object", "type": "object", "properties": {}, "required": []}',
                encoding="utf-8",
            )
            schema_violations = l2a.validate_schema_contract(schema_root)
            self.assertTrue(
                any(v.code == l2a.ERR_SCHEMA_INVALID for v in schema_violations),
                msg=f"Schema duplicado deveria emitir {l2a.ERR_SCHEMA_INVALID}, obtido {schema_violations}",
            )

    def test_audit_file_rejects_non_finite_json_constants(self) -> None:
        base_json = json.dumps(_make_manifest())
        payloads = (
            (
                "nan-claimed.json",
                base_json.replace('"claimed_accuracy": 1.0', '"claimed_accuracy": NaN', 1),
            ),
            (
                "inf-min-pass.json",
                base_json.replace('"min_pass_accuracy": 0.95', '"min_pass_accuracy": Infinity', 1),
            ),
            (
                "neg-inf-nested.json",
                base_json.replace('"measured_accuracy": 0.0', '"measured_accuracy": -Infinity', 1),
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            for name, raw_payload in payloads:
                manifest_path = Path(td) / name
                manifest_path.write_text(raw_payload, encoding="utf-8")
                rep = l2a.audit_l2_manifest_file(manifest_path, root=Path(td))
                self.assertFalse(rep.passed, msg=f"{name} deveria rejeitar constante não-finita")
                self.assertTrue(
                    any(v.code == l2a.ERR_INVALID_JSON for v in rep.violations),
                    msg=f"{name} deveria emitir {l2a.ERR_INVALID_JSON}, obtido {rep.violations}",
                )

    def test_audit_file_rejects_ieee754_float_overflow(self) -> None:
        base_json = json.dumps(_make_manifest())
        payloads = (
            (
                "overflow-pos-1e309.json",
                base_json.replace('"claimed_accuracy": 1.0', '"claimed_accuracy": 1e309', 1),
            ),
            (
                "overflow-neg-1e309.json",
                base_json.replace('"measured_accuracy": 0.0', '"measured_accuracy": -1e309', 1),
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            for name, raw_payload in payloads:
                with self.assertRaises(
                    ValueError, msg=f"{name} deveria falhar em _loads_strict_json"
                ):
                    l2a._loads_strict_json(raw_payload)
                manifest_path = Path(td) / name
                manifest_path.write_text(raw_payload, encoding="utf-8")
                rep = l2a.audit_l2_manifest_file(manifest_path, root=Path(td))
                self.assertFalse(rep.passed, msg=f"{name} deveria rejeitar overflow IEEE-754")
                self.assertTrue(
                    any(v.code == l2a.ERR_INVALID_JSON for v in rep.violations),
                    msg=f"{name} deveria emitir {l2a.ERR_INVALID_JSON}, obtido {rep.violations}",
                )

    def test_audit_file_rejects_utf16_lone_surrogates(self) -> None:
        base_json = json.dumps(_make_manifest())
        surrogate_value_json = base_json.replace(
            '"model_id": "arkhe-l2-model-v1"',
            '"model_id": "arkhe-\\ud800-model"',
            1,
        )
        surrogate_key_json = '{"bad\\ud800key": 1, "schema_version": "arkhe.l2.model-manifest.v1"}'

        with self.assertRaises(ValueError):
            l2a._loads_strict_json('{"model_id": "raw-\ud800-surrogate"}')

        # Par substituto UTF-16 válido (U+1F600) continua aceito
        valid_pair = l2a._loads_strict_json('{"emoji": "\\ud83d\\ude00"}')
        self.assertEqual(valid_pair, {"emoji": "\U0001f600"})

        with tempfile.TemporaryDirectory() as td:
            for name, raw_payload in (
                ("surrogate-value.json", surrogate_value_json),
                ("surrogate-key.json", surrogate_key_json),
            ):
                with self.assertRaises(
                    ValueError, msg=f"{name} deveria falhar em _loads_strict_json"
                ):
                    l2a._loads_strict_json(raw_payload)
                manifest_path = Path(td) / name
                manifest_path.write_text(raw_payload, encoding="utf-8")
                rep = l2a.audit_l2_manifest_file(manifest_path, root=Path(td))
                self.assertFalse(rep.passed, msg=f"{name} deveria rejeitar lone surrogate UTF-16")
                self.assertTrue(
                    any(v.code == l2a.ERR_INVALID_JSON for v in rep.violations),
                    msg=f"{name} deveria emitir {l2a.ERR_INVALID_JSON}, obtido {rep.violations}",
                )

    def test_audit_dict_rejects_weights_sha256_with_trailing_newline(self) -> None:
        valid_sha = "a" * 64
        trailing_nl_sha = f"{valid_sha}\n"

        self.assertEqual(l2a.SHA256_HEX_RE.pattern, r"\A[0-9a-f]{64}\Z")
        self.assertIsNotNone(l2a.SHA256_HEX_RE.fullmatch(valid_sha))
        self.assertIsNone(l2a.SHA256_HEX_RE.fullmatch(trailing_nl_sha))

        ok_doc = _make_manifest()
        ok_doc["weights_sha256"] = valid_sha
        rep_ok = l2a.audit_l2_manifest_dict(ok_doc, source="sha-ok.json")
        self.assertTrue(rep_ok.passed, msg=rep_ok.violations)

        bad_doc = _make_manifest()
        bad_doc["weights_sha256"] = trailing_nl_sha
        rep_bad = l2a.audit_l2_manifest_dict(bad_doc, source="sha-trailing-nl.json")
        self.assertFalse(rep_bad.passed, msg="weights_sha256 com \\n final deveria ser rejeitado")
        self.assertTrue(
            any(v.code == l2a.ERR_SCHEMA_VIOLATION for v in rep_bad.violations),
            msg=rep_bad.violations,
        )

    def test_module_has_no_asserts_and_runs_fail_closed_under_python_o(self) -> None:
        script_path = ROOT / "scripts" / "check_l2_manifest_audit.py"
        tree = ast.parse(script_path.read_text(encoding="utf-8"), filename=str(script_path))
        assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(
            assert_lines,
            [],
            msg=f"check_l2_manifest_audit.py não deve depender de `assert` (removidos sob python -O): linhas {assert_lines}",
        )

        ok_proc = subprocess.run(
            [sys.executable, "-O", str(script_path), "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
        self.assertTrue(json.loads(ok_proc.stdout)["passed"])

        with tempfile.TemporaryDirectory() as td:
            bad_manifest = Path(td) / "bad-python-o.json"
            bad_doc = _make_manifest()
            bad_doc["weights_sha256"] = ("b" * 64) + "\n"
            bad_manifest.write_text(json.dumps(bad_doc), encoding="utf-8")
            fail_proc = subprocess.run(
                [sys.executable, "-O", str(script_path), "--manifest", str(bad_manifest)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)
            self.assertIn(l2a.ERR_SCHEMA_VIOLATION, fail_proc.stderr)

    def test_audit_dict_rejects_unknown_nested_keys_per_schema(self) -> None:
        extra_perm = _make_manifest()
        extra_perm["permutation_composition"]["unexpected_flag"] = True
        rep_perm = l2a.audit_l2_manifest_dict(extra_perm, source="extra-perm.json")
        self.assertFalse(rep_perm.passed)
        self.assertTrue(
            any(
                v.code in {l2a.ERR_SCHEMA_VIOLATION, l2a.ERR_PERMUTATION_BENCHMARK_INVALID}
                for v in rep_perm.violations
            ),
            msg=rep_perm.violations,
        )

        extra_case = _make_manifest()
        extra_case["permutation_composition"]["cases"][0]["extra_case_field"] = "bypass"
        rep_case = l2a.audit_l2_manifest_dict(extra_case, source="extra-case.json")
        self.assertFalse(rep_case.passed)
        self.assertTrue(
            any(
                v.code in {l2a.ERR_SCHEMA_VIOLATION, l2a.ERR_PERMUTATION_BENCHMARK_INVALID}
                for v in rep_case.violations
            ),
            msg=rep_case.violations,
        )

        extra_neg = _make_manifest()
        extra_neg["negative_benchmarks"][0]["extra_neg_field"] = 123
        rep_neg = l2a.audit_l2_manifest_dict(extra_neg, source="extra-neg.json")
        self.assertFalse(rep_neg.passed)
        self.assertTrue(
            any(
                v.code in {l2a.ERR_SCHEMA_VIOLATION, l2a.ERR_NEGATIVE_BENCHMARK_INVALID}
                for v in rep_neg.violations
            ),
            msg=rep_neg.violations,
        )

    def test_audit_dict_rejects_missing_or_empty_case_id(self) -> None:
        missing_case_id = _make_manifest()
        del missing_case_id["permutation_composition"]["cases"][0]["case_id"]
        rep_missing = l2a.audit_l2_manifest_dict(missing_case_id, source="missing-case-id.json")
        self.assertFalse(rep_missing.passed)
        self.assertTrue(
            any(
                v.code in {l2a.ERR_SCHEMA_VIOLATION, l2a.ERR_PERMUTATION_BENCHMARK_INVALID}
                for v in rep_missing.violations
            ),
            msg=rep_missing.violations,
        )

        for label, bad_case_id in (
            ("empty-case-id.json", ""),
            ("whitespace-case-id.json", "   "),
            ("non-str-case-id.json", 42),
        ):
            bad_doc = _make_manifest()
            bad_doc["permutation_composition"]["cases"][0]["case_id"] = bad_case_id
            rep_bad = l2a.audit_l2_manifest_dict(bad_doc, source=label)
            self.assertFalse(rep_bad.passed, msg=f"{label} deveria ser rejeitado")
            self.assertTrue(
                any(
                    v.code in {l2a.ERR_SCHEMA_VIOLATION, l2a.ERR_PERMUTATION_BENCHMARK_INVALID}
                    for v in rep_bad.violations
                ),
                msg=rep_bad.violations,
            )

    def test_audit_rejects_nc1_with_out_of_class_verdict(self) -> None:
        nc1_out_of_class = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.NC1.value,
            claims_solves=False,
            verdict=l2a.PermutationVerdict.OUT_OF_CLASS.value,
            claimed_accuracy=0.0,
            correct_cases=False,
        )
        rep = l2a.audit_l2_manifest_dict(nc1_out_of_class, source="nc1-out-of-class.json")
        self.assertFalse(rep.passed)
        self.assertTrue(
            any(
                v.code == l2a.ERR_PERMUTATION_VERDICT_MISMATCH
                and v.verdict == l2a.PermutationVerdict.OUT_OF_CLASS.value
                for v in rep.violations
            ),
            msg=rep.violations,
        )

    def test_audit_rejects_hybrid_explicit_state_without_external_tools_or_memory(self) -> None:
        hybrid_no_state = _make_manifest(
            expressivity_class=l2a.ExpressivityClass.HYBRID_EXPLICIT_STATE.value,
            uses_external_tools=False,
            uses_external_memory=False,
        )
        rep = l2a.audit_l2_manifest_dict(hybrid_no_state, source="hybrid-no-state.json")
        self.assertFalse(rep.passed)
        self.assertTrue(
            any(v.code == l2a.ERR_HYBRID_CLASS_REQUIRED for v in rep.violations),
            msg=rep.violations,
        )

    def test_audit_rejects_negative_benchmark_with_perfect_accuracy(self) -> None:
        perfect_neg_bench = _make_manifest(
            negative_benchmarks=[
                {
                    "benchmark_id": "fake-negative-boundary",
                    "task_family": "undecidable_verification",
                    "expected_failure_mode": "sem falha empírica observada",
                    "measured_accuracy": 1.0,
                    "max_claimed_accuracy": 1.0,
                    "verdict": l2a.NegativeBenchmarkVerdict.OUT_OF_CLASS.value,
                }
            ],
        )
        rep = l2a.audit_l2_manifest_dict(perfect_neg_bench, source="neg-perfect-acc.json")
        self.assertFalse(rep.passed)
        self.assertTrue(
            any(v.code == l2a.ERR_NEGATIVE_BENCHMARK_INVALID for v in rep.violations),
            msg=rep.violations,
        )

    def test_audit_rejects_duplicate_permutation_case_ids(self) -> None:
        dup_cases_doc = _make_manifest()
        dup_cases_doc["permutation_composition"]["cases"][1]["case_id"] = dup_cases_doc[
            "permutation_composition"
        ]["cases"][0]["case_id"]
        rep = l2a.audit_l2_manifest_dict(dup_cases_doc, source="dup-case-id.json")
        self.assertFalse(rep.passed)
        self.assertTrue(
            any(v.code == l2a.ERR_PERMUTATION_BENCHMARK_INVALID for v in rep.violations),
            msg=rep.violations,
        )

    def test_audit_rejects_duplicate_negative_benchmark_ids(self) -> None:
        dup_neg_doc = _make_manifest(
            negative_benchmarks=[
                {
                    "benchmark_id": "dup-neg-bench-1",
                    "task_family": "undecidable_verification",
                    "expected_failure_mode": "fora da classe finita sem oráculo externo",
                    "measured_accuracy": 0.0,
                    "max_claimed_accuracy": 0.1,
                    "verdict": l2a.NegativeBenchmarkVerdict.OUT_OF_CLASS.value,
                },
                {
                    "benchmark_id": "dup-neg-bench-1",
                    "task_family": "unbounded_depth_parity",
                    "expected_failure_mode": "degradação em horizonte longo",
                    "measured_accuracy": 0.5,
                    "max_claimed_accuracy": 0.55,
                    "verdict": l2a.NegativeBenchmarkVerdict.BOUNDED_FAILURE.value,
                },
            ],
        )
        rep = l2a.audit_l2_manifest_dict(dup_neg_doc, source="dup-neg-id.json")
        self.assertFalse(rep.passed)
        self.assertTrue(
            any(v.code == l2a.ERR_NEGATIVE_BENCHMARK_INVALID for v in rep.violations),
            msg=rep.violations,
        )

    def test_audit_file_and_schema_reject_ieee754_overflow_and_lone_surrogates(self) -> None:
        """Falha se o parser JSON aceitar 1e309, -1e309, \\ud800 ou duplicar parser parcial."""
        self.assertFalse(
            hasattr(l2a, "_reject_duplicate_json_keys"),
            msg="check_l2_manifest_audit.py não deve duplicar parser parcial `_reject_duplicate_json_keys`.",
        )
        self.assertFalse(
            hasattr(l2a, "_reject_non_finite_json_constant"),
            msg="check_l2_manifest_audit.py não deve duplicar parser parcial `_reject_non_finite_json_constant`.",
        )
        self.assertIs(
            getattr(l2a, "parse_strict_json", None),
            tool_broker.parse_strict_json,
            msg="check_l2_manifest_audit.py deve delegar ao SSOT `tool_broker.parse_strict_json`.",
        )

        base_json = json.dumps(_make_manifest())
        payloads = (
            (
                "overflow-pos-claimed.json",
                base_json.replace('"claimed_accuracy": 1.0', '"claimed_accuracy": 1e309', 1),
            ),
            (
                "overflow-neg-min-pass.json",
                base_json.replace('"min_pass_accuracy": 0.95', '"min_pass_accuracy": -1e309', 1),
            ),
            (
                "surrogate-value.json",
                base_json.replace(
                    '"model_id": "arkhe-l2-model-v1"',
                    '"model_id": "arkhe-\\ud800-model"',
                    1,
                ),
            ),
            (
                "surrogate-key.json",
                '{"\\ud800": 1, "schema_version": "arkhe.l2.model-manifest.v1"}',
            ),
        )
        with tempfile.TemporaryDirectory() as td:
            for name, raw_payload in payloads:
                with self.subTest(payload=name):
                    manifest_path = Path(td) / name
                    manifest_path.write_text(raw_payload, encoding="utf-8")
                    rep = l2a.audit_l2_manifest_file(manifest_path, root=Path(td))
                    self.assertFalse(rep.passed, msg=f"{name} deveria falhar em modo fail-closed")
                    self.assertTrue(
                        any(v.code == l2a.ERR_INVALID_JSON for v in rep.violations),
                        msg=f"{name} deveria emitir {l2a.ERR_INVALID_JSON}, obtido {rep.violations}",
                    )

            for label, schema_payload in (
                (
                    "schema-overflow",
                    '{"type": "object", "maxProperties": 1e309, "properties": {}, "required": []}',
                ),
                ("schema-surrogate", '{"title": "\\ud800", "properties": {}, "required": []}'),
            ):
                with self.subTest(schema=label):
                    schema_root = Path(td) / label
                    schema_file = schema_root / l2a.L2_MANIFEST_SCHEMA_REL
                    schema_file.parent.mkdir(parents=True, exist_ok=True)
                    schema_file.write_text(schema_payload, encoding="utf-8")
                    schema_violations = l2a.validate_schema_contract(schema_root)
                    self.assertTrue(
                        any(v.code == l2a.ERR_SCHEMA_INVALID for v in schema_violations),
                        msg=f"{label} deveria emitir {l2a.ERR_SCHEMA_INVALID}, obtido {schema_violations}",
                    )

    def test_rejects_weights_sha256_with_trailing_newline(self) -> None:
        """Falha se `SHA256_HEX_RE` aceitar `\\n` final via `$` ou `.match`."""
        valid_sha = "a" * 64
        trailing_nl_sha = f"{valid_sha}\n"

        self.assertIsNotNone(l2a.SHA256_HEX_RE.fullmatch(valid_sha))
        self.assertIsNone(
            l2a.SHA256_HEX_RE.fullmatch(trailing_nl_sha),
            msg="SHA256_HEX_RE.fullmatch deve rejeitar `\\n` final.",
        )
        self.assertIsNone(
            l2a.SHA256_HEX_RE.match(trailing_nl_sha),
            msg="SHA256_HEX_RE deve ancorar com `\\Z` para rejeitar `\\n` final.",
        )

        valid_doc = _make_manifest()
        valid_doc["weights_sha256"] = valid_sha
        rep_ok = l2a.audit_l2_manifest_dict(valid_doc, source="valid-sha.json")
        self.assertTrue(rep_ok.passed, msg=rep_ok.violations)

        bad_doc = _make_manifest()
        bad_doc["weights_sha256"] = trailing_nl_sha
        rep_bad = l2a.audit_l2_manifest_dict(bad_doc, source="trailing-nl-sha.json")
        self.assertFalse(rep_bad.passed, msg="weights_sha256 com `\\n` final deve ser rejeitado.")
        self.assertTrue(
            any(v.code == l2a.ERR_SCHEMA_VIOLATION for v in rep_bad.violations),
            msg=rep_bad.violations,
        )

    def test_no_assert_statements_in_audit_module_and_cli_works_under_python_O(self) -> None:
        """Falha se `check_l2_manifest_audit.py` mantiver `assert` removível por `python -O`."""
        audit_path = ROOT / "scripts" / "check_l2_manifest_audit.py"
        tree = ast.parse(audit_path.read_text(encoding="utf-8"), filename=str(audit_path))
        assert_lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        self.assertEqual(
            assert_lines,
            [],
            msg=f"scripts/check_l2_manifest_audit.py não deve usar `assert` (linhas: {assert_lines}).",
        )

        ok_proc = subprocess.run(
            [sys.executable, "-O", str(audit_path), "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stderr)
        ok_payload = json.loads(ok_proc.stdout)
        self.assertTrue(ok_payload["passed"])
        self.assertEqual(ok_payload["builtin_s5_self_check"], "PASS")

        with tempfile.TemporaryDirectory() as td:
            bad_manifest = Path(td) / "overflow-under-O.json"
            bad_manifest.write_text(
                json.dumps(_make_manifest()).replace(
                    '"claimed_accuracy": 1.0', '"claimed_accuracy": 1e309', 1
                ),
                encoding="utf-8",
            )
            fail_proc = subprocess.run(
                [sys.executable, "-O", str(audit_path), "--manifest", str(bad_manifest)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1, msg=fail_proc.stdout)
            self.assertIn(l2a.ERR_INVALID_JSON, fail_proc.stderr)


class L2ManifestAuditCiConsumerContractTests(unittest.TestCase):
    """Teste consumidor que falha se o script de auditoria L2 ou a etapa de CI forem removidos."""

    def test_expressivity_class_parity_across_contract_schema_bench_and_audit(self) -> None:
        """Falha se `ALLOWED_EXPRESSIVITY_CLASSES` ou o schema L2 divergirem do enum canônico."""
        self.assertTrue(
            ARCH_EXPRESSIVITY_CONTRACT_PATH.is_file(),
            f"Contrato canônico ausente: {ARCH_EXPRESSIVITY_CONTRACT_PATH}",
        )
        self.assertTrue(
            ARCH_EXPRESSIVITY_BENCH_PATH.is_file(),
            f"Benchmark ARCH-G2 ausente: {ARCH_EXPRESSIVITY_BENCH_PATH}",
        )

        contract_enum_values = _extract_enum_str_values_ast(
            ARCH_EXPRESSIVITY_CONTRACT_PATH, "ExpressivityClass"
        )
        self.assertIn("OUT_OF_CLASS", contract_enum_values)
        canonical_declared_classes = contract_enum_values - {"OUT_OF_CLASS"}
        self.assertIn("TC0_SSM_LINEAR", canonical_declared_classes)

        schema = l2a.load_l2_manifest_schema(ROOT)
        schema_enum = set(schema["properties"]["expressivity_class"]["enum"])
        self.assertEqual(
            schema_enum,
            canonical_declared_classes,
            "schemas/l2-model-manifest.v1.schema.json divergiu de ExpressivityClass canônico.",
        )

        bench_allowed = _extract_allowed_expressivity_classes_ast(ARCH_EXPRESSIVITY_BENCH_PATH)
        self.assertEqual(
            bench_allowed,
            canonical_declared_classes,
            "ALLOWED_EXPRESSIVITY_CLASSES em arch_expressivity_bench.py divergiu de ExpressivityClass.",
        )

        self.assertEqual(
            set(l2a.ALLOWED_EXPRESSIVITY_CLASSES),
            canonical_declared_classes,
            "ALLOWED_EXPRESSIVITY_CLASSES em scripts/check_l2_manifest_audit.py divergiu de ExpressivityClass.",
        )
        self.assertEqual(
            {item.value for item in l2a.ExpressivityClass},
            canonical_declared_classes,
            "ExpressivityClass em scripts/check_l2_manifest_audit.py divergiu do enum canônico.",
        )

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

"""Testes consumidores de paridade do catálogo normativo `CANONICAL_RC_CATALOG`.

Garante alinhamento 100% entre `python/reality_compiler/` (`ir_contracts.py`,
`service_cli.py`, `__init__.py`) e `REALITY-COMPILER-ARCHITECTURE-v0.1-draft`
(espelhado em `rafael-arkhe/arkhe/scripts/check_reality_compiler_gate.py`).
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler import (  # noqa: E402
    CANONICAL_PACKAGE_NAME,
    CANONICAL_RC_CATALOG,
    REALITY_COMPILER_SPEC_DOCUMENT_ID,
    CanonicalRealityCompilerRegistry,
    RealityCompilerCatalogProtocol,
    RealityCompilerReexportProtocol,
)
from reality_compiler.compiler_engine import (  # noqa: E402
    HypothesisSpec,
    NonFalsifiableHypothesisError,
)
from reality_compiler.evaluation_revision import (  # noqa: E402
    HoldoutLeakageError,
    NegativeEvidenceLedger,
    NegativeEvidenceTamperError,
    ObservationRecord,
    SealedHoldoutVault,
)
from reality_compiler.service_cli import (  # noqa: E402
    _COMPLIANCE_CRITERIA_SPECS,
    EpistemicRejectionError,
    Wave1DynamicBackend,
    evaluate_readiness,
)

EXPECTED_SUBSYSTEMS: dict[str, str] = {
    "RC-M01": "Observation Gateway",
    "RC-M02": "Measurement & Calibration Engine",
    "RC-M03": "Epistemic Parser",
    "RC-M04": "Ontology & Domain Registry",
    "RC-M05": "Hypothesis Generator",
    "RC-M06": "Reality Intermediate Representation",
    "RC-M07": "Semantic & Causal Analyzer",
    "RC-M08": "Model Discovery & Optimization",
    "RC-M09": "Verified Compilation Engine",
    "RC-M10": "Execution & Experiment Engine",
    "RC-M11": "Independent Evaluation Engine",
    "RC-M12": "Theory Revision Engine",
}

EXPECTED_INVARIANTS: dict[str, tuple[str, str]] = {
    "RC-I01": ("Epistemic Separation", "RC-T001"),
    "RC-I02": ("Model Reality Separation", "RC-T002"),
    "RC-I03": ("Validation Separation", "RC-T003"),
    "RC-I04": ("Provenance Completeness", "RC-T004"),
    "RC-I05": ("Uncertainty Preservation", "RC-T005"),
    "RC-I06": ("Semantic Preservation", "RC-T006"),
    "RC-I07": ("Hypothesis Competition", "RC-T007"),
    "RC-I08": ("Holdout Isolation", "RC-T008"),
    "RC-I09": ("Independent Verification", "RC-T009"),
    "RC-I10": ("Negative Evidence Preservation", "RC-T010"),
    "RC-I11": ("Authorized Execution", "RC-T011"),
    "RC-I12": ("Historical Reconstruction", "RC-T012"),
    "RC-I13": ("Domain Isolation", "RC-T013"),
    "RC-I14": ("Explicit Approximation", "RC-T014"),
    "RC-I15": ("Scope-Bounded Claims", "RC-T015"),
    "RC-I16": ("Reproducibility Metadata", "RC-T016"),
}

EXPECTED_ACCEPTANCE_CRITERIA: dict[str, tuple[str, tuple[str, ...]]] = {
    "RC-AC01": ("A IR distingue observações, hipóteses, inferências e predições.", ("RC-I01",)),
    "RC-AC02": ("Cada modelo declara seu domínio e escopo.", ("RC-I02", "RC-I15")),
    "RC-AC03": ("Cada afirmação relevante possui proveniência.", ("RC-I04",)),
    "RC-AC04": ("Incertezas relevantes são preservadas.", ("RC-I05",)),
    "RC-AC05": ("A IR suporta extensões isoladas de domínio.", ("RC-I13",)),
    "RC-AC06": ("A tipagem dimensional detecta incompatibilidades.", ("RC-I03", "RC-I06")),
    "RC-AC07": ("Relações causais declaram pressupostos.", ("RC-I01", "RC-I15")),
    "RC-AC08": ("Modelos concorrentes podem coexistir.", ("RC-I07",)),
    "RC-AC09": ("Transformações possuem contratos semânticos.", ("RC-I06",)),
    "RC-AC10": ("Transformações críticas possuem validação independente.", ("RC-I06", "RC-I09")),
    "RC-AC11": ("Aproximações são explicitamente declaradas.", ("RC-I14",)),
    "RC-AC12": ("O sistema distingue simulação e execução física.", ("RC-I02", "RC-I11")),
    "RC-AC13": ("Backends declaram suas capacidades e limitações.", ("RC-I15", "RC-I16")),
    "RC-AC14": ("O avaliador não depende exclusivamente do gerador.", ("RC-I09",)),
    "RC-AC15": ("Holdouts são protegidos.", ("RC-I08",)),
    "RC-AC16": ("Resultados negativos são preservados.", ("RC-I10",)),
    "RC-AC17": ("Execuções produzem recibos auditáveis.", ("RC-I04", "RC-I16")),
    "RC-AC18": ("Artefatos podem ser empacotados para reprodução.", ("RC-I16",)),
    "RC-AC19": ("O histórico de revisões é reconstruível.", ("RC-I12",)),
    "RC-AC20": ("Efeitos externos exigem autorização Arkhe.", ("RC-I11",)),
    "RC-AC21": (
        "Uma prova formal de compilação não é tratada como prova empírica.",
        ("RC-I03", "RC-I15"),
    ),
    "RC-AC22": ("Uma hipótese informacional não é pressuposta pelo Core.", ("RC-I02", "RC-I13")),
    "RC-AC23": (
        "Teorias de consciência são avaliadas como modelos concorrentes.",
        ("RC-I07", "RC-I15"),
    ),
    "RC-AC24": ("Ciclos recursivos exigem avaliações independentes.", ("RC-I09", "RC-I12")),
    "RC-AC25": (
        "O sistema pode rejeitar uma hipótese sem perder sua proveniência.",
        ("RC-I04", "RC-I10"),
    ),
}


def test_rc_catalog_matches_normative_spec_ids() -> None:
    """Teste consumidor obrigatório: falha se o catálogo normativo divergir da especificação."""
    registry = CanonicalRealityCompilerRegistry()
    assert isinstance(registry, RealityCompilerCatalogProtocol)
    assert isinstance(registry, RealityCompilerReexportProtocol)
    assert registry.document_id == REALITY_COMPILER_SPEC_DOCUMENT_ID
    assert registry.canonical_package == CANONICAL_PACKAGE_NAME == "reality_compiler"

    catalog = registry.get_catalog()
    assert catalog is CANONICAL_RC_CATALOG

    # 1. Subsistemas RC-M01..RC-M12
    subsystems = catalog["subsystems"]
    assert list(subsystems.keys()) == [f"RC-M{i:02d}" for i in range(1, 13)]
    for sub_id, expected_name in EXPECTED_SUBSYSTEMS.items():
        assert subsystems[sub_id].name == expected_name
        assert subsystems[sub_id].canonical_module.startswith("reality_compiler.")

    # 2. Invariantes RC-I01..RC-I16 e testes obrigatórios RC-T001..RC-T016
    invariants = catalog["invariants"]
    tests = catalog["tests"]
    assert list(invariants.keys()) == [f"RC-I{i:02d}" for i in range(1, 17)]
    assert list(tests.keys()) == [f"RC-T{i:03d}" for i in range(1, 17)]
    for inv_id, (expected_name, expected_test_id) in EXPECTED_INVARIANTS.items():
        inv_spec = invariants[inv_id]
        assert inv_spec.name == expected_name
        assert inv_spec.test_id == expected_test_id
        assert tests[expected_test_id].invariant_id == inv_id

    # Verificações explícitas de correção de drift histórico
    assert invariants["RC-I08"].name == "Holdout Isolation"
    assert invariants["RC-I08"].test_id == "RC-T008"
    assert invariants["RC-I10"].name == "Negative Evidence Preservation"
    assert invariants["RC-I10"].test_id == "RC-T010"

    # 3. Critérios de aceitação RC-AC01..RC-AC25
    criteria = catalog["acceptance_criteria"]
    assert list(criteria.keys()) == [f"RC-AC{i:02d}" for i in range(1, 26)]
    for ac_id, (expected_statement, expected_invs) in EXPECTED_ACCEPTANCE_CRITERIA.items():
        ac_spec = criteria[ac_id]
        assert ac_spec.statement == expected_statement
        assert ac_spec.invariant_ids == expected_invs

    assert criteria["RC-AC25"].statement == (
        "O sistema pode rejeitar uma hipótese sem perder sua proveniência."
    )
    assert criteria["RC-AC25"].invariant_ids == ("RC-I04", "RC-I10")

    # 4. Paridade entre service_cli._COMPLIANCE_CRITERIA_SPECS e CANONICAL_RC_CATALOG
    assert len(_COMPLIANCE_CRITERIA_SPECS) == 25
    for criterion_id, title, subsystem_mod, _symbols in _COMPLIANCE_CRITERIA_SPECS:
        assert title == criteria[criterion_id].statement
        assert subsystem_mod == criteria[criterion_id].canonical_module

    readiness = evaluate_readiness()
    assert len(readiness.checks) == 25
    for chk in readiness.checks:
        assert chk.title == criteria[chk.criterion_id].statement


def test_no_duplicate_reality_compiler_modules_in_arkhe_runtime() -> None:
    """Garante que os 10 módulos duplicados e 6 testes legados não existam mais em arkhe-runtime."""
    repo_root = Path(__file__).resolve().parents[3]
    runtime_pkg = repo_root / "cognition" / "arkhe-runtime" / "arkhe_runtime"
    runtime_tests = repo_root / "cognition" / "arkhe-runtime" / "tests"

    remaining_runtime_modules = sorted(p.name for p in runtime_pkg.glob("reality_*.py"))
    assert remaining_runtime_modules == ["reality_adapter.py"]

    remaining_runtime_tests = sorted(p.name for p in runtime_tests.glob("test_reality_*.py"))
    assert remaining_runtime_tests == ["test_reality_adapter_consumer.py"]


# Tokens semânticos mínimos por teste obrigatório RC-T001..RC-T016 alinhados a CANONICAL_RC_CATALOG
_EXPECTED_TEST_SEMANTIC_TOKENS: dict[str, tuple[str, ...]] = {
    "RC-T001": ("epistemic", "laundering", "observation"),
    "RC-T002": ("synthetic", "model", "observation"),
    "RC-T003": ("validation", "formal", "empirical"),
    "RC-T004": ("provenance", "immutability", "observation"),
    "RC-T005": ("uncertainty", "dimensional"),
    "RC-T006": ("semantic", "compiler", "vvuq"),
    "RC-T007": ("hypothesis", "competition", "competing", "pareto"),
    "RC-T008": ("holdout",),
    "RC-T009": ("independent", "circular", "verification"),
    "RC-T010": ("negative_evidence",),
    "RC-T011": ("execution", "authorized", "physical_gate"),
    "RC-T012": ("historical", "revision", "reconstruction"),
    "RC-T013": ("domain_isolation", "ontology", "extension"),
    "RC-T014": ("approximation",),
    "RC-T015": ("scope", "phenomenal", "epistemic_claim", "tau"),
    "RC-T016": ("reproducibility", "metadata", "ro_crate"),
}

_RC_TEST_FUNC_RE = re.compile(r"^test_rc_t(\d{3})_([a-z0-9_]+)$")


def test_rc_t001_to_rc_t016_functions_exist_and_align_with_canonical_catalog() -> None:
    """Teste consumidor obrigatório: garante presença e alinhamento semântico de test_rc_t001_*..test_rc_t016_*."""
    tests_dir = Path(__file__).resolve().parent
    discovered: dict[str, list[str]] = {}

    for test_file in sorted(tests_dir.glob("test_*.py")):
        if test_file.name == Path(__file__).name:
            continue
        tree = ast.parse(test_file.read_text(encoding="utf-8"), filename=str(test_file))
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                match = _RC_TEST_FUNC_RE.match(node.name)
                if match is not None:
                    test_id = f"RC-T{match.group(1)}"
                    discovered.setdefault(test_id, []).append(node.name)

    canonical_test_ids = list(CANONICAL_RC_CATALOG["tests"].keys())
    assert canonical_test_ids == [f"RC-T{i:03d}" for i in range(1, 17)]
    assert set(_EXPECTED_TEST_SEMANTIC_TOKENS.keys()) == set(canonical_test_ids)

    # 1. Nenhum identificador RC-TXXX desconhecido fora do catálogo canônico
    unknown_ids = sorted(set(discovered.keys()) - set(canonical_test_ids))
    assert unknown_ids == [], f"Testes com ID fora do catálogo canônico: {unknown_ids}"

    # 2. Todos os 16 testes obrigatórios RC-T001..RC-T016 possuem função executável e alinhada semanticamente
    missing_ids = [tid for tid in canonical_test_ids if not discovered.get(tid)]
    assert missing_ids == [], f"Testes obrigatórios ausentes na suíte: {missing_ids}"

    for test_id in canonical_test_ids:
        allowed_tokens = _EXPECTED_TEST_SEMANTIC_TOKENS[test_id]
        for func_name in discovered[test_id]:
            suffix = func_name.split(f"test_{test_id.lower().replace('-', '_')}_", 1)[1]
            assert any(token in suffix for token in allowed_tokens), (
                f"Função {func_name!r} não está alinhada semanticamente a {test_id} "
                f"({CANONICAL_RC_CATALOG['tests'][test_id].invariant_id}: "
                f"{CANONICAL_RC_CATALOG['tests'][test_id].required_outcome!r}); "
                f"tokens esperados: {allowed_tokens}."
            )

    # 3. Regressão contra rótulos legados RC-I08 / RC-I12 / RC-I13 em exceções de runtime
    try:
        HypothesisSpec(
            hypothesis_id="h-legacy-check",
            statement="sem critério",
            variables=("x", "y"),
            falsification_criteria=(),
            predicted_observable="y",
        )
    except NonFalsifiableHypothesisError as exc:
        assert "RC-I07" in str(exc)
        assert "RC-I08" not in str(exc)
    else:
        raise AssertionError("HypothesisSpec vazio deveria lançar NonFalsifiableHypothesisError")

    backend = Wave1DynamicBackend()
    try:
        backend.validate_hypothesis(
            {
                "hypothesis_id": "h-cli-check",
                "statement": "sem critério",
                "falsification_criteria": [],
            }
        )
    except EpistemicRejectionError as exc:
        assert "RC-I07" in str(exc)
        assert "RC-I08" not in str(exc)
        assert exc.details.get("invariant") == "RC-I07"
    else:
        raise AssertionError("validate_hypothesis vazio deveria lançar EpistemicRejectionError")

    vault = SealedHoldoutVault(
        (ObservationRecord(record_id="r1", x=1.0, y=2.0),),
        audit_token="tok-check",
        vault_id="vault-check",
    )
    try:
        vault.open_for_evaluation("tok-check")
    except HoldoutLeakageError as exc:
        assert "RC-I08" in str(exc)
        assert "RC-I12" not in str(exc)
    else:
        raise AssertionError("open_for_evaluation em treino deveria lançar HoldoutLeakageError")

    ledger = NegativeEvidenceLedger()
    try:
        ledger.clear()
    except NegativeEvidenceTamperError as exc:
        assert "RC-I10" in str(exc)
        assert "RC-I13" not in str(exc)
    else:
        raise AssertionError("ledger.clear() deveria lançar NegativeEvidenceTamperError")


def test_no_shadowed_module_level_definitions_in_reality_compiler() -> None:
    """Garante por análise estática de AST ausência de classes ou funções homônimas no escopo de módulo."""
    package_root = Path(__file__).resolve().parents[1]
    py_files = sorted(package_root.rglob("*.py"))
    assert py_files, f"Nenhum módulo Python encontrado em {package_root}"

    collisions: list[str] = []
    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        seen: dict[str, list[int]] = {}
        for node in tree.body:
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                seen.setdefault(node.name, []).append(node.lineno)
        for name, lines in sorted(seen.items()):
            if len(lines) > 1:
                rel_path = py_file.relative_to(package_root).as_posix()
                collisions.append(f"{rel_path}: {name} definido nas linhas {lines}")

    assert collisions == [], (
        "Shadowing de classe/função no escopo de módulo detectado em python/reality_compiler/: "
        + "; ".join(collisions)
    )

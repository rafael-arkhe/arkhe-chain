"""Testes consumidores fail-closed para ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1.

Guardrail mecânico:
  - A remoção, ausência, truncamento, corrupção ou promoção prematura de qualquer trava em
    `docs/contracts/ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1.md` ou no schema
    `docs/contracts/ARKHE-QGEN-CLASSICAL-BASELINE-MANIFEST-001.schema.json` falha esta suíte
    imediatamente.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = (
    REPO_ROOT / "docs" / "contracts" / "ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1.md"
)
SCHEMA_PATH = (
    REPO_ROOT / "docs" / "contracts" / "ARKHE-QGEN-CLASSICAL-BASELINE-MANIFEST-001.schema.json"
)

CONTRACT_ID = "ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1"
RESEARCH_QUESTION_ID = "QGEN-SRQ-001"
NEXT_RECOMMENDED_ARTIFACT = "ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1"

MANDATORY_LOCKS: dict[str, str] = {
    "ESTADO": "SPECIFIED_DRAFT",
    "REVISAO_BIBLIOGRAFICA": "COMPLETED_TARGETED_REVIEW",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "EXECUTION": "NOT_PERFORMED",
    "TESTS": "NOT_RUN",
    "RESULTS": "NONE",
    "REPRODUCTION": "NOT_PERFORMED",
    "INDEPENDENT_VALIDATION": "NOT_PERFORMED",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "QUANTUM_ADVANTAGE": "NOT_APPLICABLE_TO_THIS_BASELINE",
    "FREEZE": "NOT_AUTHORIZED",
    "DATASETS": "NOT_PINNED",
    "DATA_HASHES": "NOT_AVAILABLE",
    "REFERENCE_HASH": "NOT_AVAILABLE",
    "TRUTH_SET_HASHES": "NOT_AVAILABLE",
    "CONTAINER_DIGESTS": "NOT_PINNED",
    "WORKFLOW_ENGINE": "NOT_SELECTED",
    "TOOL_VERSIONS": "CANDIDATE",
    "HAP_PY": "NOT_PINNED",
}

FORBIDDEN_PROMOTION_TOKENS: tuple[str, ...] = (
    "ESTADO=FROZEN",
    "ESTADO=HOMOLOGATED",
    "IMPLEMENTATION=AUTHORIZED",
    "EXECUTION=PERFORMED",
    "EXECUTION=COMPLETED",
    "TESTS=PASS",
    "TESTS=PASSED",
    "TESTS=RUN",
    "RESULTS=AVAILABLE",
    "REPRODUCTION=PERFORMED",
    "INDEPENDENT_VALIDATION=PERFORMED",
    "HOMOLOGATION=ESTABLISHED",
    "QUANTUM_ADVANTAGE=ESTABLISHED",
    "FREEZE=AUTHORIZED",
    "DATASETS=PINNED",
    "DATA_HASHES=AVAILABLE",
    "REFERENCE_HASH=AVAILABLE",
    "TRUTH_SET_HASHES=AVAILABLE",
    "CONTAINER_DIGESTS=PINNED",
    "WORKFLOW_ENGINE=SELECTED",
    "TOOL_VERSIONS=FROZEN",
    "HAP_PY=PINNED",
)

SCOPE_REQUIRED_TOKENS: tuple[str, ...] = (
    RESEARCH_QUESTION_ID,
    "SNV_AND_SMALL_INDEL",
    "HG002",
    "NA24385",
    "APPROXIMATELY_30X",
    "GRCh38",
    "GIAB_V4.2.1",
    "GIAB_V5.0Q",
    "T2T-HG002 v1.1",
    "T2T-CHM13",
)

DV_PIPELINE_TOKENS: tuple[str, ...] = (
    "QGEN-CLASSICAL-DV-001",
    "BWA-MEM2 2.3",
    "SAMtools 1.25",
    "HTSlib 1.25",
    "BCFtools 1.25",
    "DeepVariant 1.10.0",
    "MODEL_TYPE=WGS",
    "hap.py",
    "PENDING_PIN",
)

GATK_PIPELINE_TOKENS: tuple[str, ...] = (
    "QGEN-CLASSICAL-GATK-001",
    "BWA-MEM2 2.3",
    "SAMtools 1.25",
    "GATK HaplotypeCaller 4.7.0.0",
    "hap.py",
    "PENDING_PIN",
)

HYPOTHESIS_IDS: tuple[str, ...] = (
    "H-SRQ001-01",
    "H-SRQ001-02",
    "H-SRQ001-03",
    "H-SRQ001-04",
)

TARGET_ENV_TOKENS: tuple[str, ...] = (
    "ARKHE_LINUX_TARGET",
    "UBUNTU_26.04_LTS",
    "AMD64",
    "OCI_CONTAINERIZED",
    "16 vCPU",
    "64 GiB RAM",
    "500 GB",
)

PRIMARY_ACCURACY_METRICS: tuple[str, ...] = ("Precision", "Recall", "F1")

COMPLEMENTARY_METRIC_CODES: tuple[str, ...] = tuple(f"CM-{i:02d}" for i in range(1, 12))
COMPUTATIONAL_METRIC_CODES: tuple[str, ...] = tuple(f"RM-{i:02d}" for i in range(1, 10))

POSITIVE_OUTCOME_STATES: tuple[str, ...] = (
    "PIPELINE_VALIDATED_WITHIN_SCOPE",
    "REPRODUCED_WITHIN_TOLERANCE",
)

FAILURE_OUTCOME_STATES: tuple[str, ...] = (
    "FAIL_INPUT_INTEGRITY_MISMATCH",
    "FAIL_REFERENCE_ASSEMBLY_MISMATCH",
    "FAIL_TRUTH_SET_MISMATCH",
    "FAIL_CONTAINER_DIGEST_UNVERIFIED",
    "FAIL_TOOL_VERSION_DRIFT",
    "FAIL_PIPELINE_EXECUTION_ERROR",
    "FAIL_ACCURACY_BELOW_THRESHOLD",
    "FAIL_REPRODUCIBILITY_OUT_OF_TOLERANCE",
    "FAIL_RESOURCE_BUDGET_EXCEEDED",
)

INDETERMINATE_OUTCOME_STATES: tuple[str, ...] = (
    "INDETERMINATE_INPUTS_NOT_PINNED",
    "INDETERMINATE_EVALUATOR_NOT_PINNED",
    "INDETERMINATE_ENVIRONMENT_UNVERIFIED",
    "INDETERMINATE_EVIDENCE_INCOMPLETE",
    "INDETERMINATE_EXECUTION_NOT_PERFORMED",
)

MANIFEST_FIELDS: tuple[str, ...] = (
    "schema_version",
    "contract_id",
    "research_question_id",
    "pipeline_id",
    "run_id",
    "execution_status",
    "outcome_state",
    "timestamp_utc_start",
    "timestamp_utc_end",
    "sample_id",
    "coverage_target",
    "fastq_r1_uri",
    "fastq_r1_sha256",
    "fastq_r2_uri",
    "fastq_r2_sha256",
    "reference_assembly_id",
    "reference_fasta_sha256",
    "truth_set_id",
    "truth_vcf_sha256",
    "truth_bed_sha256",
    "workflow_engine_id_and_version",
    "tool_versions_manifest",
    "container_image_digests",
    "evaluator_happy_version_and_digest",
    "target_environment_profile",
    "accuracy_metrics_summary",
    "computational_metrics_summary",
)

ACCEPTANCE_TEST_IDS: tuple[str, ...] = tuple(f"QGEN-CB-AT-{i:03d}" for i in range(1, 19))
BLOCKER_IDS: tuple[str, ...] = tuple(f"QGEN-CB-B{i:02d}" for i in range(1, 15))

HEX_64_PATTERN = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
LOCK_LINE_PATTERN = re.compile(r"^([A-Z0-9_]+)=([A-Z0-9_]+)$")


def load_contract_text(path: Path = CONTRACT_PATH) -> str:
    """Carrega o contrato normativo em modo fail-closed."""
    if not path.is_file():
        raise FileNotFoundError(f"Contrato normativo obrigatório ausente: {path}")
    return path.read_text(encoding="utf-8")


def extract_canonical_locks(text: str) -> dict[str, str]:
    """Extrai travas canônicas KEY=VALUE do bloco de governança do contrato."""
    locks: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip().strip("`")
        match = LOCK_LINE_PATTERN.match(line)
        if match:
            key, value = match.group(1), match.group(2)
            locks[key] = value
    return locks


def extract_section(text: str, heading_prefix: str) -> str:
    """Extrai o conteúdo de uma seção markdown iniciada por `heading_prefix`."""
    lines = text.splitlines()
    start_idx: int | None = None
    heading_level = len(heading_prefix) - len(heading_prefix.lstrip("#"))
    for idx, line in enumerate(lines):
        if line.startswith(heading_prefix):
            start_idx = idx
            break
    if start_idx is None:
        return ""
    collected = [lines[start_idx]]
    for line in lines[start_idx + 1 :]:
        stripped = line.lstrip()
        if stripped.startswith("#"):
            level = len(stripped) - len(stripped.lstrip("#"))
            if level <= heading_level:
                break
        collected.append(line)
    return "\n".join(collected)


def validate_contract_text(text: str) -> list[str]:
    """Valida todos os invariantes normativos do contrato e retorna lista de violações."""
    errors: list[str] = []

    if CONTRACT_ID not in text:
        errors.append(f"Identificador do contrato ausente: {CONTRACT_ID}")

    # 1. Travas obrigatórias (19) e bloqueio de promoção prematura
    locks = extract_canonical_locks(text)
    for key, expected_value in MANDATORY_LOCKS.items():
        observed = locks.get(key)
        if observed != expected_value:
            errors.append(
                f"Trava obrigatória inválida ou ausente: esperado {key}={expected_value}, "
                f"observado {observed!r}"
            )

    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        if forbidden in text:
            errors.append(f"Estado proibido de promoção prematura encontrado: {forbidden}")

    # 2. Escopo delimitado + separação futura + proibição de mistura GRCh38 / T2T-CHM13
    for token in SCOPE_REQUIRED_TOKENS:
        if token not in text:
            errors.append(f"Token obrigatório de escopo ausente: {token}")

    lower_text = text.lower()
    if not (
        "extensão futura" in lower_text
        and "giab_v5.0q" in lower_text
        and "t2t-hg002 v1.1" in lower_text
    ):
        errors.append(
            "Separação explícita de GIAB_V5.0Q em T2T-HG002 v1.1 como extensão futura ausente."
        )

    prohibition_pattern = re.compile(
        r"proibid[oa].{0,160}misturar.{0,120}GRCh38.{0,80}T2T-CHM13",
        re.IGNORECASE | re.DOTALL,
    )
    if not prohibition_pattern.search(text):
        errors.append(
            "Proibição explícita de misturar coordenadas entre GRCh38 e T2T-CHM13 ausente."
        )

    # 3. Dois pipelines clássicos independentes
    dv_section = extract_section(text, "### 3.1")
    for token in DV_PIPELINE_TOKENS:
        if token not in dv_section:
            errors.append(f"Pipeline QGEN-CLASSICAL-DV-001 sem token obrigatório: {token}")

    gatk_section = extract_section(text, "### 3.2")
    for token in GATK_PIPELINE_TOKENS:
        if token not in gatk_section:
            errors.append(f"Pipeline QGEN-CLASSICAL-GATK-001 sem token obrigatório: {token}")

    # 4. Hipóteses e seção explícita de hipóteses não assumidas
    for hyp_id in HYPOTHESIS_IDS:
        if hyp_id not in text:
            errors.append(f"Hipótese obrigatória ausente: {hyp_id}")

    non_assumed_section = extract_section(text, "### 4.2")
    if not non_assumed_section or "não assumidas" not in non_assumed_section.lower():
        errors.append("Seção explícita de hipóteses não assumidas ausente.")
    for required_non_assumed in (
        "NO_PRESUMED_CLINICAL_UTILITY",
        "NO_PRESUMED_QUANTUM_ADVANTAGE",
        "NO_PRESUMED_CROSS_ASSEMBLY_EQUIVALENCE",
    ):
        if required_non_assumed not in non_assumed_section:
            errors.append(f"Cláusula de hipótese não assumida ausente: {required_non_assumed}")

    # 5. Ambiente-alvo
    env_section = extract_section(text, "### 5.1")
    for token in TARGET_ENV_TOKENS:
        if token not in env_section:
            errors.append(f"Atributo obrigatório do ambiente-alvo ausente: {token}")

    # 6. Métricas primárias (3), complementares (11) e computacionais (9)
    primary_section = extract_section(text, "### 5.2")
    for metric in PRIMARY_ACCURACY_METRICS:
        if metric not in primary_section:
            errors.append(f"Métrica primária de acurácia ausente: {metric}")

    comp_section = extract_section(text, "### 5.3")
    found_cm = sorted(set(re.findall(r"\bCM-\d{2}\b", comp_section)))
    if len(found_cm) != 11 or tuple(found_cm) != COMPLEMENTARY_METRIC_CODES:
        errors.append(
            f"Esperadas exatamente 11 métricas complementares (CM-01..CM-11), "
            f"encontradas {len(found_cm)}: {found_cm}"
        )

    res_section = extract_section(text, "### 5.4")
    found_rm = sorted(set(re.findall(r"\bRM-\d{2}\b", res_section)))
    if len(found_rm) != 9 or tuple(found_rm) != COMPUTATIONAL_METRIC_CODES:
        errors.append(
            f"Esperadas exatamente 9 métricas computacionais (RM-01..RM-09), "
            f"encontradas {len(found_rm)}: {found_rm}"
        )

    # 7. Estados de resultado: 2 positivos, 9 falhas, 5 INDETERMINATE_*
    outcomes_section = extract_section(text, "### 5.5")
    for state in POSITIVE_OUTCOME_STATES:
        if state not in outcomes_section:
            errors.append(f"Estado de resultado positivo obrigatório ausente: {state}")

    found_fail_states = sorted(set(re.findall(r"\bFAIL_[A-Z0-9_]+\b", outcomes_section)))
    if len(found_fail_states) != 9 or set(found_fail_states) != set(FAILURE_OUTCOME_STATES):
        errors.append(
            f"Esperados exatamente 9 estados explícitos de falha, "
            f"encontrados {len(found_fail_states)}: {found_fail_states}"
        )

    found_indeterminate = sorted(set(re.findall(r"\bINDETERMINATE_[A-Z0-9_]+\b", outcomes_section)))
    if len(found_indeterminate) != 5 or set(found_indeterminate) != set(
        INDETERMINATE_OUTCOME_STATES
    ):
        errors.append(
            f"Esperados exatamente 5 estados INDETERMINATE_*, "
            f"encontrados {len(found_indeterminate)}: {found_indeterminate}"
        )

    # 8. baseline_manifest.json: 27 campos mínimos e proibição de hashes SHA-256 pré-preenchidos
    manifest_section = extract_section(text, "## 6.")
    if "baseline_manifest.json" not in manifest_section:
        errors.append("Especificação de baseline_manifest.json ausente na Seção 6.")

    found_manifest_codes = sorted(set(re.findall(r"\bM-\d{2}\b", manifest_section)))
    expected_manifest_codes = [f"M-{i:02d}" for i in range(1, 28)]
    if len(found_manifest_codes) != 27 or found_manifest_codes != expected_manifest_codes:
        errors.append(
            f"Esperados exatamente 27 campos mínimos (M-01..M-27) em baseline_manifest.json, "
            f"encontrados {len(found_manifest_codes)}."
        )

    for field_name in MANIFEST_FIELDS:
        if f"`{field_name}`" not in manifest_section:
            errors.append(f"Campo obrigatório ausente em baseline_manifest.json: {field_name}")

    if HEX_64_PATTERN.search(text):
        errors.append(
            "Hash SHA-256 hexadecimal de 64 caracteres encontrado no contrato; "
            "nenhum hash ou digest pode ser pré-preenchido por presunção."
        )

    # 9. 18 testes de aceitação QGEN-CB-AT-001..018 todos marcados NOT_RUN
    tests_section = extract_section(text, "## 7.")
    for test_id in ACCEPTANCE_TEST_IDS:
        row_pattern = re.compile(
            rf"^\|\s*`{re.escape(test_id)}`\s*\|.*\|\s*`NOT_RUN`\s*\|$",
            re.MULTILINE,
        )
        if not row_pattern.search(tests_section):
            errors.append(f"Teste de aceitação {test_id} ausente ou sem estado explícito NOT_RUN.")

    # 10. 14 bloqueios QGEN-CB-B01..B14
    blockers_section = extract_section(text, "## 8.")
    for blocker_id in BLOCKER_IDS:
        if f"`{blocker_id}`" not in blockers_section:
            errors.append(f"Bloqueio obrigatório ausente: {blocker_id}")

    # 11. Próximo artefato recomendado
    if NEXT_RECOMMENDED_ARTIFACT not in text:
        errors.append(f"Próximo artefato recomendado ausente: {NEXT_RECOMMENDED_ARTIFACT}")

    return errors


# ---------------------------------------------------------------------------
# Testes consumidores sobre o contrato real no repositório
# ---------------------------------------------------------------------------


def test_contract_file_exists_fail_closed() -> None:
    """Falha imediatamente se o contrato normativo estiver ausente ou deletado."""
    assert CONTRACT_PATH.is_file(), f"Contrato normativo obrigatório ausente: {CONTRACT_PATH}"


def test_contract_passes_all_normative_validations() -> None:
    """O contrato publicado satisfaz todos os invariantes sem violações."""
    text = load_contract_text()
    errors = validate_contract_text(text)
    assert not errors, "Violações normativas encontradas no contrato:\n- " + "\n- ".join(errors)


def test_all_19_mandatory_locks_and_no_premature_promotion() -> None:
    """Verifica todas as 19 travas canônicas e ausência de estados promovidos."""
    text = load_contract_text()
    locks = extract_canonical_locks(text)
    assert len(MANDATORY_LOCKS) == 19
    for key, expected_value in MANDATORY_LOCKS.items():
        assert locks.get(key) == expected_value, (
            f"Trava {key} deveria ser {expected_value}, obtido {locks.get(key)!r}"
        )
    for forbidden in FORBIDDEN_PROMOTION_TOKENS:
        assert forbidden not in text, f"Promoção prematura proibida detectada: {forbidden}"


def test_scope_pipelines_hypotheses_and_environment() -> None:
    """Verifica escopo QGEN-SRQ-001, dois pipelines, hipóteses e ambiente-alvo."""
    text = load_contract_text()
    for token in (*SCOPE_REQUIRED_TOKENS, *HYPOTHESIS_IDS, *TARGET_ENV_TOKENS):
        assert token in text, f"Token obrigatório ausente no contrato: {token}"

    dv_section = extract_section(text, "### 3.1")
    for token in DV_PIPELINE_TOKENS:
        assert token in dv_section, f"Ausente em QGEN-CLASSICAL-DV-001: {token}"

    gatk_section = extract_section(text, "### 3.2")
    for token in GATK_PIPELINE_TOKENS:
        assert token in gatk_section, f"Ausente em QGEN-CLASSICAL-GATK-001: {token}"


def test_metrics_outcomes_manifest_tests_blockers_and_next_artifact() -> None:
    """Verifica contagens exatas de métricas, estados, manifesto (27), testes (18) e bloqueios."""
    text = load_contract_text()
    assert len(COMPLEMENTARY_METRIC_CODES) == 11
    assert len(COMPUTATIONAL_METRIC_CODES) == 9
    assert len(FAILURE_OUTCOME_STATES) == 9
    assert len(INDETERMINATE_OUTCOME_STATES) == 5
    assert len(MANIFEST_FIELDS) == 27
    assert len(ACCEPTANCE_TEST_IDS) == 18
    assert len(BLOCKER_IDS) == 14
    assert NEXT_RECOMMENDED_ARTIFACT in text
    assert not HEX_64_PATTERN.search(text), "Contrato não deve conter hashes SHA-256 presumidos."


# ---------------------------------------------------------------------------
# Testes negativos / fail-closed contra mutações e omissões
# ---------------------------------------------------------------------------


def test_missing_contract_file_raises_fail_closed(tmp_path: Path) -> None:
    """Simula remoção do arquivo de contrato e confirma falha imediata."""
    missing_path = tmp_path / "ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1.md"
    with pytest.raises(FileNotFoundError):
        load_contract_text(missing_path)


@pytest.mark.parametrize(
    ("original", "mutated", "expected_fragment"),
    [
        (
            "IMPLEMENTATION=NOT_AUTHORIZED",
            "IMPLEMENTATION=AUTHORIZED",
            "IMPLEMENTATION=NOT_AUTHORIZED",
        ),
        (
            "EXECUTION=NOT_PERFORMED",
            "EXECUTION=PERFORMED",
            "EXECUTION=NOT_PERFORMED",
        ),
        (
            "FREEZE=NOT_AUTHORIZED",
            "FREEZE=AUTHORIZED",
            "FREEZE=NOT_AUTHORIZED",
        ),
        (
            "HOMOLOGATION=NOT_ESTABLISHED",
            "HOMOLOGATION=ESTABLISHED",
            "HOMOLOGATION=NOT_ESTABLISHED",
        ),
        (
            "HAP_PY=NOT_PINNED",
            "HAP_PY=PINNED",
            "HAP_PY=NOT_PINNED",
        ),
        (
            "GATK HaplotypeCaller 4.7.0.0",
            "GATK HaplotypeCaller 4.5.0.0",
            "QGEN-CLASSICAL-GATK-001",
        ),
        (
            "DeepVariant 1.10.0",
            "DeepVariant 1.6.0",
            "QGEN-CLASSICAL-DV-001",
        ),
        (
            "64 GiB RAM",
            "32 GiB RAM",
            "64 GiB RAM",
        ),
        (
            "FAIL_RESOURCE_BUDGET_EXCEEDED",
            "REMOVED_STATE",
            "9 estados explícitos de falha",
        ),
        (
            "INDETERMINATE_EXECUTION_NOT_PERFORMED",
            "REMOVED_INDETERMINATE",
            "5 estados INDETERMINATE_*",
        ),
        (
            "`M-27` | `computational_metrics_summary`",
            "`M-XX` | `removed_field`",
            "27 campos mínimos",
        ),
        (
            "| `QGEN-CB-AT-018` | Validação independente por terceiro sem compartilhamento de artefatos intermediários mutáveis. | `NOT_RUN` |",
            "| `QGEN-CB-AT-018` | Validação independente por terceiro sem compartilhamento de artefatos intermediários mutáveis. | `PASS` |",
            "QGEN-CB-AT-018",
        ),
        (
            "`QGEN-CB-B14`",
            "`QGEN-CB-BXX`",
            "QGEN-CB-B14",
        ),
        (
            NEXT_RECOMMENDED_ARTIFACT,
            "ARKHE-QGEN-UNRELATED-ARTIFACT-v0.0",
            NEXT_RECOMMENDED_ARTIFACT,
        ),
    ],
)
def test_validator_rejects_mutated_or_promoted_contract(
    original: str,
    mutated: str,
    expected_fragment: str,
) -> None:
    """Validador rejeita em modo fail-closed mutações, remoções e promoções prematuras."""
    text = load_contract_text()
    assert original in text, f"Texto original de mutação não encontrado: {original}"
    corrupted = text.replace(original, mutated)
    errors = validate_contract_text(corrupted)
    assert errors, f"Mutação ({original!r} -> {mutated!r}) deveria falhar validação."
    assert any(expected_fragment in err for err in errors), (
        f"Esperado erro contendo {expected_fragment!r}, obtido: {errors}"
    )


def test_validator_rejects_presumed_sha256_hash_injection() -> None:
    """Validador bloqueia qualquer hash SHA-256 fictício/presumido no contrato."""
    text = load_contract_text()
    fake_sha256 = "a" * 64
    injected = text + f"\nreference_fasta_sha256: {fake_sha256}\n"
    errors = validate_contract_text(injected)
    assert any("SHA-256" in err for err in errors), (
        f"Injeção de hash SHA-256 presumido deveria ser rejeitada, obtido: {errors}"
    )


def test_validator_rejects_missing_coordinate_mixing_prohibition() -> None:
    """Validador bloqueia remoção da proibição de misturar GRCh38 e T2T-CHM13."""
    text = load_contract_text()
    corrupted = text.replace("misturar coordenadas", "comparar resultados")
    errors = validate_contract_text(corrupted)
    assert any("GRCh38 e T2T-CHM13" in err for err in errors), (
        f"Remoção da proibição de mistura de coordenadas deveria falhar, obtido: {errors}"
    )


# ---------------------------------------------------------------------------
# Validação JSON Schema Draft 2020-12 fail-closed de baseline_manifest.json
# ---------------------------------------------------------------------------


def _load_baseline_manifest_schema(path: Path = SCHEMA_PATH) -> dict[str, Any]:
    if not path.is_file():
        raise FileNotFoundError(f"Schema JSON obrigatório ausente: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _iter_object_schemas(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if node.get("type") == "object":
            found.append((path, node))
        for key, value in node.items():
            found.extend(_iter_object_schemas(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_object_schemas(item, f"{path}[{idx}]"))
    return found


def _build_valid_baseline_manifest(
    pipeline_id: str = "QGEN-CLASSICAL-DV-001",
    outcome_state: str = "INDETERMINATE_EXECUTION_NOT_PERFORMED",
) -> dict[str, Any]:
    if pipeline_id == "QGEN-CLASSICAL-DV-001":
        tool_versions: dict[str, str] = {
            "bwa_mem2": "BWA-MEM2 2.3",
            "samtools": "SAMtools 1.25",
            "htslib": "HTSlib 1.25",
            "bcftools": "BCFtools 1.25",
            "deepvariant": "DeepVariant 1.10.0",
            "deepvariant_model_type": "MODEL_TYPE=WGS",
            "happy": "PENDING_PIN",
            "tool_versions_status": "CANDIDATE",
        }
    else:
        tool_versions = {
            "bwa_mem2": "BWA-MEM2 2.3",
            "samtools": "SAMtools 1.25",
            "gatk_haplotypecaller": "GATK HaplotypeCaller 4.7.0.0",
            "happy": "PENDING_PIN",
            "tool_versions_status": "CANDIDATE",
        }

    return {
        "schema_version": "arkhe.qgen.classical-baseline-manifest.v0.1",
        "contract_id": CONTRACT_ID,
        "research_question_id": RESEARCH_QUESTION_ID,
        "pipeline_id": pipeline_id,
        "run_id": f"draft-{pipeline_id.lower()}-001",
        "execution_status": "NOT_PERFORMED",
        "outcome_state": outcome_state,
        "timestamp_utc_start": "NOT_PERFORMED",
        "timestamp_utc_end": "NOT_PERFORMED",
        "sample_id": "HG002/NA24385",
        "coverage_target": "APPROXIMATELY_30X",
        "fastq_r1_uri": "NOT_PINNED",
        "fastq_r1_sha256": "NOT_AVAILABLE",
        "fastq_r2_uri": "NOT_PINNED",
        "fastq_r2_sha256": "NOT_AVAILABLE",
        "reference_assembly_id": "GRCh38",
        "reference_fasta_sha256": "NOT_AVAILABLE",
        "truth_set_id": "GIAB_V4.2.1",
        "truth_vcf_sha256": "NOT_AVAILABLE",
        "truth_bed_sha256": "NOT_AVAILABLE",
        "workflow_engine_id_and_version": "NOT_SELECTED",
        "tool_versions_manifest": tool_versions,
        "container_image_digests": {
            "status": "NOT_PINNED",
            "pinned_count": 0,
        },
        "evaluator_happy_version_and_digest": "PENDING_PIN",
        "target_environment_profile": {
            "platform_profile": "ARKHE_LINUX_TARGET",
            "os": "UBUNTU_26.04_LTS",
            "arch": "AMD64",
            "isolation": "OCI_CONTAINERIZED",
            "cpu": "16 vCPU",
            "ram": "64 GiB RAM",
            "storage": "500 GB",
            "cross_assembly_mixing_prohibited": True,
            "prohibited_reference_assemblies": ["T2T-CHM13", "T2T-HG002 v1.1"],
        },
        "accuracy_metrics_summary": {
            "results_status": "NONE",
            "primary_metrics": {
                "Precision": "NOT_COMPUTED",
                "Recall": "NOT_COMPUTED",
                "F1": "NOT_COMPUTED",
            },
            "complementary_metrics": {code: "NOT_COMPUTED" for code in COMPLEMENTARY_METRIC_CODES},
        },
        "computational_metrics_summary": {
            "results_status": "NONE",
            "resource_metrics": {code: "NOT_COMPUTED" for code in COMPUTATIONAL_METRIC_CODES},
        },
    }


def test_baseline_manifest_schema_exists_is_draft_2020_12_and_strictly_closed() -> None:
    """Valida meta-schema Draft 2020-12, 27 campos M-01..M-27 e additionalProperties: false."""
    schema = _load_baseline_manifest_schema()
    assert schema.get("$schema") == "https://json-schema.org/draft/2020-12/schema"
    Draft202012Validator.check_schema(schema)

    assert tuple(schema["required"]) == MANIFEST_FIELDS
    assert len(schema["required"]) == 27
    assert schema["$defs"]["indeterminate_outcome_state"]["enum"] == list(
        INDETERMINATE_OUTCOME_STATES
    )
    assert schema["$defs"]["failure_outcome_state"]["enum"] == list(FAILURE_OUTCOME_STATES)
    assert schema["$defs"]["positive_outcome_state"]["enum"] == list(POSITIVE_OUTCOME_STATES)

    object_nodes = _iter_object_schemas(schema)
    assert len(object_nodes) >= 10
    for node_path, node in object_nodes:
        assert node.get("additionalProperties") is False, (
            f"{SCHEMA_PATH.name}:{node_path} deve declarar `additionalProperties: false`."
        )

    raw_schema_text = SCHEMA_PATH.read_text(encoding="utf-8")
    assert not HEX_64_PATTERN.search(raw_schema_text), (
        "Schema de baseline_manifest.json não deve conter hashes SHA-256 presumidos."
    )


def test_missing_baseline_manifest_schema_fails_closed(tmp_path: Path) -> None:
    """Simula remoção do schema de baseline_manifest.json e confirma falha imediata."""
    missing = tmp_path / SCHEMA_PATH.name
    with pytest.raises(FileNotFoundError):
        _load_baseline_manifest_schema(missing)


@pytest.mark.parametrize("pipeline_id", ["QGEN-CLASSICAL-DV-001", "QGEN-CLASSICAL-GATK-001"])
@pytest.mark.parametrize("outcome_state", INDETERMINATE_OUTCOME_STATES)
def test_baseline_manifest_schema_accepts_valid_draft_fixtures(
    pipeline_id: str,
    outcome_state: str,
) -> None:
    """Fixtures positivas dos dois pipelines e dos 5 estados INDETERMINATE_* passam validação."""
    validator = Draft202012Validator(_load_baseline_manifest_schema())
    payload = _build_valid_baseline_manifest(
        pipeline_id=pipeline_id,
        outcome_state=outcome_state,
    )
    errors = list(validator.iter_errors(payload))
    assert not errors, f"Fixture positiva deveria passar, mas falhou: {errors}"


@pytest.mark.parametrize(
    "missing_field",
    [
        "schema_version",
        "pipeline_id",
        "reference_assembly_id",
        "truth_set_id",
        "computational_metrics_summary",
    ],
)
def test_baseline_manifest_schema_rejects_missing_required_field(missing_field: str) -> None:
    """Omissão de qualquer campo obrigatório M-01..M-27 é rejeitada em modo fail-closed."""
    validator = Draft202012Validator(_load_baseline_manifest_schema())
    payload = _build_valid_baseline_manifest()
    del payload[missing_field]
    errors = list(validator.iter_errors(payload))
    assert any(err.validator == "required" for err in errors), (
        f"Ausência de {missing_field} deveria falhar validação required."
    )


@pytest.mark.parametrize(
    "nested_path",
    [
        (),
        ("tool_versions_manifest",),
        ("container_image_digests",),
        ("target_environment_profile",),
        ("accuracy_metrics_summary",),
        ("accuracy_metrics_summary", "primary_metrics"),
        ("accuracy_metrics_summary", "complementary_metrics"),
        ("computational_metrics_summary",),
        ("computational_metrics_summary", "resource_metrics"),
    ],
)
def test_baseline_manifest_schema_rejects_additional_properties_everywhere(
    nested_path: tuple[str, ...],
) -> None:
    """Propriedades extras são bloqueadas em todos os níveis de objeto."""
    validator = Draft202012Validator(_load_baseline_manifest_schema())
    payload = _build_valid_baseline_manifest()
    target: dict[str, Any] = payload
    for key in nested_path:
        target = target[key]
    target["unexpected_extra_field"] = "injected"

    errors = list(validator.iter_errors(payload))
    assert any(err.validator == "additionalProperties" for err in errors), (
        f"Propriedade extra em {'.'.join(nested_path) or '$'} deveria ser rejeitada."
    )


@pytest.mark.parametrize(
    ("field_path", "bad_value"),
    [
        (("reference_assembly_id",), "T2T-CHM13"),
        (("reference_assembly_id",), "T2T-HG002 v1.1"),
        (("truth_set_id",), "GIAB_V5.0Q"),
        (("target_environment_profile", "cross_assembly_mixing_prohibited"), False),
        (("execution_status",), "PERFORMED"),
        (("outcome_state",), "PIPELINE_VALIDATED_WITHIN_SCOPE"),
        (("outcome_state",), "REPRODUCED_WITHIN_TOLERANCE"),
        (("workflow_engine_id_and_version",), "Nextflow 25.04"),
        (("evaluator_happy_version_and_digest",), "hap.py 0.3.15"),
        (("fastq_r1_sha256",), "a" * 64),
        (("fastq_r2_sha256",), "b" * 64),
        (("reference_fasta_sha256",), "c" * 64),
        (("truth_vcf_sha256",), "d" * 64),
        (("truth_bed_sha256",), "e" * 64),
        (("container_image_digests", "status"), "PINNED"),
        (("accuracy_metrics_summary", "results_status"), "AVAILABLE"),
        (("computational_metrics_summary", "results_status"), "AVAILABLE"),
    ],
)
def test_baseline_manifest_schema_rejects_mixing_promotion_and_presumed_hashes(
    field_path: tuple[str, ...],
    bad_value: Any,
) -> None:
    """Schema bloqueia mistura GRCh38/T2T, promoção prematura e hashes SHA-256 presumidos."""
    validator = Draft202012Validator(_load_baseline_manifest_schema())
    payload = _build_valid_baseline_manifest()
    target: dict[str, Any] = payload
    for key in field_path[:-1]:
        target = target[key]
    target[field_path[-1]] = bad_value

    errors = list(validator.iter_errors(payload))
    assert errors, f"Mutação {'.'.join(field_path)}={bad_value!r} deveria falhar validação."


def test_baseline_manifest_schema_rejects_pipeline_tool_manifest_mismatch() -> None:
    """Schema impede parear pipeline_id de DeepVariant com tool_versions_manifest de GATK e vice-versa."""
    validator = Draft202012Validator(_load_baseline_manifest_schema())
    dv_payload = _build_valid_baseline_manifest("QGEN-CLASSICAL-DV-001")
    gatk_payload = _build_valid_baseline_manifest("QGEN-CLASSICAL-GATK-001")

    mismatched_dv = copy.deepcopy(dv_payload)
    mismatched_dv["tool_versions_manifest"] = copy.deepcopy(gatk_payload["tool_versions_manifest"])
    assert list(validator.iter_errors(mismatched_dv)), (
        "DV com manifesto de ferramentas GATK deveria falhar validação."
    )

    mismatched_gatk = copy.deepcopy(gatk_payload)
    mismatched_gatk["tool_versions_manifest"] = copy.deepcopy(dv_payload["tool_versions_manifest"])
    assert list(validator.iter_errors(mismatched_gatk)), (
        "GATK com manifesto de ferramentas DV deveria falhar validação."
    )


@pytest.mark.parametrize(
    ("field_name", "valid_value"),
    [
        ("timestamp_utc_start", "2026-12-31T12:00:00Z"),
        ("timestamp_utc_end", "2026-12-31T12:00:00Z"),
        ("run_id", "draft-qgen-classical-dv-001-001"),
    ],
)
@pytest.mark.parametrize("newline_suffix", ["\n", "\r\n"])
def test_baseline_manifest_schema_rejects_trailing_newline_bypass(
    field_name: str,
    valid_value: str,
    newline_suffix: str,
) -> None:
    """Schema bloqueia bypass por quebra de linha final (\\n / \\r\\n) em campos com pattern."""
    validator = Draft202012Validator(_load_baseline_manifest_schema())

    clean_payload = _build_valid_baseline_manifest()
    clean_payload[field_name] = valid_value
    assert not list(validator.iter_errors(clean_payload)), (
        f"Valor limpo {field_name}={valid_value!r} deveria passar validação."
    )

    bypass_payload = copy.deepcopy(clean_payload)
    bypass_payload[field_name] = f"{valid_value}{newline_suffix}"
    errors = list(validator.iter_errors(bypass_payload))
    assert errors, (
        f"Sufixo {newline_suffix!r} em {field_name} deveria ser bloqueado em Draft 2020-12."
    )

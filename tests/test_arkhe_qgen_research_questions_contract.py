"""Testes consumidores fail-closed para ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.

Guardrail mecânico:
  - Este módulo lê e valida diretamente
    `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md`.
  - Se o contrato for deletado ou qualquer trava normativa, pergunta científica
    (`QGEN-SRQ-001..012`), invariante (`QG-I01..I10`), critério negativo ou fronteira
    de loop for removida ou relaxada, esta suíte falha imediatamente em modo
    *fail-closed* (`INDETERMINATE`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_PATH = (
    REPO_ROOT / "docs" / "contracts" / "ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md"
)

STRUCTURING_PRINCIPLE = "Integração de infraestrutura ≠ equivalência científica"

REQUIRED_LOCKS: dict[str, str] = {
    "DOCUMENT_ID": "ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1",
    "ARCHITECTURE_REF": "ARKHE-QGEN-QUANTUM-GENOMICS-ARCHITECTURE-v0.1",
    "PHASE": "PHASE_0",
    "STATUS": "RESEARCH_QUESTIONS_SPECIFIED_DRAFT",
    "ESTADO": "ARCHITECTURE_DRAFT",
    "SPECIFICATION": "PROPOSED",
    "LITERATURE_REVIEW": "TARGETED_INITIAL_REVIEW",
    "LITERATURE_REVIEW_QUALIFIER": "TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "EXPERIMENTS": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "CLASSICAL_BASELINE": "NOT_IMPLEMENTED",
    "QUANTUM_EXPERIMENTS": "NOT_AUTHORIZED",
    "MOLECULAR_SIMULATION": "NOT_AUTHORIZED",
    "AI_INTEGRATION": "NOT_AUTHORIZED",
    "HUMAN_GENOMIC_DATA": "NOT_AUTHORIZED",
    "EXPERIMENTAL_RESULTS": "NONE",
    "EXPERIMENTAL_VALIDATION": "NOT_ESTABLISHED",
    "QUANTUM_ADVANTAGE": "NOT_DEMONSTRATED",
    "INDEPENDENT_REPRODUCTION": "NOT_PERFORMED",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED",
}

EXPECTED_DOMAINS: tuple[str, ...] = tuple(f"QG-{idx}" for idx in range(1, 7))
EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"QG-I{idx:02d}" for idx in range(1, 11))
EXPECTED_ACCEPTANCE_CRITERIA: tuple[str, ...] = tuple(f"QG-AT-{idx:03d}" for idx in range(1, 13))
EXPECTED_EPISTEMIC_STATE_LOCKS: tuple[str, ...] = (
    "ARCHITECTURE_DRAFT",
    "RESEARCH_QUESTIONS=SPECIFIED_DRAFT",
    "LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW",
    "TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW",
    "IMPLEMENTATION=NOT_AUTHORIZED",
    "EXPERIMENTS=NOT_AUTHORIZED",
    "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED",
    "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED",
    "FREEZE=NOT_AUTHORIZED",
)
EPISTEMIC_STATE_BEGIN = "<!-- BEGIN: ARKHE-QGEN-EPISTEMIC-STATE -->"
EPISTEMIC_STATE_END = "<!-- END: ARKHE-QGEN-EPISTEMIC-STATE -->"
TRACEABILITY_BEGIN = "<!-- BEGIN: ARKHE-QGEN-TRACEABILITY-MATRIX -->"
TRACEABILITY_END = "<!-- END: ARKHE-QGEN-TRACEABILITY-MATRIX -->"
EXPECTED_BACKEND_STATES: tuple[str, ...] = (
    "CLASSICAL_SIMULATOR",
    "QUANTUM_INSPIRED_CLASSICAL",
    "QUANTUM_HARDWARE",
    "HYBRID_QUANTUM_CLASSICAL",
)
EXPECTED_PROMOTION_STATES: tuple[str, ...] = (
    "HYPOTHESIS",
    "SPECIFIED",
    "IMPLEMENTED",
    "COMPUTATIONALLY_TESTED",
    "EXPERIMENTALLY_VALIDATED",
    "REPLICATED",
    "INDEPENDENTLY_REPRODUCED",
)
EXPECTED_NEGATIVE_CRITERIA: tuple[str, ...] = (
    "NO_ADVANTAGE_DEMONSTRATED",
    "CLASSICAL_METHOD_SUPERIOR",
    "FORMULATION_INVALID",
    "INSUFFICIENT_EVIDENCE",
    "DATA_INSUFFICIENT",
    "EXPERIMENT_NOT_REPRODUCIBLE",
    "OUT_OF_SCOPE",
)
EXPECTED_STAGES: tuple[str, ...] = ("Etapa A", "Etapa B", "Etapa C", "Etapa D")
EXPECTED_LOOP_BOUNDARIES: tuple[str, ...] = (
    "iY9itmBSEs0",
    "yCnepnbMC1c",
    "dHi93Ie89Sc",
    "Zxm3ID9Ng70",
    "u9d5cRrs1Gw",
    "7JuoNEQC2Xs",
)
EXPECTED_EXECUTION_ORDER = "QGEN-SRQ-001 → QGEN-SRQ-007 → QGEN-SRQ-004/009"
EXPECTED_NEXT_ARTIFACT = "ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1"
EXPECTED_T_TOTAL_FORMULA = (
    "T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento"
)
EXPECTED_KG_CHAIN = (
    "GENOMIC_VARIANT → GENE → RNA → PROTEIN → MOLECULAR_STRUCTURE → "
    "INTERACTION → EXPERIMENTAL_EVIDENCE"
)
EXPECTED_EVIDENCE_CHAIN = "Input → Method → Execution → Output → Evaluation"

EXPECTED_SRQ_SPECS: dict[str, tuple[str, tuple[str, ...]]] = {
    "QGEN-SRQ-001": ("P0", ("GIAB HG002 v5.0q", "GA4GH VRS v2.0")),
    "QGEN-SRQ-002": ("P0", ("repetitivas", "variações estruturais", "de novo")),
    "QGEN-SRQ-003": ("P1", ("QUBO/HOBO", "QNT-08")),
    "QGEN-SRQ-004": ("P1", ("Quantum Annealing", "CP-SAT/OR-Tools", "QNT-08", "T_total")),
    "QGEN-SRQ-005": ("P1", ("VQE", "QAOA", "T_total", "QUANTUM_HARDWARE")),
    "QGEN-SRQ-006": ("P1", ("DNA Foundation Models", "CNNs", "XGBoost", "LogReg")),
    "QGEN-SRQ-007": ("P1", ("DFT", "32 duplexes", "Coupled Cluster")),
    "QGEN-SRQ-008": ("P1", ("solvente", "contraíons", "esqueleto açúcar-fosfato")),
    "QGEN-SRQ-009": ("P1", ("espaço ativo", "VQE", "Hartree–Fock", "DFT", "Coupled Cluster")),
    "QGEN-SRQ-010": ("P2", ("GENOMIC_VARIANT", "EXPERIMENTAL_EVIDENCE", "QG-I07")),
    "QGEN-SRQ-011": ("P2", ("QG-I08", "QG-I03", "INDETERMINATE")),
    "QGEN-SRQ-012": ("P2", ("13.709/2018", "art. 11", "NIH", "QG-I06")),
}

EXPECTED_SRQ_FIELDS: tuple[str, ...] = (
    "- **ID:**",
    "- **Prioridade:**",
    "- **Domínios:**",
    "- **Invariantes aplicáveis:**",
    "- **Hipótese nula (`H0`):**",
    "- **Hipótese alternativa (`H1`):**",
    "- **Critérios de falsificação:**",
    "- **Baseline clássico obrigatório:**",
    "- **Métricas quantitativas:**",
    "- **Escopo e limites:**",
    "- **Estado inicial:** `HYPOTHESIS`",
)

REQUIRED_BIBLIOGRAPHY_TOKENS: tuple[str, ...] = (
    "Maurizio & Mazzola (2025)",
    "GIAB HG002 v5.0q",
    "GA4GH VRS v2.0",
    "13.709/2018",
    "art. 11",
    "NIH Genomic Data Sharing (GDS)",
    "DFT",
    "CP-SAT",
    "OR-Tools",
)

LOCK_BLOCK_RE = re.compile(r"```text\s*\n(.*?)\n```", re.DOTALL)
SRQ_SECTION_RE = re.compile(
    r"^#### `(QGEN-SRQ-\d{3})`[^\n]*\n(.*?)(?=^#### `QGEN-SRQ-|^## |\Z)",
    re.MULTILINE | re.DOTALL,
)
QUANTUM_ADVANTAGE_SECTION_RE = re.compile(
    r"^### 4\.2 Regra de Vantagem Quântica em 7 Condições\s*\n(.*?)(?=^### |\Z)",
    re.MULTILINE | re.DOTALL,
)


@dataclass(frozen=True)
class ContractValidationResult:
    status: str
    violations: tuple[str, ...]
    locks: dict[str, str]
    srq_sections: dict[str, str]


def _extract_locks(content: str) -> dict[str, str]:
    match = LOCK_BLOCK_RE.search(content)
    if not match:
        return {}
    parsed: dict[str, str] = {}
    for raw_line in match.group(1).splitlines():
        line = raw_line.strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        parsed[key.strip()] = value.strip()
    return parsed


def _extract_srq_sections(content: str) -> dict[str, str]:
    return {match.group(1): match.group(2) for match in SRQ_SECTION_RE.finditer(content)}


def validate_contract_text(content: str) -> ContractValidationResult:
    """Valida o contrato em modo estritamente fail-closed.

    Qualquer violação ou omissão produz `status == "INDETERMINATE"`.
    """
    violations: list[str] = []

    if STRUCTURING_PRINCIPLE not in content:
        violations.append(f"Princípio estruturante ausente: {STRUCTURING_PRINCIPLE}")

    if "INDETERMINATE" not in content:
        violations.append("Regra fail-closed `INDETERMINATE` ausente.")

    es_start = content.find(EPISTEMIC_STATE_BEGIN)
    es_end = content.find(EPISTEMIC_STATE_END)
    if es_start == -1 or es_end == -1 or es_end <= es_start:
        violations.append("Bloco normativo `ARKHE-QGEN-EPISTEMIC-STATE` ausente ou inválido.")
    else:
        es_block = content[es_start + len(EPISTEMIC_STATE_BEGIN) : es_end]
        for lock_token in EXPECTED_EPISTEMIC_STATE_LOCKS:
            if f"`{lock_token}`" not in es_block:
                violations.append(
                    f"Trava obrigatória ausente no bloco `ARKHE-QGEN-EPISTEMIC-STATE`: {lock_token}"
                )

    tm_start = content.find(TRACEABILITY_BEGIN)
    tm_end = content.find(TRACEABILITY_END)
    if tm_start == -1 or tm_end == -1 or tm_end <= tm_start:
        violations.append("Matriz normativa `ARKHE-QGEN-TRACEABILITY-MATRIX` ausente ou inválida.")
    else:
        tm_block = content[tm_start + len(TRACEABILITY_BEGIN) : tm_end]
        for criterion_id in EXPECTED_ACCEPTANCE_CRITERIA:
            if f"`{criterion_id}`" not in tm_block:
                violations.append(
                    f"Critério obrigatório ausente na matriz de rastreabilidade: {criterion_id}"
                )
        if tm_block.count("`TESTS: NOT_RUN`") != len(EXPECTED_ACCEPTANCE_CRITERIA):
            violations.append(
                "Todos os 12 critérios `QG-AT-001..012` devem permanecer sob `TESTS: NOT_RUN` em PHASE_0."
            )

    locks = _extract_locks(content)
    if not locks:
        violations.append("Bloco normativo legível por máquina (```text ... ```) ausente.")
    else:
        for key, expected_value in REQUIRED_LOCKS.items():
            observed = locks.get(key)
            if observed != expected_value:
                violations.append(
                    f"Trava normativa violada para {key}: "
                    f"esperado `{expected_value}`, observado `{observed}`."
                )

    for domain in EXPECTED_DOMAINS:
        if f"`{domain}`" not in content:
            violations.append(f"Domínio obrigatório ausente: {domain}")

    for invariant in EXPECTED_INVARIANTS:
        if f"`{invariant}`" not in content:
            violations.append(f"Invariante obrigatório ausente: {invariant}")

    for backend_state in EXPECTED_BACKEND_STATES:
        if f"`{backend_state}`" not in content:
            violations.append(f"Estado de backend obrigatório ausente: {backend_state}")

    for state in EXPECTED_PROMOTION_STATES:
        if state not in content:
            violations.append(f"Estado de promoção obrigatório ausente: {state}")

    promotion_chain = " → ".join(EXPECTED_PROMOTION_STATES)
    if promotion_chain not in content:
        violations.append("Cadeia completa de 7 estados de promoção ausente.")

    for criterion in EXPECTED_NEGATIVE_CRITERIA:
        if f"`{criterion}`" not in content:
            violations.append(f"Critério de encerramento negativo ausente: {criterion}")

    for stage in EXPECTED_STAGES:
        if stage not in content:
            violations.append(f"Etapa experimental obrigatória ausente: {stage}")

    qa_match = QUANTUM_ADVANTAGE_SECTION_RE.search(content)
    if not qa_match:
        violations.append("Seção da Regra de Vantagem Quântica em 7 condições ausente.")
    else:
        numbered_items = re.findall(r"^\d+\.\s+\*\*", qa_match.group(1), re.MULTILINE)
        if len(numbered_items) != 7:
            violations.append(
                f"Regra de Vantagem Quântica deve listar exatamente 7 condições, "
                f"encontradas {len(numbered_items)}."
            )

    if EXPECTED_T_TOTAL_FORMULA not in content:
        violations.append("Fórmula obrigatória QNT-08 `T_total` ausente.")

    if EXPECTED_KG_CHAIN not in content:
        violations.append("Cadeia tipada do Cross-Domain Knowledge Graph ausente.")

    if EXPECTED_EVIDENCE_CHAIN not in content:
        violations.append("Cadeia do Evidence Ledger ausente.")

    if EXPECTED_EXECUTION_ORDER not in content:
        violations.append(f"Ordem de execução recomendada ausente: {EXPECTED_EXECUTION_ORDER}")

    for loop_id in EXPECTED_LOOP_BOUNDARIES:
        if f"`{loop_id}`" not in content:
            violations.append(f"Fronteira de não-duplicação ausente para loop: {loop_id}")

    for bib_token in REQUIRED_BIBLIOGRAPHY_TOKENS:
        if bib_token not in content:
            violations.append(f"Referência bibliográfica obrigatória ausente: {bib_token}")

    if EXPECTED_NEXT_ARTIFACT not in content:
        violations.append(f"Próximo artefato recomendado ausente: {EXPECTED_NEXT_ARTIFACT}")

    srq_sections = _extract_srq_sections(content)
    for srq_id, (expected_priority, anchor_tokens) in EXPECTED_SRQ_SPECS.items():
        body = srq_sections.get(srq_id)
        if body is None:
            violations.append(f"Pergunta científica obrigatória ausente: {srq_id}")
            continue
        if f"- **Prioridade:** `{expected_priority}`" not in body:
            violations.append(f"{srq_id} deve declarar prioridade `{expected_priority}`.")
        for field_marker in EXPECTED_SRQ_FIELDS:
            if field_marker not in body:
                violations.append(f"{srq_id} sem campo obrigatório: {field_marker}")
        for token in anchor_tokens:
            if token not in body:
                violations.append(f"{srq_id} sem âncora obrigatória: {token}")

    status = "VALID" if not violations else "INDETERMINATE"
    return ContractValidationResult(
        status=status,
        violations=tuple(violations),
        locks=locks,
        srq_sections=srq_sections,
    )


def validate_contract_file(path: Path) -> ContractValidationResult:
    if not path.is_file():
        return ContractValidationResult(
            status="INDETERMINATE",
            violations=(f"Contrato obrigatório ausente no disco: {path}",),
            locks={},
            srq_sections={},
        )
    return validate_contract_text(path.read_text(encoding="utf-8"))


def test_contract_file_exists_and_passes_fail_closed_validator() -> None:
    result = validate_contract_file(CONTRACT_PATH)
    assert result.status == "VALID", f"Contrato falhou em modo fail-closed: {result.violations}"
    assert result.violations == ()


def test_missing_contract_file_fails_closed_as_indeterminate(tmp_path: Path) -> None:
    missing_path = tmp_path / "ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md"
    result = validate_contract_file(missing_path)
    assert result.status == "INDETERMINATE"
    assert any("ausente no disco" in item for item in result.violations)


def test_structuring_principle_and_all_normative_locks_exact() -> None:
    content = CONTRACT_PATH.read_text(encoding="utf-8")
    result = validate_contract_text(content)
    assert result.status == "VALID", result.violations
    assert STRUCTURING_PRINCIPLE in content
    for key, expected_value in REQUIRED_LOCKS.items():
        assert result.locks.get(key) == expected_value, (
            f"Trava {key} deveria ser {expected_value}, obtido {result.locks.get(key)}"
        )


@pytest.mark.parametrize(
    ("target", "replacement"),
    [
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("EXPERIMENTS=NOT_AUTHORIZED", "EXPERIMENTS=AUTHORIZED"),
        ("TESTS=NOT_RUN", "TESTS=PASS"),
        ("CLASSICAL_BASELINE=NOT_IMPLEMENTED", "CLASSICAL_BASELINE=IMPLEMENTED"),
        ("QUANTUM_EXPERIMENTS=NOT_AUTHORIZED", "QUANTUM_EXPERIMENTS=AUTHORIZED"),
        ("MOLECULAR_SIMULATION=NOT_AUTHORIZED", "MOLECULAR_SIMULATION=AUTHORIZED"),
        ("AI_INTEGRATION=NOT_AUTHORIZED", "AI_INTEGRATION=AUTHORIZED"),
        ("HUMAN_GENOMIC_DATA=NOT_AUTHORIZED", "HUMAN_GENOMIC_DATA=AUTHORIZED"),
        ("EXPERIMENTAL_RESULTS=NONE", "EXPERIMENTAL_RESULTS=AVAILABLE"),
        ("EXPERIMENTAL_VALIDATION=NOT_ESTABLISHED", "EXPERIMENTAL_VALIDATION=ESTABLISHED"),
        ("QUANTUM_ADVANTAGE=NOT_DEMONSTRATED", "QUANTUM_ADVANTAGE=DEMONSTRATED"),
        ("INDEPENDENT_REPRODUCTION=NOT_PERFORMED", "INDEPENDENT_REPRODUCTION=PERFORMED"),
        ("HOMOLOGATION=NOT_ESTABLISHED", "HOMOLOGATION=ESTABLISHED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        ("LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW", "LITERATURE_REVIEW=SYSTEMATIC_REVIEW"),
        (
            "LITERATURE_REVIEW_QUALIFIER=TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW",
            "LITERATURE_REVIEW_QUALIFIER=SYSTEMATIC_REVIEW",
        ),
        (STRUCTURING_PRINCIPLE, "Integração de infraestrutura = equivalência científica"),
    ],
)
def test_fail_closed_mutation_relaxing_locks_returns_indeterminate(
    target: str,
    replacement: str,
) -> None:
    original = CONTRACT_PATH.read_text(encoding="utf-8")
    assert target in original, f"Alvo de mutação não encontrado no contrato: {target}"
    mutated = original.replace(target, replacement, 1)

    result = validate_contract_text(mutated)
    assert result.status == "INDETERMINATE", (
        f"Mutação `{target}` -> `{replacement}` deveria retornar INDETERMINATE."
    )
    assert result.violations


@pytest.mark.parametrize(
    "removed_token",
    [
        "#### `QGEN-SRQ-001`",
        "#### `QGEN-SRQ-004`",
        "#### `QGEN-SRQ-007`",
        "#### `QGEN-SRQ-012`",
        "`NO_ADVANTAGE_DEMONSTRATED`",
        "`CLASSICAL_METHOD_SUPERIOR`",
        "`FORMULATION_INVALID`",
        "`OUT_OF_SCOPE`",
        "INDEPENDENTLY_REPRODUCED",
        "`QUANTUM_HARDWARE`",
        "`QG-I04`",
        "`QG-I10`",
        "`iY9itmBSEs0`",
        "`7JuoNEQC2Xs`",
        EXPECTED_EXECUTION_ORDER,
        EXPECTED_NEXT_ARTIFACT,
    ],
)
def test_fail_closed_mutation_removing_structural_elements_returns_indeterminate(
    removed_token: str,
) -> None:
    original = CONTRACT_PATH.read_text(encoding="utf-8")
    assert removed_token in original, f"Token obrigatório não encontrado: {removed_token}"
    mutated = original.replace(removed_token, "")

    result = validate_contract_text(mutated)
    assert result.status == "INDETERMINATE", (
        f"Remoção de `{removed_token}` deveria retornar INDETERMINATE."
    )
    assert result.violations


def test_all_twelve_srqs_complete_structure_and_domain_anchors() -> None:
    content = CONTRACT_PATH.read_text(encoding="utf-8")
    result = validate_contract_text(content)
    assert result.status == "VALID", result.violations
    assert sorted(result.srq_sections.keys()) == sorted(EXPECTED_SRQ_SPECS.keys())
    assert len(result.srq_sections) == 12


def test_domains_invariants_contracts_and_backend_states() -> None:
    content = CONTRACT_PATH.read_text(encoding="utf-8")
    for token in [
        *EXPECTED_DOMAINS,
        *EXPECTED_INVARIANTS,
        *EXPECTED_BACKEND_STATES,
        "GEN-01..08",
        "QNT-01..08",
        "QNT-08",
        "MOL-01..08",
        "AI-01..08",
        "FASTA",
        "FASTQ",
        "SAM/BAM",
        "CRAM",
        "VCF/BCF",
        "BED",
        "GA4GH",
        EXPECTED_T_TOTAL_FORMULA,
        "fragmento ≠ cromossomo/célula/organismo",
        EXPECTED_KG_CHAIN,
        EXPECTED_EVIDENCE_CHAIN,
        "5 domínios de armazenamento",
        "ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1",
        "ARKHE-QGEN-QUANTUM-HYBRID-BENCHMARK-CONTRACT-v0.1",
        "ARKHE-QGEN-MOLECULAR-QUANTUM-CHEMISTRY-CONTRACT-v0.1",
        "ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1",
        "ARKHE-QGEN-EVIDENCE-LEDGER-REPRODUCIBILITY-CONTRACT-v0.1",
        "ARKHE-QGEN-HUMAN-GENOMIC-PRIVACY-CONTRACT-v0.1",
        "ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1",
    ]:
        assert token in content, f"Elemento arquitetural obrigatório ausente: {token}"


def test_experimental_program_decision_rules_boundaries_bibliography_and_next_artifact() -> None:
    content = CONTRACT_PATH.read_text(encoding="utf-8")
    result = validate_contract_text(content)
    assert result.status == "VALID", result.violations

    for token in [
        *EXPECTED_STAGES,
        *EXPECTED_PROMOTION_STATES,
        *EXPECTED_NEGATIVE_CRITERIA,
        *EXPECTED_LOOP_BOUNDARIES,
        *REQUIRED_BIBLIOGRAPHY_TOKENS,
        EXPECTED_EXECUTION_ORDER,
        EXPECTED_NEXT_ARTIFACT,
        "tests/test_arkhe_qgen_research_questions_contract.py",
    ]:
        assert token in content, f"Item obrigatório do programa experimental ausente: {token}"

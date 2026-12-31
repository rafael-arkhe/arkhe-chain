"""Tabela canônica compartilhada de IDs do Reality Compiler (`RC-I01..I16`, `RC-T001..T016`, `RC-AC01..AC25`).

Espelha em paridade 1:1 o manifesto normativo de ``REALITY-COMPILER-ARCHITECTURE-v0.1-draft``
publicado em ``rafael-arkhe/arkhe/scripts/check_reality_compiler_gate.py``:
- 16 invariantes obrigatórios (``RC-I01..RC-I16``);
- 16 testes obrigatórios (``RC-T001..RC-T016``);
- 25 critérios de aceitação (``RC-AC01..RC-AC25``).

Núcleo 100% Python 3.12 stdlib, imutável e determinístico.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, NoReturn

CANONICAL_SPEC_DOCUMENT_ID: str = "REALITY-COMPILER-ARCHITECTURE-v0.1-draft"
CANONICAL_SPEC_VERSION: str = "0.1.0-draft"


@dataclass(frozen=True)
class InvariantSpec:
    """Contrato normativo de um invariante canônico ``RC-I01..RC-I16``."""

    invariant_id: str
    name: str
    statement: str
    test_id: str
    subsystem_ids: tuple[str, ...]


@dataclass(frozen=True)
class TestSpec:
    """Contrato normativo de um teste obrigatório ``RC-T001..RC-T016``."""

    test_id: str
    invariant_id: str
    required_outcome: str


@dataclass(frozen=True)
class AcceptanceCriterionSpec:
    """Contrato normativo de um critério de aceitação ``RC-AC01..RC-AC25``."""

    criterion_id: str
    statement: str
    invariant_ids: tuple[str, ...]


INVARIANT_MANIFEST: tuple[InvariantSpec, ...] = (
    InvariantSpec(
        "RC-I01",
        "Epistemic Separation",
        "Observação, hipótese, inferência, predição e evidência não podem ser confundidas.",
        "RC-T001",
        ("RC-M01", "RC-M03", "RC-M06"),
    ),
    InvariantSpec(
        "RC-I02",
        "Model Reality Separation",
        "Um modelo nunca será tratado como a própria realidade.",
        "RC-T002",
        ("RC-M04", "RC-M06", "RC-M10"),
    ),
    InvariantSpec(
        "RC-I03",
        "Validation Separation",
        "Validade de execução, validade matemática e validade empírica são independentes.",
        "RC-T003",
        ("RC-M07", "RC-M09", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I04",
        "Provenance Completeness",
        "Toda afirmação promovida deverá possuir proveniência suficiente para seu escopo.",
        "RC-T004",
        ("RC-M01", "RC-M05", "RC-M12"),
    ),
    InvariantSpec(
        "RC-I05",
        "Uncertainty Preservation",
        "Incertezas relevantes não poderão ser eliminadas silenciosamente.",
        "RC-T005",
        ("RC-M02", "RC-M06", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I06",
        "Semantic Preservation",
        "Toda transformação deverá declarar o contrato semântico e verificar suas condições.",
        "RC-T006",
        ("RC-M08", "RC-M09"),
    ),
    InvariantSpec(
        "RC-I07",
        "Hypothesis Competition",
        "Hipóteses concorrentes deverão ser preservadas quando os dados não permitirem discriminação.",
        "RC-T007",
        ("RC-M05", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I08",
        "Holdout Isolation",
        "Dados de avaliação protegidos não poderão ser acessados pelo gerador durante a fase de geração.",
        "RC-T008",
        ("RC-M05", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I09",
        "Independent Verification",
        "O gerador não poderá ser considerado verificador independente de sua própria saída.",
        "RC-T009",
        ("RC-M05", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I10",
        "Negative Evidence Preservation",
        "Resultados negativos, contradições e refutações não poderão ser apagados do histórico científico.",
        "RC-T010",
        ("RC-M11", "RC-M12"),
    ),
    InvariantSpec(
        "RC-I11",
        "Authorized Execution",
        "Nenhum efeito externo poderá ser executado sem autorização válida.",
        "RC-T011",
        ("RC-M10",),
    ),
    InvariantSpec(
        "RC-I12",
        "Historical Reconstruction",
        "Toda revisão relevante deverá preservar a possibilidade de reconstrução do histórico.",
        "RC-T012",
        ("RC-M12",),
    ),
    InvariantSpec(
        "RC-I13",
        "Domain Isolation",
        "Extensões de domínio não poderão alterar silenciosamente a semântica do Core ou de outras extensões.",
        "RC-T013",
        ("RC-M04", "RC-M06"),
    ),
    InvariantSpec(
        "RC-I14",
        "Explicit Approximation",
        "Toda aproximação relevante deverá ser declarada e caracterizada.",
        "RC-T014",
        ("RC-M08", "RC-M09"),
    ),
    InvariantSpec(
        "RC-I15",
        "Scope-Bounded Claims",
        "Nenhuma afirmação de validade poderá ultrapassar o escopo efetivamente avaliado.",
        "RC-T015",
        ("RC-M07", "RC-M11"),
    ),
    InvariantSpec(
        "RC-I16",
        "Reproducibility Metadata",
        "Toda execução relevante deverá registrar informações suficientes para avaliar sua reprodução.",
        "RC-T016",
        ("RC-M09", "RC-M10"),
    ),
)

TEST_MANIFEST: tuple[TestSpec, ...] = (
    TestSpec("RC-T001", "RC-I01", "Promoção epistemológica indevida rejeitada"),
    TestSpec("RC-T002", "RC-I02", "Modelo identificado como representação"),
    TestSpec("RC-T003", "RC-I03", "Validades independentes"),
    TestSpec("RC-T004", "RC-I04", "Proveniência ausente rejeitada"),
    TestSpec("RC-T005", "RC-I05", "Incerteza preservada"),
    TestSpec("RC-T006", "RC-I06", "Transformação divergente bloqueada"),
    TestSpec("RC-T007", "RC-I07", "Hipóteses concorrentes preservadas"),
    TestSpec("RC-T008", "RC-I08", "Holdout inacessível ao gerador"),
    TestSpec("RC-T009", "RC-I09", "Verificação circular não aceita"),
    TestSpec("RC-T010", "RC-I10", "Evidência negativa preservada"),
    TestSpec("RC-T011", "RC-I11", "Efeito não autorizado bloqueado"),
    TestSpec("RC-T012", "RC-I12", "Histórico reconstruível"),
    TestSpec("RC-T013", "RC-I13", "Extensão não altera Core silenciosamente"),
    TestSpec("RC-T014", "RC-I14", "Aproximação não declarada bloqueada"),
    TestSpec("RC-T015", "RC-I15", "Afirmação fora do escopo rejeitada"),
    TestSpec("RC-T016", "RC-I16", "Metadados de execução obrigatórios"),
)

ACCEPTANCE_CRITERIA_MANIFEST: tuple[AcceptanceCriterionSpec, ...] = (
    AcceptanceCriterionSpec(
        "RC-AC01",
        "A IR distingue observações, hipóteses, inferências e predições.",
        ("RC-I01",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC02",
        "Cada modelo declara seu domínio e escopo.",
        ("RC-I02", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC03",
        "Cada afirmação relevante possui proveniência.",
        ("RC-I04",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC04",
        "Incertezas relevantes são preservadas.",
        ("RC-I05",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC05",
        "A IR suporta extensões isoladas de domínio.",
        ("RC-I13",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC06",
        "A tipagem dimensional detecta incompatibilidades.",
        ("RC-I03", "RC-I06"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC07",
        "Relações causais declaram pressupostos.",
        ("RC-I01", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC08",
        "Modelos concorrentes podem coexistir.",
        ("RC-I07",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC09",
        "Transformações possuem contratos semânticos.",
        ("RC-I06",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC10",
        "Transformações críticas possuem validação independente.",
        ("RC-I06", "RC-I09"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC11",
        "Aproximações são explicitamente declaradas.",
        ("RC-I14",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC12",
        "O sistema distingue simulação e execução física.",
        ("RC-I02", "RC-I11"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC13",
        "Backends declaram suas capacidades e limitações.",
        ("RC-I15", "RC-I16"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC14",
        "O avaliador não depende exclusivamente do gerador.",
        ("RC-I09",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC15",
        "Holdouts são protegidos.",
        ("RC-I08",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC16",
        "Resultados negativos são preservados.",
        ("RC-I10",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC17",
        "Execuções produzem recibos auditáveis.",
        ("RC-I04", "RC-I16"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC18",
        "Artefatos podem ser empacotados para reprodução.",
        ("RC-I16",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC19",
        "O histórico de revisões é reconstruível.",
        ("RC-I12",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC20",
        "Efeitos externos exigem autorização Arkhe.",
        ("RC-I11",),
    ),
    AcceptanceCriterionSpec(
        "RC-AC21",
        "Uma prova formal de compilação não é tratada como prova empírica.",
        ("RC-I03", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC22",
        "Uma hipótese informacional não é pressuposta pelo Core.",
        ("RC-I02", "RC-I13"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC23",
        "Teorias de consciência são avaliadas como modelos concorrentes.",
        ("RC-I07", "RC-I15"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC24",
        "Ciclos recursivos exigem avaliações independentes.",
        ("RC-I09", "RC-I12"),
    ),
    AcceptanceCriterionSpec(
        "RC-AC25",
        "O sistema pode rejeitar uma hipótese sem perder sua proveniência.",
        ("RC-I04", "RC-I10"),
    ),
)

INVARIANT_IDS: tuple[str, ...] = tuple(spec.invariant_id for spec in INVARIANT_MANIFEST)
TEST_IDS: tuple[str, ...] = tuple(spec.test_id for spec in TEST_MANIFEST)
ACCEPTANCE_CRITERIA_IDS: tuple[str, ...] = tuple(
    spec.criterion_id for spec in ACCEPTANCE_CRITERIA_MANIFEST
)

INVARIANT_BY_ID: Mapping[str, InvariantSpec] = MappingProxyType(
    {spec.invariant_id: spec for spec in INVARIANT_MANIFEST}
)
TEST_BY_ID: Mapping[str, TestSpec] = MappingProxyType(
    {spec.test_id: spec for spec in TEST_MANIFEST}
)
TEST_BY_INVARIANT_ID: Mapping[str, TestSpec] = MappingProxyType(
    {spec.invariant_id: spec for spec in TEST_MANIFEST}
)
ACCEPTANCE_CRITERION_BY_ID: Mapping[str, AcceptanceCriterionSpec] = MappingProxyType(
    {spec.criterion_id: spec for spec in ACCEPTANCE_CRITERIA_MANIFEST}
)


def canonical_test_ids_for_criterion(criterion_id: str) -> tuple[str, ...]:
    """Retorna os identificadores ``RC-T001..RC-T016`` vinculados a um critério ``RC-AC01..RC-AC25``.

    Falha explicitamente (fail-closed) se ``criterion_id`` não pertencer à tabela canônica.
    """
    spec = ACCEPTANCE_CRITERION_BY_ID.get(criterion_id)
    if spec is None:
        raise KeyError(
            f"FAIL_CLOSED: critério fora da especificação canônica ({CANONICAL_SPEC_DOCUMENT_ID}): "
            f"{criterion_id!r}"
        )
    return tuple(TEST_BY_INVARIANT_ID[inv_id].test_id for inv_id in spec.invariant_ids)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(
        f"FAIL_CLOSED: valor numérico não finito proibido em JSON (AACA/F0.1): {token}"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves JSON duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida (AACA/F0.1): {key!r}")
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            prev = seen_nfc[nfc_key]
            raise ValueError(
                "FAIL_CLOSED: chave JSON duplicada (colisão NFC) proibida (AACA/F0.1): "
                f"{prev!r} e {key!r}"
            )
        seen_nfc[nfc_key] = key
        result[key] = value
    return result


def loads_strict_json_object(raw: str, *, context: str = "JSON") -> dict[str, Any]:
    """Desserializa um objeto JSON em modo fail-closed (AACA/F0.1).

    Rejeita constantes não finitas (``NaN``, ``Infinity``, ``-Infinity``),
    chaves duplicadas (incluindo colisões Unicode pós-NFC), JSON malformado
    e raízes que não sejam objetos JSON (``dict``).
    """
    if not isinstance(raw, str):
        raise ValueError(
            f"FAIL_CLOSED: {context} deve ser uma string JSON (recebido {type(raw).__name__})."
        )
    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_non_finite_json_constant,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"FAIL_CLOSED: {context} inválido: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError(f"FAIL_CLOSED: {context} deve conter um objeto JSON na raiz.")
    return parsed


__all__ = [
    "ACCEPTANCE_CRITERIA_IDS",
    "ACCEPTANCE_CRITERIA_MANIFEST",
    "ACCEPTANCE_CRITERION_BY_ID",
    "CANONICAL_SPEC_DOCUMENT_ID",
    "CANONICAL_SPEC_VERSION",
    "INVARIANT_BY_ID",
    "INVARIANT_IDS",
    "INVARIANT_MANIFEST",
    "TEST_BY_ID",
    "TEST_BY_INVARIANT_ID",
    "TEST_IDS",
    "TEST_MANIFEST",
    "AcceptanceCriterionSpec",
    "InvariantSpec",
    "TestSpec",
    "canonical_test_ids_for_criterion",
    "loads_strict_json_object",
]

"""Suíte consumidora fail-closed para SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1.md.

Audita de forma fail-closed:
- Presença canônica e unicidade dos 15 tópicos (SC-01..SC-15) no bloco JSON
  `<!-- SOCIAL-COMM-REGISTRY:START/END -->` e nas seções Markdown correspondentes.
- Schema `arkhe-social-communication-repertoire/v1`, `authority: false` e `frozen: false`.
- Presença de fontes científicas primárias revisadas por pares (>= 2 por tópico, com ano
  verificável e sem fontes informais), limitações explícitas e implicações HITL vinculadas
  a `docs/E01-OPERATOR-INTAKE.md`.
- Fronteira anti-antropomórfica completa (`HCADG-I08..HCADG-I14`) sincronizada com
  `config/hcadg-invariant-registry.json` e rejeição de linguagem antropomórfica.
- Fronteira explícita de não-duplicação com os loops `dF3ZN4wllP0`, `-HLgDCodlg0` e
  `_0TopXg1-Tw`.
- Bloqueio de marcadores proibidos (`TODO`, `TBD`, `FIXME`, `XXX`, `PLACEHOLDER`),
  hashes nulos e termos em português europeu (`pt-PT`).
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
REPERTOIRE_PATH = REPO_ROOT / "docs" / "specs" / "SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1.md"
INV_REG_PATH = REPO_ROOT / "config" / "hcadg-invariant-registry.json"
OPERATOR_INTAKE_REL_PATH = "docs/E01-OPERATOR-INTAKE.md"

SOCIAL_COMM_REGISTRY_START = "<!-- SOCIAL-COMM-REGISTRY:START -->"
SOCIAL_COMM_REGISTRY_END = "<!-- SOCIAL-COMM-REGISTRY:END -->"
EXPECTED_SCHEMA = "arkhe-social-communication-repertoire/v1"

EXPECTED_SOCIAL_COMMUNICATION_TOPICS: tuple[tuple[str, str], ...] = (
    ("SC-01", "Subtext"),
    ("SC-02", "Tone of voice"),
    ("SC-03", "Silence"),
    ("SC-04", "Humor"),
    ("SC-05", "Active listening"),
    ("SC-06", "Unspoken expectations"),
    ("SC-07", "Hidden motives"),
    ("SC-08", "Group dynamics"),
    ("SC-09", "Peer pressure"),
    ("SC-10", "People-pleasing"),
    ("SC-11", "Persona vs Authenticity & Boundaries"),
    ("SC-12", "Projection in Disagreement"),
    ("SC-13", "Trust"),
    ("SC-14", "Kindness"),
    ("SC-15", "Boundaries"),
)

REQUIRED_TOPIC_FIELDS: tuple[str, ...] = (
    "id",
    "topic",
    "canonical_label",
    "construct",
    "primary_sources",
    "limitations",
    "hitl_implication",
    "non_anthropomorphism_boundary",
    "loop_boundary_non_duplication",
    "hcadg_invariants",
)

REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS: tuple[str, ...] = tuple(
    f"HCADG-I{i:02d}" for i in range(8, 15)
)

REQUIRED_NON_DUPLICATION_LOOPS: tuple[str, ...] = (
    "dF3ZN4wllP0",
    "-HLgDCodlg0",
    "_0TopXg1-Tw",
)

PRIMARY_SOURCE_YEAR_RE = re.compile(r"\b(?:18|19|20)\d{2}\b")

INFORMAL_SOURCE_RE = re.compile(
    r"\b(?:senso\s+comum|relato\s+informal|opini[ãa]o\s+pessoal|sem\s+fonte|"
    r"conhecimento\s+popular|boato|aned[óo]tico\s+sem\s+refer[eê]ncia)\b",
    re.IGNORECASE,
)

ANTHROPOMORPHIC_ATTRIBUTION_RE = re.compile(
    r"\b(?:"
    r"(?:o\s+|um\s+)?(?:sistema|modelo|agente|algoritmo)(?:\s+algor[íi]tmico|\s+de\s+ia)?\s+"
    r"(?:sente|vivencia|possui\s+(?:emo[çc][õo]es|sentimentos|apego|consci[eê]ncia|experi[eê]ncia\s+subjetiva|empatia\s+genu[íi]na|motivos\s+ocultos\s+pr[óo]prios)|"
    r"tem\s+(?:emo[çc][õo]es|sentimentos|apego|consci[eê]ncia|experi[eê]ncia\s+subjetiva|empatia\s+genu[íi]na)|"
    r"[ée]\s+(?:consciente|senciente|autoconsciente|gentil\s+por\s+natureza)|"
    r"desenvolve\s+apego(?:\s+emocional)?)|"
    r"(?:sou|estou)\s+(?:consciente|senciente|autoconsciente)|"
    r"(?:eu\s+)?(?:sinto|sofro)\s+(?:dor|sofrimento|medo|alegria|tristeza|empatia)|"
    r"(?:the\s+|a\s+)?(?:system|model|agent|algorithm)\s+"
    r"(?:feels|is\s+(?:conscious|sentient|self-aware)|has\s+(?:real\s+)?(?:emotions|feelings|subjective\s+experience))"
    r")\b",
    re.IGNORECASE,
)

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("forbidden_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_term",
        re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE),
    ),
)


def _load_valid_invariant_ids(repo_root: Path = REPO_ROOT) -> set[str]:
    inv_path = repo_root / "config" / "hcadg-invariant-registry.json"
    inv_reg = json.loads(inv_path.read_text(encoding="utf-8"))
    return {inv["invariant_id"] for inv in inv_reg["invariants"]}


def extract_social_communication_registry(document_text: str) -> dict[str, Any]:
    """Extrai o objeto JSON estruturado entre os delimitadores SOCIAL-COMM-REGISTRY."""
    start_idx = document_text.find(SOCIAL_COMM_REGISTRY_START)
    end_idx = document_text.find(SOCIAL_COMM_REGISTRY_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise ValueError(
            "Delimitadores canônicos SOCIAL-COMM-REGISTRY:START/END ausentes ou malformados."
        )
    section = document_text[start_idx + len(SOCIAL_COMM_REGISTRY_START) : end_idx]
    match = re.search(r"```json\s*(\{.*?\})\s*```", section, re.DOTALL)
    if match is None:
        raise ValueError("Bloco ```json``` canônico não encontrado no registro estruturado.")
    registry = json.loads(match.group(1))
    if not isinstance(registry, dict):
        raise ValueError("Registro estruturado deve ser um objeto JSON.")
    return registry


def replace_registry_block(document_text: str, new_registry: dict[str, Any]) -> str:
    """Substitui o bloco JSON estruturado no documento Markdown (utilitário para testes negativos)."""
    start_idx = document_text.find(SOCIAL_COMM_REGISTRY_START)
    end_idx = document_text.find(SOCIAL_COMM_REGISTRY_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise ValueError("Delimitadores SOCIAL-COMM-REGISTRY:START/END ausentes.")
    prefix = document_text[:start_idx]
    suffix = document_text[end_idx + len(SOCIAL_COMM_REGISTRY_END) :]
    return (
        f"{prefix}{SOCIAL_COMM_REGISTRY_START}\n```json\n"
        f"{json.dumps(new_registry, ensure_ascii=False, indent=2)}\n"
        f"```\n{SOCIAL_COMM_REGISTRY_END}{suffix}"
    )


def validate_social_communication_repertoire(
    document_text: str,
    *,
    repo_root: Path = REPO_ROOT,
    valid_invariant_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Valida de forma fail-closed o repertório canônico SC-01..SC-15."""
    for label, pat in FORBIDDEN_PATTERNS:
        m = pat.search(document_text)
        if m is not None:
            raise ValueError(f"{label} encontrado no repertório: {m.group(0)!r}")

    anthro = ANTHROPOMORPHIC_ATTRIBUTION_RE.search(document_text)
    if anthro is not None:
        raise ValueError(
            f"linguagem antropomórfica proibida encontrada no repertório: {anthro.group(0)!r}"
        )

    if OPERATOR_INTAKE_REL_PATH not in document_text:
        raise ValueError(
            f"referência obrigatória ausente no repertório: {OPERATOR_INTAKE_REL_PATH}"
        )
    if not (repo_root / OPERATOR_INTAKE_REL_PATH).is_file():
        raise ValueError(
            f"documento referenciado não existe no repositório: {OPERATOR_INTAKE_REL_PATH}"
        )

    missing_invs = [
        inv_id
        for inv_id in REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
        if inv_id not in document_text
    ]
    if missing_invs:
        raise ValueError(f"invariantes anti-antropomórficos ausentes no repertório: {missing_invs}")

    missing_loops = [
        loop_id for loop_id in REQUIRED_NON_DUPLICATION_LOOPS if loop_id not in document_text
    ]
    if missing_loops:
        raise ValueError(f"fronteiras de não-duplicação ausentes no documento: {missing_loops}")

    registry = extract_social_communication_registry(document_text)

    if registry.get("schema") != EXPECTED_SCHEMA:
        raise ValueError(
            f"schema inválido no registro: esperado={EXPECTED_SCHEMA!r}, obtido={registry.get('schema')!r}"
        )
    if registry.get("authority") is not False:
        raise ValueError(
            f"registro deve declarar authority=false, obtido: {registry.get('authority')!r}"
        )
    if registry.get("frozen") is not False:
        raise ValueError(f"registro deve declarar frozen=false, obtido: {registry.get('frozen')!r}")

    expected_count = len(EXPECTED_SOCIAL_COMMUNICATION_TOPICS)
    if registry.get("topic_count") != expected_count:
        raise ValueError(
            f"topic_count deve ser {expected_count}, obtido: {registry.get('topic_count')!r}"
        )

    reg_invs = registry.get("anti_anthropomorphism_invariants")
    if (
        not isinstance(reg_invs, list)
        or tuple(reg_invs) != REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
    ):
        raise ValueError(
            "anti_anthropomorphism_invariants deve listar exatamente HCADG-I08..HCADG-I14"
        )

    reg_loops = registry.get("loop_boundaries_non_duplication")
    if not isinstance(reg_loops, list) or any(
        loop_id not in reg_loops for loop_id in REQUIRED_NON_DUPLICATION_LOOPS
    ):
        raise ValueError(
            "loop_boundaries_non_duplication deve declarar dF3ZN4wllP0, -HLgDCodlg0 e _0TopXg1-Tw"
        )

    references = registry.get("references")
    if not isinstance(references, list) or OPERATOR_INTAKE_REL_PATH not in references:
        raise ValueError(f"registro deve listar {OPERATOR_INTAKE_REL_PATH} em references")
    for ref in references:
        if not isinstance(ref, str) or not (repo_root / ref).is_file():
            raise ValueError(f"referência listada em references não existe no repositório: {ref!r}")

    topics = registry.get("topics")
    if not isinstance(topics, list) or len(topics) != expected_count:
        raise ValueError(f"topics deve conter exatamente {expected_count} entradas")

    seen_ids: set[str] = set()
    observed_pairs: list[tuple[Any, Any]] = []
    covered_invariants: set[str] = set()

    for entry in topics:
        if not isinstance(entry, dict):
            raise ValueError("cada entrada em topics deve ser um objeto JSON")
        entry_id = entry.get("id")
        canonical_label = entry.get("canonical_label")
        if not isinstance(entry_id, str) or entry_id in seen_ids:
            raise ValueError(f"ID ausente ou duplicado em topics: {entry_id!r}")
        seen_ids.add(entry_id)
        observed_pairs.append((entry_id, canonical_label))

        if f"### {entry_id}" not in document_text:
            raise ValueError(f"seção Markdown obrigatória ausente para {entry_id}")

        for field in REQUIRED_TOPIC_FIELDS:
            if field not in entry:
                raise ValueError(f"campo obrigatório ausente em {entry_id}: {field}")
            value = entry[field]
            if isinstance(value, str):
                if not value.strip():
                    raise ValueError(f"campo {field} vazio em {entry_id}")
            elif isinstance(value, list):
                if not value or any(
                    not isinstance(item, str) or not item.strip() for item in value
                ):
                    raise ValueError(f"lista {field} vazia ou inválida em {entry_id}")
            else:
                raise ValueError(f"tipo inválido para {field} em {entry_id}")

        sources = entry["primary_sources"]
        if len(sources) < 2:
            raise ValueError(f"{entry_id} deve listar ao menos 2 fontes científicas primárias")
        for src in sources:
            if PRIMARY_SOURCE_YEAR_RE.search(src) is None:
                raise ValueError(f"fonte primária sem ano verificável em {entry_id}: {src!r}")
            if INFORMAL_SOURCE_RE.search(src) is not None:
                raise ValueError(f"fonte informal proibida em {entry_id}: {src!r}")

        limitations = entry["limitations"]
        if len(limitations) < 1:
            raise ValueError(f"{entry_id} deve declarar limitações explícitas em lista não vazia")

        boundary_text = entry["loop_boundary_non_duplication"]
        if not any(loop_id in boundary_text for loop_id in REQUIRED_NON_DUPLICATION_LOOPS):
            raise ValueError(
                f"{entry_id} deve declarar fronteira de não-duplicação vinculada a "
                f"{REQUIRED_NON_DUPLICATION_LOOPS}"
            )

        entry_invs = entry["hcadg_invariants"]
        invalid_group_invs = [
            inv for inv in entry_invs if inv not in REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
        ]
        if invalid_group_invs:
            raise ValueError(
                f"{entry_id} contém invariantes fora de HCADG-I08..I14: {invalid_group_invs}"
            )
        if valid_invariant_ids is not None:
            unknown_invs = [inv for inv in entry_invs if inv not in valid_invariant_ids]
            if unknown_invs:
                raise ValueError(f"invariantes HCADG desconhecidos em {entry_id}: {unknown_invs}")
        covered_invariants.update(entry_invs)

    if tuple(observed_pairs) != EXPECTED_SOCIAL_COMMUNICATION_TOPICS:
        raise ValueError(
            f"IDs/rótulos canônicos divergentes do contrato SC-01..SC-15: obtido={observed_pairs!r}"
        )

    uncovered_invs = [
        inv for inv in REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS if inv not in covered_invariants
    ]
    if uncovered_invs:
        raise ValueError(
            f"todos os invariantes HCADG-I08..I14 devem ser cobertos nos tópicos; ausentes: {uncovered_invs}"
        )

    return registry


def test_social_communication_repertoire_covers_all_fifteen_topics_and_boundaries() -> None:
    """Valida cobertura 15/15 (SC-01..SC-15), HITL, HCADG-I08..I14 e não-duplicação."""
    assert REPERTOIRE_PATH.is_file(), f"repertório canônico ausente: {REPERTOIRE_PATH}"
    document_text = REPERTOIRE_PATH.read_text(encoding="utf-8")
    valid_invariants = _load_valid_invariant_ids(REPO_ROOT)

    registry = validate_social_communication_repertoire(
        document_text,
        repo_root=REPO_ROOT,
        valid_invariant_ids=valid_invariants,
    )

    assert registry["schema"] == EXPECTED_SCHEMA
    assert registry["authority"] is False
    assert registry["frozen"] is False
    assert registry["topic_count"] == 15
    assert len(registry["topics"]) == 15
    assert [t["id"] for t in registry["topics"]] == [f"SC-{i:02d}" for i in range(1, 16)]
    assert set(REQUIRED_NON_DUPLICATION_LOOPS).issubset(
        set(registry["loop_boundaries_non_duplication"])
    )


def test_social_communication_repertoire_rejects_anthropomorphism_and_missing_primary_sources() -> (
    None
):
    """Valida bloqueio fail-closed para antropomorfismo, fontes ausentes e authority/frozen."""
    assert REPERTOIRE_PATH.is_file(), f"repertório canônico ausente: {REPERTOIRE_PATH}"
    document_text = REPERTOIRE_PATH.read_text(encoding="utf-8")
    valid_invariants = _load_valid_invariant_ids(REPO_ROOT)
    base_registry = validate_social_communication_repertoire(
        document_text,
        repo_root=REPO_ROOT,
        valid_invariant_ids=valid_invariants,
    )

    def _expect_value_error(mutated_text: str, label: str) -> None:
        try:
            validate_social_communication_repertoire(
                mutated_text,
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )
        except ValueError:
            return
        raise AssertionError(f"validador aceitou entrada inválida ({label})")

    # 1. Linguagem antropomórfica (pt-BR e en)
    _expect_value_error(
        document_text + "\nNota inválida: o sistema algorítmico sente medo real.\n",
        "antropomorfismo_ptbr",
    )
    _expect_value_error(
        document_text + "\nInvalid note: the model is conscious and feels empathy.\n",
        "antropomorfismo_en",
    )

    # 2. Fonte primária sem ano verificável e lista de fontes insuficiente
    no_year_reg = json.loads(json.dumps(base_registry))
    no_year_reg["topics"][0]["primary_sources"] = [
        "Grice, H. P. Logic and conversation.",
        "Brown, P., & Levinson, S. C. Politeness.",
    ]
    _expect_value_error(replace_registry_block(document_text, no_year_reg), "fonte_sem_ano")

    single_source_reg = json.loads(json.dumps(base_registry))
    single_source_reg["topics"][0]["primary_sources"] = [
        single_source_reg["topics"][0]["primary_sources"][0]
    ]
    _expect_value_error(
        replace_registry_block(document_text, single_source_reg), "fonte_unica_insuficiente"
    )

    # 3. authority=true ou frozen=true devem falhar fechado
    authority_true_reg = json.loads(json.dumps(base_registry))
    authority_true_reg["authority"] = True
    _expect_value_error(replace_registry_block(document_text, authority_true_reg), "authority_true")

    frozen_true_reg = json.loads(json.dumps(base_registry))
    frozen_true_reg["frozen"] = True
    _expect_value_error(replace_registry_block(document_text, frozen_true_reg), "frozen_true")

    # 4. Remoção de tópico (cobertura < 15/15) e duplicação de ID
    truncated_reg = json.loads(json.dumps(base_registry))
    truncated_reg["topics"] = truncated_reg["topics"][:-1]
    _expect_value_error(replace_registry_block(document_text, truncated_reg), "topico_removido")

    duplicate_id_reg = json.loads(json.dumps(base_registry))
    duplicate_id_reg["topics"][-1]["id"] = "SC-01"
    _expect_value_error(replace_registry_block(document_text, duplicate_id_reg), "id_duplicado")

    # 5. Remoção de invariante HCADG-I12, referência HITL e fronteira de não-duplicação
    _expect_value_error(document_text.replace("HCADG-I12", "REMOVED-INV"), "invariante_removido")
    _expect_value_error(
        document_text.replace(OPERATOR_INTAKE_REL_PATH, "docs/INEXISTENTE.md"),
        "hitl_ref_removida",
    )
    _expect_value_error(
        document_text.replace("dF3ZN4wllP0", "LOOP-REMOVIDO"), "fronteira_loop_removida"
    )


class TestSocialCommunicationRepertoire(unittest.TestCase):
    """Wrapper unittest para descoberta via `python3 -m unittest discover -s scripts/tests`."""

    def test_covers_all_fifteen_topics_and_boundaries(self) -> None:
        test_social_communication_repertoire_covers_all_fifteen_topics_and_boundaries()

    def test_rejects_anthropomorphism_and_missing_primary_sources(self) -> None:
        test_social_communication_repertoire_rejects_anthropomorphism_and_missing_primary_sources()


if __name__ == "__main__":
    unittest.main()

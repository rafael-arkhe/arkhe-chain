"""Suíte consumidora executável fail-closed para EMOTION-ATTENTION-HABITS-PLAYBOOK-v1 (loop VFg88tEJ9Mo).

Audita de forma fail-closed:
- Presença exata dos 9 protocolos `EAH-01..EAH-09` (os 7 tópicos da métrica
  `emotion-attention-habits-coverage-pct` + `Self-talk` e `Small wins & consistency`).
- Metadados normativos (`authority: false`, `frozen: false`), fronteira anti-antropomórfica
  `HCADG-I08..HCADG-I14` e não-duplicação explícita com os loops `dF3ZN4wllP0`, `uWlEVOLNeic`,
  `_0TopXg1-Tw` e `-HLgDCodlg0`.
- Campos obrigatórios não vazios, anos verificáveis em `primary_sources`, ausência de atribuição
  antropomórfica ao software e integridade dos caminhos referenciados no repositório
  (`docs/E01-OPERATOR-INTAKE.md` e `cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py`).
- Casos negativos: remoção de `failure_mode`, remoção de tópico, atribuição antropomórfica,
  fonte sem ano, referência quebrada, remoção de invariante HCADG ou violação de autoridade.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import Any

try:
    from scripts.tests.test_hcadg_contract import (
        ANTHROPOMORPHIC_ATTRIBUTION_RE,
        FORBIDDEN_PATTERNS,
        PRIMARY_SOURCE_YEAR_RE,
        REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS,
    )
except ImportError:
    REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(8, 15))
    ANTHROPOMORPHIC_ATTRIBUTION_RE = re.compile(
        r"\b(?:"
        r"(?:o\s+|um\s+)?(?:sistema|modelo|agente|algoritmo)(?:\s+algor[íi]tmico|\s+de\s+ia)?\s+"
        r"(?:sente|possui\s+(?:emo[çc][õo]es|sentimentos|apego|consci[eê]ncia|experi[eê]ncia\s+subjetiva)|"
        r"tem\s+(?:emo[çc][õo]es|sentimentos|apego|consci[eê]ncia|experi[eê]ncia\s+subjetiva)|"
        r"[ée]\s+(?:consciente|senciente|autoconsciente)|"
        r"desenvolve\s+apego(?:\s+emocional)?)|"
        r"(?:sou|estou)\s+(?:consciente|senciente|autoconsciente)|"
        r"(?:eu\s+)?(?:sinto|sofro)\s+(?:dor|sofrimento|medo|alegria|tristeza)"
        r")\b",
        re.IGNORECASE,
    )
    PRIMARY_SOURCE_YEAR_RE = re.compile(r"\b(?:18|19|20)\d{2}\b")
    FORBIDDEN_PATTERNS = (
        ("forbidden_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
        ("null_sha256", re.compile(r"\b0{64}\b")),
        (
            "pt_pt_term",
            re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE),
        ),
    )

REPO_ROOT = Path(__file__).resolve().parents[2]
PLAYBOOK_PATH = REPO_ROOT / "docs" / "specs" / "EMOTION-ATTENTION-HABITS-PLAYBOOK-v1.md"
INV_REG_PATH = REPO_ROOT / "config" / "hcadg-invariant-registry.json"

OPERATOR_INTAKE_REL_PATH = "docs/E01-OPERATOR-INTAKE.md"
FLEET_QUARANTINE_REL_PATH = "cognition/arkhe-runtime/arkhe_runtime/fleet_quarantine.py"
REQUIRED_REFERENCE_PATHS: tuple[str, ...] = (
    OPERATOR_INTAKE_REL_PATH,
    FLEET_QUARANTINE_REL_PATH,
)

EAH_REGISTRY_START = "<!-- EAH-REGISTRY:START -->"
EAH_REGISTRY_END = "<!-- EAH-REGISTRY:END -->"

EXPECTED_SCHEMA = "arkhe-emotion-attention-habits-playbook/v1"
EXPECTED_LOOP_ID = "VFg88tEJ9Mo"
EXPECTED_METRIC_NAME = "emotion-attention-habits-coverage-pct"

EXPECTED_NON_DUPLICATION_LOOPS: tuple[str, ...] = (
    "dF3ZN4wllP0",
    "uWlEVOLNeic",
    "_0TopXg1-Tw",
    "-HLgDCodlg0",
)

EXPECTED_METRIC_TOPICS: tuple[str, ...] = (
    "Emotional triggers",
    "Emotional regulation",
    "Delayed gratification",
    "Habits",
    "Attention",
    "Rumination",
    "Boredom",
)

EXPECTED_SUPPLEMENTARY_TOPICS: tuple[str, ...] = (
    "Self-talk",
    "Small wins & consistency",
)

EXPECTED_EAH_PROTOCOLS: tuple[tuple[str, str], ...] = (
    ("EAH-01", "Emotional triggers"),
    ("EAH-02", "Emotional regulation"),
    ("EAH-03", "Delayed gratification"),
    ("EAH-04", "Habits"),
    ("EAH-05", "Self-talk"),
    ("EAH-06", "Attention"),
    ("EAH-07", "Rumination"),
    ("EAH-08", "Boredom"),
    ("EAH-09", "Small wins & consistency"),
)

REQUIRED_PROTOCOL_FIELDS: tuple[str, ...] = (
    "id",
    "topic",
    "stimulus_or_signal",
    "practical_protocol",
    "operational_hitl_link",
    "failure_mode",
    "non_anthropomorphism_boundary",
    "primary_sources",
)


def extract_eah_registry(document_text: str) -> dict[str, Any]:
    """Extrai o registro JSON estruturado embutido em EMOTION-ATTENTION-HABITS-PLAYBOOK-v1.md."""
    start_idx = document_text.find(EAH_REGISTRY_START)
    end_idx = document_text.find(EAH_REGISTRY_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise ValueError(
            "Bloco de registro estruturado ausente ou delimitado de forma inválida "
            f"({EAH_REGISTRY_START} .. {EAH_REGISTRY_END})."
        )
    section = document_text[start_idx + len(EAH_REGISTRY_START) : end_idx]
    match = re.search(r"```json\s*(\{.*?\})\s*```", section, re.DOTALL)
    if match is None:
        raise ValueError("Bloco ```json``` canônico não encontrado no registro EAH.")
    registry = json.loads(match.group(1))
    if not isinstance(registry, dict):
        raise ValueError("Registro estruturado EAH deve ser um objeto JSON.")
    return registry


def _replace_registry_json(document_text: str, mutated_registry: dict[str, Any]) -> str:
    start_idx = document_text.find(EAH_REGISTRY_START)
    if start_idx == -1:
        raise ValueError("Delimitador EAH-REGISTRY:START ausente no documento base.")
    return (
        document_text[:start_idx]
        + f"{EAH_REGISTRY_START}\n```json\n"
        + json.dumps(mutated_registry, ensure_ascii=False, indent=2)
        + f"\n```\n{EAH_REGISTRY_END}\n"
    )


def validate_eah_playbook(
    document_text: str,
    *,
    repo_root: Path = REPO_ROOT,
    valid_invariant_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Valida de forma fail-closed o playbook operacional EAH-01..EAH-09."""
    for label, pat in FORBIDDEN_PATTERNS:
        m = pat.search(document_text)
        if m is not None:
            raise ValueError(f"{label} encontrado no playbook: {m.group(0)!r}")

    anthro = ANTHROPOMORPHIC_ATTRIBUTION_RE.search(document_text)
    if anthro is not None:
        raise ValueError(
            f"linguagem antropomórfica proibida encontrada no playbook: {anthro.group(0)!r}"
        )

    missing_invs = [
        inv_id
        for inv_id in REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
        if inv_id not in document_text
    ]
    if missing_invs:
        raise ValueError(f"invariantes anti-antropomórficos ausentes no playbook: {missing_invs}")

    missing_loops = [
        loop_id for loop_id in EXPECTED_NON_DUPLICATION_LOOPS if loop_id not in document_text
    ]
    if missing_loops:
        raise ValueError(f"referências de não-duplicação ausentes no playbook: {missing_loops}")

    for rel_path in REQUIRED_REFERENCE_PATHS:
        if rel_path not in document_text:
            raise ValueError(f"referência operacional obrigatória ausente no playbook: {rel_path}")
        if not (repo_root / rel_path).is_file():
            raise ValueError(f"caminho referenciado não existe no repositório: {rel_path}")

    fleet_source = (repo_root / FLEET_QUARANTINE_REL_PATH).read_text(encoding="utf-8")
    if "class HumanEscalationBudget" not in fleet_source:
        raise ValueError(f"símbolo HumanEscalationBudget ausente em {FLEET_QUARANTINE_REL_PATH}")

    registry = extract_eah_registry(document_text)
    if registry.get("schema") != EXPECTED_SCHEMA:
        raise ValueError(f"schema inválido no registro EAH: {registry.get('schema')!r}")
    if registry.get("authority") is not False or registry.get("frozen") is not False:
        raise ValueError("registro EAH deve declarar authority=false e frozen=false")
    if registry.get("loop_id") != EXPECTED_LOOP_ID:
        raise ValueError(f"loop_id inválido no registro EAH: {registry.get('loop_id')!r}")
    if registry.get("metric_name") != EXPECTED_METRIC_NAME:
        raise ValueError(f"metric_name inválido no registro EAH: {registry.get('metric_name')!r}")
    if registry.get("protocol_count") != len(EXPECTED_EAH_PROTOCOLS):
        raise ValueError(
            f"protocol_count deve ser {len(EXPECTED_EAH_PROTOCOLS)}, "
            f"obtido: {registry.get('protocol_count')!r}"
        )

    if tuple(registry.get("anti_anthropomorphism_invariants", [])) != (
        REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
    ):
        raise ValueError("anti_anthropomorphism_invariants deve listar exatamente HCADG-I08..I14")

    if tuple(registry.get("non_duplication_loops", [])) != EXPECTED_NON_DUPLICATION_LOOPS:
        raise ValueError("non_duplication_loops divergente do contrato canônico")

    if tuple(registry.get("metric_topics", [])) != EXPECTED_METRIC_TOPICS:
        raise ValueError("metric_topics deve conter exatamente os 7 tópicos da métrica")

    if tuple(registry.get("supplementary_topics", [])) != EXPECTED_SUPPLEMENTARY_TOPICS:
        raise ValueError("supplementary_topics deve conter Self-talk e Small wins & consistency")

    references = registry.get("references")
    if not isinstance(references, list) or not references:
        raise ValueError("references deve ser uma lista não vazia de caminhos do repositório")
    for rel_path in REQUIRED_REFERENCE_PATHS:
        if rel_path not in references:
            raise ValueError(f"registro EAH deve listar {rel_path} em references")
    for ref in references:
        if not isinstance(ref, str) or not ref.strip():
            raise ValueError(f"referência inválida em references: {ref!r}")
        if not (repo_root / ref).is_file():
            raise ValueError(f"arquivo listado em references não existe no repositório: {ref}")

    protocols = registry.get("protocols")
    if not isinstance(protocols, list) or len(protocols) != len(EXPECTED_EAH_PROTOCOLS):
        raise ValueError(f"protocols deve conter exatamente {len(EXPECTED_EAH_PROTOCOLS)} entradas")

    observed_pairs = tuple((entry.get("id"), entry.get("topic")) for entry in protocols)
    if observed_pairs != EXPECTED_EAH_PROTOCOLS:
        raise ValueError(
            f"IDs/tópicos divergentes do contrato canônico EAH-01..EAH-09: obtido={observed_pairs!r}"
        )

    observed_metric_topics = [
        entry["topic"] for entry in protocols if entry.get("in_coverage_metric") is True
    ]
    if set(observed_metric_topics) != set(EXPECTED_METRIC_TOPICS):
        raise ValueError(
            f"cobertura dos 7 tópicos da métrica incompleta: obtido={observed_metric_topics!r}"
        )

    allowed_group_ii = set(REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS)

    for entry in protocols:
        entry_id = entry["id"]
        topic_name = entry["topic"]
        if f"### {entry_id}" not in document_text:
            raise ValueError(f"seção Markdown obrigatória ausente para {entry_id} ({topic_name})")

        for field in REQUIRED_PROTOCOL_FIELDS:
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
        if not isinstance(sources, list) or len(sources) < 2:
            raise ValueError(f"{entry_id} deve listar ao menos 2 fontes científicas primárias")
        for src in sources:
            if PRIMARY_SOURCE_YEAR_RE.search(src) is None:
                raise ValueError(f"fonte primária sem ano verificável em {entry_id}: {src!r}")

        entry_invs = entry.get("hcadg_invariants", [])
        if not isinstance(entry_invs, list) or not entry_invs:
            raise ValueError(f"{entry_id} deve vincular invariantes em hcadg_invariants")
        invalid_group_ii = [inv for inv in entry_invs if inv not in allowed_group_ii]
        if invalid_group_ii:
            raise ValueError(
                f"{entry_id} referencia invariantes fora de HCADG-I08..I14: {invalid_group_ii}"
            )
        if valid_invariant_ids is not None:
            unknown_invs = [inv for inv in entry_invs if inv not in valid_invariant_ids]
            if unknown_invs:
                raise ValueError(f"invariantes desconhecidos em {entry_id}: {unknown_invs}")

        if entry_id == "EAH-02" and "HumanEscalationBudget" not in entry["operational_hitl_link"]:
            raise ValueError(
                "EAH-02 (Emotional regulation) deve vincular explicitamente HumanEscalationBudget"
            )

    return registry


def _load_valid_invariant_ids() -> set[str]:
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    return {inv["invariant_id"] for inv in inv_reg["invariants"]}


def _run_positive_contract_checks() -> dict[str, Any]:
    if not PLAYBOOK_PATH.is_file():
        raise AssertionError(f"playbook canônico ausente: {PLAYBOOK_PATH}")
    playbook_text = PLAYBOOK_PATH.read_text(encoding="utf-8")
    valid_invariants = _load_valid_invariant_ids()
    registry = validate_eah_playbook(
        playbook_text,
        repo_root=REPO_ROOT,
        valid_invariant_ids=valid_invariants,
    )
    if registry["protocol_count"] != 9 or len(registry["protocols"]) != 9:
        raise AssertionError("registro EAH deve conter exatamente 9 protocolos")
    return registry


def _run_negative_contract_checks() -> None:
    playbook_text = PLAYBOOK_PATH.read_text(encoding="utf-8")
    valid_invariants = _load_valid_invariant_ids()
    registry = extract_eah_registry(playbook_text)

    # Negativo 1: protocolo sem campo obrigatório failure_mode
    missing_failure_mode = json.loads(json.dumps(registry))
    del missing_failure_mode["protocols"][0]["failure_mode"]
    try:
        validate_eah_playbook(
            _replace_registry_json(playbook_text, missing_failure_mode),
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para protocolo sem failure_mode")

    # Negativo 2: protocolo com failure_mode vazio
    empty_failure_mode = json.loads(json.dumps(registry))
    empty_failure_mode["protocols"][1]["failure_mode"] = "   "
    try:
        validate_eah_playbook(
            _replace_registry_json(playbook_text, empty_failure_mode),
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para failure_mode vazio")

    # Negativo 3: remoção de tópico (truncamento de EAH-09)
    truncated = json.loads(json.dumps(registry))
    truncated["protocols"] = truncated["protocols"][:-1]
    try:
        validate_eah_playbook(
            _replace_registry_json(playbook_text, truncated),
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para remoção de tópico")

    # Negativo 4: atribuição antropomórfica ao software
    try:
        validate_eah_playbook(
            playbook_text + "\nNota inválida: o sistema algorítmico sente tédio e medo real.\n",
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para linguagem antropomórfica")

    # Negativo 5: fonte primária sem ano verificável
    missing_year = json.loads(json.dumps(registry))
    missing_year["protocols"][2]["primary_sources"] = [
        "Mischel, W. Delay of gratification without year.",
        "Ainslie, G. (1975). Specious reward. Psychological Bulletin.",
    ]
    try:
        validate_eah_playbook(
            _replace_registry_json(playbook_text, missing_year),
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para primary_sources sem ano")

    # Negativo 6: referência de caminho quebrada
    for broken_target, replacement in (
        (OPERATOR_INTAKE_REL_PATH, "docs/INEXISTENTE.md"),
        (FLEET_QUARANTINE_REL_PATH, "cognition/arkhe-runtime/arkhe_runtime/inexistente.py"),
    ):
        try:
            validate_eah_playbook(
                playbook_text.replace(broken_target, replacement),
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(f"esperava ValueError para caminho quebrado ({broken_target})")

    # Negativo 7: remoção de invariante anti-antropomórfico HCADG-I12
    try:
        validate_eah_playbook(
            playbook_text.replace("HCADG-I12", "REMOVED-INV"),
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para remoção de HCADG-I12")

    # Negativo 8: autoridade normativa indevida (authority=true)
    bad_authority = json.loads(json.dumps(registry))
    bad_authority["authority"] = True
    try:
        validate_eah_playbook(
            _replace_registry_json(playbook_text, bad_authority),
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para authority=true")

    # Negativo 9: termo pt-PT proibido
    try:
        validate_eah_playbook(
            playbook_text + "\nNota inválida: ficheiro de auditoria.\n",
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("esperava ValueError para termo pt-PT")


class TestEmotionAttentionHabitsContract(unittest.TestCase):
    def test_eah_playbook_covers_all_nine_topics_and_boundaries(self) -> None:
        registry = _run_positive_contract_checks()
        self.assertEqual(registry["protocol_count"], 9)
        self.assertEqual(len(registry["protocols"]), 9)
        self.assertEqual(tuple(registry["metric_topics"]), EXPECTED_METRIC_TOPICS)

    def test_eah_playbook_rejects_anthropomorphic_or_incomplete_entries(self) -> None:
        _run_negative_contract_checks()


def test_eah_playbook_covers_all_nine_topics_and_boundaries() -> None:
    """Teste consumidor fail-closed dos 9 tópicos EAH-01..EAH-09 e fronteiras HCADG."""
    _run_positive_contract_checks()


def test_eah_playbook_rejects_anthropomorphic_or_incomplete_entries() -> None:
    """Teste negativo fail-closed para entradas incompletas, remoção de tópico e antropomorfismo."""
    _run_negative_contract_checks()


if __name__ == "__main__":
    unittest.main()

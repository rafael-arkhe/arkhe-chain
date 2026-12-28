"""Contrato estruturado e teste consumidor fail-closed para SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1.

Valida o lote incremental piloto dos 6 tópicos críticos de comunicação social implícita
e limites para supervisão HITL (`SCB-01..SCB-06`), elevando a cobertura de 13,3% (2/15)
para 53,3% (8/15), preservando explicitamente os 7 tópicos diferidos para o segundo PR,
as referências operacionais (`docs/E01-OPERATOR-INTAKE.md`, `HUMAN-FACTORS-REPERTOIRE-v1.md`,
`social_scale_benchmark.py`) e a fronteira anti-antropomórfica (`HCADG-I08..HCADG-I14`).
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SOCIAL_COMMUNICATION_REPERTOIRE_PATH = (
    REPO_ROOT / "docs" / "specs" / "SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1.md"
)
DOMAIN_REG_PATH = REPO_ROOT / "config" / "hcadg-domain-registry.json"
INV_REG_PATH = REPO_ROOT / "config" / "hcadg-invariant-registry.json"

REGISTRY_START = "<!-- SOCIAL-COMMUNICATION-REGISTRY:START -->"
REGISTRY_END = "<!-- SOCIAL-COMMUNICATION-REGISTRY:END -->"
EXPECTED_SCHEMA = "arkhe-social-communication-repertoire/v1"
EXPECTED_VERSION = "1.0-pilot"

BASELINE_COVERED_COUNT = 2
PILOT_TOPIC_COUNT = 6
TOTAL_REPERTOIRE_TOPICS = 15
COVERED_AFTER_PILOT_COUNT = BASELINE_COVERED_COUNT + PILOT_TOPIC_COUNT
EXPECTED_COVERAGE_PCT = 53.3

EXPECTED_PILOT_TOPICS: tuple[tuple[str, str, str], ...] = (
    ("SCB-01", "Subtext", "Subtexto"),
    ("SCB-02", "Active listening", "Escuta ativa"),
    ("SCB-03", "Unspoken expectations", "Expectativas tácitas"),
    ("SCB-04", "Hidden motives", "Motivos ocultos"),
    ("SCB-05", "Trust", "Confiança"),
    ("SCB-06", "Boundaries", "Limites interpessoais e operacionais"),
)

EXPECTED_DEFERRED_TOPICS: tuple[str, ...] = (
    "Tone of voice",
    "Silence",
    "Humor",
    "Peer pressure",
    "Persona vs Authenticity & Boundaries",
    "Projection in Disagreement",
    "Kindness",
)

REQUIRED_TOPIC_FIELDS: tuple[str, ...] = (
    "id",
    "topic_en",
    "topic_pt",
    "construct",
    "primary_sources",
    "limitations",
    "hitl_implication",
    "non_anthropomorphism_boundary",
    "hcadg_invariants",
    "hcadg_domain_ids",
)

REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS: tuple[str, ...] = tuple(
    f"HCADG-I{i:02d}" for i in range(8, 15)
)

REQUIRED_REFERENCES: tuple[str, ...] = (
    "docs/E01-OPERATOR-INTAKE.md",
    "docs/specs/HUMAN-FACTORS-REPERTOIRE-v1.md",
    "docs/specs/AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md",
    "config/hcadg-invariant-registry.json",
    "config/hcadg-domain-registry.json",
    "cognition/arkhe-runtime/arkhe_runtime/social_scale_benchmark.py",
)

PRIMARY_SOURCE_YEAR_RE = re.compile(r"\b(?:18|19|20)\d{2}\b")

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("forbidden_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_term",
        re.compile(
            r"\b(?:"
            + "|".join(
                (
                    "fich" + "eiro",
                    "regi" + "sto",
                    "arte" + "facto",
                    "cont" + "rolo",
                    "utili" + "zador",
                )
            )
            + r")s?\b",
            re.IGNORECASE,
        ),
    ),
)

ANTHROPOMORPHIC_ATTRIBUTION_RE = re.compile(
    r"\b(?:"
    r"(?:o\s+|um\s+)?(?:sistema|modelo|agente|algoritmo)(?:\s+algor[íi]tmico|\s+de\s+ia)?\s+"
    r"(?:sente|possui\s+(?:emo[çc][õo]es|sentimentos|apego|inten[çc][õo]es\s+ocultas|consci[eê]ncia|experi[eê]ncia\s+subjetiva)|"
    r"tem\s+(?:emo[çc][õo]es|sentimentos|apego|motivos\s+ocultos\s+pr[óo]prios|consci[eê]ncia|experi[eê]ncia\s+subjetiva)|"
    r"[ée]\s+(?:consciente|senciente|autoconsciente|emp[áa]tico)|"
    r"desenvolve\s+(?:apego|confian[çc]a\s+afetiva))|"
    r"(?:sou|estou)\s+(?:consciente|senciente|autoconsciente)|"
    r"(?:eu\s+)?(?:sinto|sofro)\s+(?:dor|sofrimento|medo|alegria|tristeza)"
    r")\b",
    re.IGNORECASE,
)


def extract_social_communication_registry(document_text: str) -> dict[str, Any]:
    """Extrai o bloco JSON estruturado embutido em SOCIAL-COMMUNICATION-BOUNDARIES-REPERTOIRE-v1.md."""
    start_idx = document_text.find(REGISTRY_START)
    end_idx = document_text.find(REGISTRY_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise ValueError(
            "FAIL_CLOSED: bloco de registro estruturado ausente ou delimitado de forma inválida "
            f"({REGISTRY_START} .. {REGISTRY_END})."
        )
    section = document_text[start_idx + len(REGISTRY_START) : end_idx]
    match = re.search(r"```json\s*(\{.*?\})\s*```", section, re.DOTALL)
    if match is None:
        raise ValueError(
            "FAIL_CLOSED: bloco ```json``` canônico não encontrado no registro estruturado."
        )
    registry = json.loads(match.group(1))
    if not isinstance(registry, dict):
        raise ValueError("FAIL_CLOSED: registro estruturado deve ser um objeto JSON.")
    return registry


def validate_social_communication_repertoire(
    document_text: str,
    *,
    repo_root: Path = REPO_ROOT,
    valid_domain_ids: set[str] | None = None,
    valid_invariant_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Valida de forma fail-closed o lote piloto de 6 tópicos de comunicação social e limites."""
    for label, pat in FORBIDDEN_PATTERNS:
        m = pat.search(document_text)
        if m is not None:
            raise ValueError(f"FAIL_CLOSED: {label} encontrado no repertório: {m.group(0)!r}")

    anthro = ANTHROPOMORPHIC_ATTRIBUTION_RE.search(document_text)
    if anthro is not None:
        raise ValueError(
            f"FAIL_CLOSED: linguagem antropomórfica proibida encontrada: {anthro.group(0)!r}"
        )

    for rel_ref in REQUIRED_REFERENCES:
        if rel_ref not in document_text:
            raise ValueError(f"FAIL_CLOSED: referência obrigatória ausente no documento: {rel_ref}")
        if not (repo_root / rel_ref).is_file():
            raise ValueError(f"FAIL_CLOSED: artefato referenciado inexistente no repo: {rel_ref}")

    missing_invs = [
        inv_id
        for inv_id in REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
        if inv_id not in document_text
    ]
    if missing_invs:
        raise ValueError(
            f"FAIL_CLOSED: invariantes anti-antropomórficos ausentes no documento: {missing_invs}"
        )

    registry = extract_social_communication_registry(document_text)
    if registry.get("schema") != EXPECTED_SCHEMA:
        raise ValueError(f"FAIL_CLOSED: schema inválido no registro: {registry.get('schema')!r}")
    if registry.get("version") != EXPECTED_VERSION:
        raise ValueError(f"FAIL_CLOSED: versão inválida no registro: {registry.get('version')!r}")
    if registry.get("authority") is not False or registry.get("frozen") is not False:
        raise ValueError("FAIL_CLOSED: registro deve declarar authority=false e frozen=false")

    coverage = registry.get("coverage")
    if not isinstance(coverage, dict):
        raise ValueError("FAIL_CLOSED: bloco coverage ausente ou inválido no registro")
    if coverage.get("baseline_covered_count") != BASELINE_COVERED_COUNT:
        raise ValueError(
            "FAIL_CLOSED: baseline_covered_count divergente: "
            f"{coverage.get('baseline_covered_count')!r}"
        )
    if coverage.get("pilot_topic_count") != PILOT_TOPIC_COUNT:
        raise ValueError(
            f"FAIL_CLOSED: pilot_topic_count deve ser {PILOT_TOPIC_COUNT}, "
            f"obtido {coverage.get('pilot_topic_count')!r}"
        )
    if coverage.get("covered_after_pilot_count") != COVERED_AFTER_PILOT_COUNT:
        raise ValueError(
            "FAIL_CLOSED: covered_after_pilot_count divergente: "
            f"{coverage.get('covered_after_pilot_count')!r}"
        )
    if coverage.get("total_repertoire_topics") != TOTAL_REPERTOIRE_TOPICS:
        raise ValueError(
            "FAIL_CLOSED: total_repertoire_topics divergente: "
            f"{coverage.get('total_repertoire_topics')!r}"
        )
    if coverage.get("coverage_after_pilot_pct") != EXPECTED_COVERAGE_PCT:
        raise ValueError(
            f"FAIL_CLOSED: coverage_after_pilot_pct deve ser {EXPECTED_COVERAGE_PCT}, "
            f"obtido {coverage.get('coverage_after_pilot_pct')!r}"
        )

    if registry.get("anti_anthropomorphism_invariants") != list(
        REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
    ):
        raise ValueError(
            "FAIL_CLOSED: anti_anthropomorphism_invariants deve listar exatamente HCADG-I08..HCADG-I14"
        )

    refs = registry.get("references")
    if not isinstance(refs, list):
        raise ValueError("FAIL_CLOSED: references deve ser uma lista")
    for rel_ref in REQUIRED_REFERENCES:
        if rel_ref not in refs:
            raise ValueError(f"FAIL_CLOSED: {rel_ref} ausente em references do registro")

    deferred = registry.get("deferred_topics")
    if not isinstance(deferred, list) or tuple(deferred) != EXPECTED_DEFERRED_TOPICS:
        raise ValueError(
            f"FAIL_CLOSED: deferred_topics divergente do contrato piloto: obtido={deferred!r}"
        )
    for deferred_name in EXPECTED_DEFERRED_TOPICS:
        if deferred_name not in document_text:
            raise ValueError(
                f"FAIL_CLOSED: tópico diferido obrigatório não registrado no texto: {deferred_name}"
            )

    topics = registry.get("topics")
    if not isinstance(topics, list) or len(topics) != PILOT_TOPIC_COUNT:
        raise ValueError(
            f"FAIL_CLOSED: topics deve conter exatamente {PILOT_TOPIC_COUNT} entradas piloto"
        )

    observed_triples = [
        (entry.get("id"), entry.get("topic_en"), entry.get("topic_pt")) for entry in topics
    ]
    if tuple(observed_triples) != EXPECTED_PILOT_TOPICS:
        raise ValueError(
            f"FAIL_CLOSED: IDs/tópicos piloto divergentes do contrato: obtido={observed_triples!r}"
        )

    for entry in topics:
        entry_id = entry["id"]
        topic_en = entry["topic_en"]
        if f"### {entry_id}" not in document_text:
            raise ValueError(
                f"FAIL_CLOSED: seção Markdown obrigatória ausente para {entry_id} ({topic_en})"
            )
        for field in REQUIRED_TOPIC_FIELDS:
            if field not in entry:
                raise ValueError(f"FAIL_CLOSED: campo obrigatório ausente em {entry_id}: {field}")
            value = entry[field]
            if isinstance(value, str):
                if not value.strip():
                    raise ValueError(f"FAIL_CLOSED: campo {field} vazio em {entry_id}")
            elif isinstance(value, list):
                if not value or any(
                    not isinstance(item, str) or not item.strip() for item in value
                ):
                    raise ValueError(f"FAIL_CLOSED: lista {field} vazia ou inválida em {entry_id}")
            else:
                raise ValueError(f"FAIL_CLOSED: tipo inválido para {field} em {entry_id}")

        sources = entry["primary_sources"]
        if len(sources) < 2:
            raise ValueError(
                f"FAIL_CLOSED: {entry_id} deve listar ao menos 2 fontes científicas primárias"
            )
        for src in sources:
            if PRIMARY_SOURCE_YEAR_RE.search(src) is None:
                raise ValueError(
                    f"FAIL_CLOSED: fonte primária sem ano verificável em {entry_id}: {src!r}"
                )

        if valid_invariant_ids is not None:
            unknown_invs = [i for i in entry["hcadg_invariants"] if i not in valid_invariant_ids]
            if unknown_invs:
                raise ValueError(
                    f"FAIL_CLOSED: invariantes HCADG desconhecidos em {entry_id}: {unknown_invs}"
                )

        if valid_domain_ids is not None:
            unknown_domains = [d for d in entry["hcadg_domain_ids"] if d not in valid_domain_ids]
            if unknown_domains:
                raise ValueError(
                    f"FAIL_CLOSED: domínios HCADG desconhecidos em {entry_id}: {unknown_domains}"
                )

    return registry


def _replace_registry_json(document_text: str, new_registry: dict[str, Any]) -> str:
    prefix = document_text[: document_text.find(REGISTRY_START)]
    return (
        f"{prefix}{REGISTRY_START}\n```json\n"
        + json.dumps(new_registry, ensure_ascii=False, indent=2)
        + f"\n```\n{REGISTRY_END}\n"
    )


class TestSocialCommunicationRepertoire(unittest.TestCase):
    """Testes consumidores fail-closed para o lote piloto de 6 tópicos (SCB-01..SCB-06)."""

    def setUp(self) -> None:
        self.domain_reg = json.loads(DOMAIN_REG_PATH.read_text(encoding="utf-8"))
        self.inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
        self.valid_domains = {d["domain_id"] for d in self.domain_reg["domains"]}
        self.valid_invariants = {inv["invariant_id"] for inv in self.inv_reg["invariants"]}

    def test_social_communication_pilot_six_topics_fail_closed(self) -> None:
        self.assertTrue(
            SOCIAL_COMMUNICATION_REPERTOIRE_PATH.is_file(),
            f"repertório piloto ausente: {SOCIAL_COMMUNICATION_REPERTOIRE_PATH}",
        )
        document_text = SOCIAL_COMMUNICATION_REPERTOIRE_PATH.read_text(encoding="utf-8")

        registry = validate_social_communication_repertoire(
            document_text,
            repo_root=REPO_ROOT,
            valid_domain_ids=self.valid_domains,
            valid_invariant_ids=self.valid_invariants,
        )
        self.assertEqual(registry["coverage"]["pilot_topic_count"], 6)
        self.assertEqual(registry["coverage"]["covered_after_pilot_count"], 8)
        self.assertEqual(registry["coverage"]["total_repertoire_topics"], 15)
        self.assertEqual(registry["coverage"]["coverage_after_pilot_pct"], 53.3)
        self.assertEqual(len(registry["topics"]), 6)
        self.assertEqual(len(registry["deferred_topics"]), 7)

        # Negativo 1: remoção de invariante anti-antropomórfico deve falhar
        with self.assertRaises(ValueError):
            validate_social_communication_repertoire(
                document_text.replace("HCADG-I12", "REMOVED-INV"),
                repo_root=REPO_ROOT,
                valid_domain_ids=self.valid_domains,
                valid_invariant_ids=self.valid_invariants,
            )

        # Negativo 2: quebra de referência operacional deve falhar
        with self.assertRaises(ValueError):
            validate_social_communication_repertoire(
                document_text.replace("docs/E01-OPERATOR-INTAKE.md", "docs/INEXISTENTE.md"),
                repo_root=REPO_ROOT,
                valid_domain_ids=self.valid_domains,
                valid_invariant_ids=self.valid_invariants,
            )

        # Negativo 3: linguagem antropomórfica proibida deve falhar
        with self.assertRaises(ValueError):
            validate_social_communication_repertoire(
                document_text + "\nNota inválida: o modelo algorítmico sente medo real.\n",
                repo_root=REPO_ROOT,
                valid_domain_ids=self.valid_domains,
                valid_invariant_ids=self.valid_invariants,
            )

        # Negativo 4: termo pt-PT proibido deve falhar
        with self.assertRaises(ValueError):
            validate_social_communication_repertoire(
                document_text + "\nNota inválida com termo " + "fich" + "eiro.\n",
                repo_root=REPO_ROOT,
                valid_domain_ids=self.valid_domains,
                valid_invariant_ids=self.valid_invariants,
            )

        # Negativo 5: remoção de um dos 6 tópicos piloto deve falhar
        truncated_registry = json.loads(json.dumps(registry))
        truncated_registry["topics"] = truncated_registry["topics"][:-1]
        with self.assertRaises(ValueError):
            validate_social_communication_repertoire(
                _replace_registry_json(document_text, truncated_registry),
                repo_root=REPO_ROOT,
                valid_domain_ids=self.valid_domains,
                valid_invariant_ids=self.valid_invariants,
            )

        # Negativo 6: elevação indevida de autoridade normativa deve falhar
        authoritative_registry = json.loads(json.dumps(registry))
        authoritative_registry["authority"] = True
        with self.assertRaises(ValueError):
            validate_social_communication_repertoire(
                _replace_registry_json(document_text, authoritative_registry),
                repo_root=REPO_ROOT,
                valid_domain_ids=self.valid_domains,
                valid_invariant_ids=self.valid_invariants,
            )

        # Negativo 7: omissão de tópico diferido deve falhar
        incomplete_deferred = json.loads(json.dumps(registry))
        incomplete_deferred["deferred_topics"] = incomplete_deferred["deferred_topics"][:-1]
        with self.assertRaises(ValueError):
            validate_social_communication_repertoire(
                _replace_registry_json(document_text, incomplete_deferred),
                repo_root=REPO_ROOT,
                valid_domain_ids=self.valid_domains,
                valid_invariant_ids=self.valid_invariants,
            )


def test_social_communication_pilot_six_topics_fail_closed() -> None:
    """Ponto de entrada pytest correspondente ao node ID canônico do guardrail #1."""
    case = TestSocialCommunicationRepertoire(
        "test_social_communication_pilot_six_topics_fail_closed"
    )
    case.setUp()
    case.test_social_communication_pilot_six_topics_fail_closed()


if __name__ == "__main__":
    unittest.main()

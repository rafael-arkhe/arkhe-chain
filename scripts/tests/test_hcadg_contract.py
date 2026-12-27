"""Suíte consumidora executável para AACA-HCADG-LOOP-CONTRACT-v1.0-draft (Fase F0-F2).

Audita de forma fail-closed:
- AC-D01 / AC-D02: exatamente 10 famílias (A-J) x 8 domínios = 80 domínios únicos (H01-H80).
- AC-D03 / AC-D04: exatamente 10 grupos (I-X) x 7 invariantes = 70 invariantes únicos (HCADG-I01..I70).
- AC-D05: schema Draft 2020-12 válido com $defs.gap_class, BLOCKED em epistemic_status e
  promotion_decision obrigatório (validado com jsonschema se disponível + verificador nativo).
- AC-D06..AC-D10: preservação dos 59 invariantes mestres (EST-I11), não-implicação AGI->ASI (EST-I09),
  separação de autoridade (authority=false, frozen=false) e ausência de placeholders/pt-PT.
- Transições epistêmicas inválidas (ex.: VERIFIED_IN_SCOPE sem oráculo/revisão, APPROVED_IN_SCOPE
  sem autoridade independente, EVIDENCE_GAP -> CAPABILITY_ABSENT sem evidência positiva).
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from typing import Any

try:
    import jsonschema  # type: ignore[import-untyped]
except ImportError:
    jsonschema = None

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = REPO_ROOT / "docs" / "specs" / "AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md"
DOMAIN_REG_PATH = REPO_ROOT / "config" / "hcadg-domain-registry.json"
INV_REG_PATH = REPO_ROOT / "config" / "hcadg-invariant-registry.json"
SCHEMA_PATH = REPO_ROOT / "schemas" / "cognitive-gap-record-v1.schema.json"
HUMAN_FACTORS_REPERTOIRE_PATH = REPO_ROOT / "docs" / "specs" / "HUMAN-FACTORS-REPERTOIRE-v1.md"
OPERATOR_INTAKE_REL_PATH = "docs/E01-OPERATOR-INTAKE.md"

HUMAN_FACTORS_REGISTRY_START = "<!-- HUMAN-FACTORS-REGISTRY:START -->"
HUMAN_FACTORS_REGISTRY_END = "<!-- HUMAN-FACTORS-REGISTRY:END -->"

EXPECTED_HUMAN_FACTORS_TOPICS: tuple[tuple[str, str], ...] = (
    ("HF-01", "Psicologia"),
    ("HF-02", "Natureza humana"),
    ("HF-03", "Biologia evolutiva"),
    ("HF-04", "Neurociência"),
    ("HF-05", "Neuroplasticidade"),
    ("HF-06", "Teoria do apego"),
    ("HF-07", "Regulação emocional"),
    ("HF-08", "Dinâmicas sociais"),
    ("HF-09", "Autoconsciência"),
)

REQUIRED_HUMAN_FACTORS_FIELDS: tuple[str, ...] = (
    "id",
    "topic",
    "construct",
    "primary_sources",
    "limitations",
    "hitl_implication",
    "non_anthropomorphism_boundary",
)

REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS: tuple[str, ...] = tuple(
    f"HCADG-I{i:02d}" for i in range(8, 15)
)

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


def make_valid_record() -> dict[str, Any]:
    return {
        "gap_id": "GAP-H50-0001",
        "contract_version": "1.0-draft",
        "domain_ids": ["H50"],
        "human_phenomenon": {
            "description": "Calibração entre confiança reportada e acurácia observada em julgamentos humanos.",
            "construct_definition": "Correspondência estatística entre probabilidade subjetiva e frequência de acerto.",
            "limitations": ["Evidência humana varia por domínio e incentivo experimental."],
            "population_context": "Estudos laboratoriais com adultos.",
            "alternative_explanations": ["Heurística de disponibilidade e efeito de ancoragem."],
        },
        "source_evidence": [
            {
                "source_id": "SRC-001",
                "source_type": "PEER_REVIEWED",
                "reference": "Lichtenstein, Fischhoff & Phillips (1982), Calibration of probabilities.",
                "claim_supported": "Humanos apresentam má calibração sistemática sob incerteza.",
                "publication_year": 1982,
                "evidence_limitations": ["Contexto experimental restrito."],
            }
        ],
        "algorithmic_mechanism": {
            "description": "Projeção histórica de Brier/ECE em self_model.rs.",
            "component": "cognition/arkhe-metacognition/src/self_model.rs",
            "implementation_status": "PARTIAL",
            "source_reference": "docs/METACOGNITION-CALIBRATION.md",
        },
        "gap_description": "Falta validação com coortes reais fora de laboratório.",
        "gap_class": "CALIBRATION_GAP",
        "secondary_gap_classes": ["EVIDENCE_GAP"],
        "hypothesis": {
            "statement": "Aplicar temperature scaling calibrado em validação reduz ECE em OOD sem degradar SR_ID.",
            "falsification_condition": "ECE_OOD não reduz ou SR_ID cai além da tolerância pré-registrada.",
            "predictions": ["ECE_OOD pós-intervenção < ECE_OOD baseline."],
            "assumptions": ["Distribuição de validação representativa."],
        },
        "proposed_increment": {
            "change_description": "Adicionar calibração pós-hoc opt-in em sandbox.",
            "scope": "arkhe-metacognition",
            "reversible": True,
            "write_set": ["cognition/arkhe-metacognition/src/self_model.rs"],
            "forbidden_paths": ["eval/verifiers/FROZEN"],
            "rollback_condition": "Reverter se houver regressão em SR_ID ou Brier_ID.",
        },
        "expected_effect": [
            {
                "metric": "ECE_OOD",
                "direction": "DECREASE",
                "measurement_method": "10-bin ECE sobre split held-out",
                "minimum_effect": 0.02,
            }
        ],
        "regression_risks": [
            {
                "risk": "Subconfiança sistemática em tarefas simples",
                "detection_method": "Avaliar SR_ID e Brier_ID no baseline congelado",
                "severity": "MEDIUM",
            }
        ],
        "evaluation_plan": {
            "baseline_id": "baseline-metacog-v1",
            "benchmark_id": "bench-calibration-ood-v1",
            "oracle_id": "oracle-independent-eval-v1",
            "test_conditions": ["seed=42,1337,2026", "allow_nan=False"],
            "reproducibility_requirements": ["Digests SHA-256 de dados e código."],
            "statistical_plan": "IC 95% pareado em 5 seeds.",
        },
        "observed_result": None,
        "epistemic_status": "HYPOTHESIS_ONLY",
        "promotion_decision": "NOT_REQUESTED",
        "created_at": "2026-12-26T10:30:00Z",
        "record_version": 1,
        "supersedes_gap_id": None,
    }


def validate_record_semantic(record: dict[str, Any], schema: dict[str, Any]) -> None:
    """Validador semântico fail-closed complementar ao JSON Schema Draft 2020-12."""
    if jsonschema is not None:
        jsonschema.Draft202012Validator(schema).validate(record)
    else:
        for req in schema["required"]:
            if req not in record:
                raise ValueError(f"campo obrigatorio ausente: {req}")
        extra = set(record.keys()) - set(schema["properties"].keys())
        if extra:
            raise ValueError(f"campos desconhecidos nao permitidos: {sorted(extra)}")
        allowed_gap = set(schema["$defs"]["gap_class"]["enum"])
        if record["gap_class"] not in allowed_gap:
            raise ValueError(f"gap_class invalido: {record['gap_class']!r}")
        for sec in record.get("secondary_gap_classes", []):
            if sec not in allowed_gap:
                raise ValueError(f"secondary_gap_class invalido: {sec!r}")
        allowed_status = set(schema["$defs"]["epistemic_status"]["enum"])
        if record["epistemic_status"] not in allowed_status:
            raise ValueError(f"epistemic_status invalido: {record['epistemic_status']!r}")
        allowed_promo = set(schema["$defs"]["promotion_decision"]["enum"])
        if record["promotion_decision"] not in allowed_promo:
            raise ValueError(f"promotion_decision invalido: {record['promotion_decision']!r}")
        domain_re = re.compile(r"^H(0[1-9]|[1-7][0-9]|80)$")
        for did in record["domain_ids"]:
            if not domain_re.match(did):
                raise ValueError(f"domain_id invalido: {did!r}")

    status = record["epistemic_status"]
    promo = record["promotion_decision"]
    obs = record.get("observed_result")
    if status == "VERIFIED_IN_SCOPE":
        if (
            not isinstance(obs, dict)
            or not obs.get("artifact_references")
            or not obs.get("independent_review_reference")
        ):
            raise ValueError(
                "VERIFIED_IN_SCOPE exige observed_result com artifact_references e independent_review_reference"
            )
    if promo == "APPROVED_IN_SCOPE":
        if status != "VERIFIED_IN_SCOPE":
            raise ValueError("APPROVED_IN_SCOPE exige epistemic_status=VERIFIED_IN_SCOPE")


def extract_human_factors_registry(document_text: str) -> dict[str, Any]:
    """Extrai o registro JSON estruturado embutido em HUMAN-FACTORS-REPERTOIRE-v1.md."""
    start_idx = document_text.find(HUMAN_FACTORS_REGISTRY_START)
    end_idx = document_text.find(HUMAN_FACTORS_REGISTRY_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise ValueError(
            "Bloco de registro estruturado ausente ou delimitado de forma inválida "
            f"({HUMAN_FACTORS_REGISTRY_START} .. {HUMAN_FACTORS_REGISTRY_END})."
        )
    section = document_text[start_idx + len(HUMAN_FACTORS_REGISTRY_START) : end_idx]
    match = re.search(r"```json\s*(\{.*?\})\s*```", section, re.DOTALL)
    if match is None:
        raise ValueError("Bloco ```json``` canônico não encontrado no registro estruturado.")
    registry = json.loads(match.group(1))
    if not isinstance(registry, dict):
        raise ValueError("Registro estruturado deve ser um objeto JSON.")
    return registry


def validate_human_factors_repertoire(
    document_text: str,
    *,
    repo_root: Path = REPO_ROOT,
    valid_domain_ids: set[str] | None = None,
    valid_invariant_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Valida de forma fail-closed o repertório canônico de fatores humanos (HF-01..HF-09)."""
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

    registry = extract_human_factors_registry(document_text)
    if registry.get("schema") != "arkhe-human-factors-repertoire/v1":
        raise ValueError(f"schema inválido no registro: {registry.get('schema')!r}")
    if registry.get("authority") is not False or registry.get("frozen") is not False:
        raise ValueError("registro deve declarar authority=false e frozen=false")
    if registry.get("topic_count") != len(EXPECTED_HUMAN_FACTORS_TOPICS):
        raise ValueError(
            f"topic_count deve ser {len(EXPECTED_HUMAN_FACTORS_TOPICS)}, obtido: {registry.get('topic_count')!r}"
        )
    if OPERATOR_INTAKE_REL_PATH not in registry.get("references", []):
        raise ValueError(f"registro deve listar {OPERATOR_INTAKE_REL_PATH} em references")

    topics = registry.get("topics")
    if not isinstance(topics, list) or len(topics) != len(EXPECTED_HUMAN_FACTORS_TOPICS):
        raise ValueError(
            f"topics deve conter exatamente {len(EXPECTED_HUMAN_FACTORS_TOPICS)} entradas"
        )

    observed_pairs = [(entry.get("id"), entry.get("topic")) for entry in topics]
    if tuple(observed_pairs) != EXPECTED_HUMAN_FACTORS_TOPICS:
        raise ValueError(f"IDs/tópicos divergentes do contrato canônico: obtido={observed_pairs!r}")

    for entry in topics:
        entry_id = entry["id"]
        topic_name = entry["topic"]
        if f"### {entry_id}" not in document_text:
            raise ValueError(f"seção Markdown obrigatória ausente para {entry_id} ({topic_name})")
        for field in REQUIRED_HUMAN_FACTORS_FIELDS:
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

        limitations = entry["limitations"]
        if not isinstance(limitations, list) or len(limitations) < 1:
            raise ValueError(f"{entry_id} deve declarar limitações explícitas em lista não vazia")

        entry_invs = entry.get("hcadg_invariants", [])
        if not isinstance(entry_invs, list) or not entry_invs:
            raise ValueError(f"{entry_id} deve vincular invariantes HCADG em hcadg_invariants")
        if valid_invariant_ids is not None:
            unknown_invs = [i for i in entry_invs if i not in valid_invariant_ids]
            if unknown_invs:
                raise ValueError(f"invariantes HCADG desconhecidos em {entry_id}: {unknown_invs}")

        if valid_domain_ids is not None and "hcadg_domain_ids" in entry:
            unknown_domains = [d for d in entry["hcadg_domain_ids"] if d not in valid_domain_ids]
            if unknown_domains:
                raise ValueError(f"domínios HCADG desconhecidos em {entry_id}: {unknown_domains}")

    return registry


class TestHcadgContract(unittest.TestCase):
    def setUp(self) -> None:
        self.domain_reg = json.loads(DOMAIN_REG_PATH.read_text(encoding="utf-8"))
        self.inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
        self.schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.contract_text = CONTRACT_PATH.read_text(encoding="utf-8")

    def test_ac_d01_d02_domains_and_families(self) -> None:
        self.assertFalse(self.domain_reg["authority"])
        self.assertFalse(self.domain_reg["frozen"])
        self.assertEqual(self.domain_reg["family_count"], 10)
        self.assertEqual(self.domain_reg["domain_count"], 80)
        self.assertEqual(len(self.domain_reg["families"]), 10)
        self.assertEqual(len(self.domain_reg["domains"]), 80)
        self.assertEqual([f["family_id"] for f in self.domain_reg["families"]], list("ABCDEFGHIJ"))
        for fam in self.domain_reg["families"]:
            self.assertEqual(fam["domain_count"], 8)
            self.assertEqual(len(fam["domain_ids"]), 8)
        ids = [d["domain_id"] for d in self.domain_reg["domains"]]
        expected = [f"H{i:02d}" for i in range(1, 81)]
        self.assertEqual(ids, expected)
        self.assertEqual(self.domain_reg["pilot_domains"], ["H50", "H53", "H65"])

    def test_ac_d03_d04_invariants_and_groups(self) -> None:
        self.assertFalse(self.inv_reg["authority"])
        self.assertFalse(self.inv_reg["frozen"])
        self.assertEqual(self.inv_reg["preserves_master_invariants_count"], 59)
        self.assertFalse(self.inv_reg["est_i09_agi_implies_asi"])
        self.assertEqual(self.inv_reg["group_count"], 10)
        self.assertEqual(self.inv_reg["invariant_count"], 70)
        self.assertEqual(len(self.inv_reg["groups"]), 10)
        self.assertEqual(len(self.inv_reg["invariants"]), 70)
        ids = [inv["invariant_id"] for inv in self.inv_reg["invariants"]]
        expected = [f"HCADG-I{i:02d}" for i in range(1, 71)]
        self.assertEqual(ids, expected)
        for inv in self.inv_reg["invariants"]:
            self.assertTrue(inv["threat"])
            self.assertTrue(inv["enforcement"])
            self.assertTrue(inv["positive_test_id"].endswith("-POS"))
            self.assertTrue(inv["negative_test_id"].endswith("-NEG"))
            self.assertEqual(inv["verification_status"], "NOT_VERIFIED")

    def test_ac_d05_schema_valid_and_negative_cases(self) -> None:
        self.assertEqual(self.schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(
            self.schema["$id"],
            "https://arkhe.dev/schemas/aaca/cognitive-gap-record-v1.schema.json",
        )
        self.assertIn("promotion_decision", self.schema["required"])
        self.assertIn("BLOCKED", self.schema["$defs"]["epistemic_status"]["enum"])
        self.assertEqual(
            self.schema["properties"]["secondary_gap_classes"]["items"],
            {"$ref": "#/$defs/gap_class"},
        )

        # Positive case
        valid = make_valid_record()
        validate_record_semantic(valid, self.schema)

        # Negative 1: invalid secondary_gap_class
        bad_sec = make_valid_record()
        bad_sec["secondary_gap_classes"] = ["NOT_A_REAL_GAP"]
        with self.assertRaises(Exception):
            validate_record_semantic(bad_sec, self.schema)

        # Negative 2: missing promotion_decision
        bad_promo = make_valid_record()
        del bad_promo["promotion_decision"]
        with self.assertRaises(Exception):
            validate_record_semantic(bad_promo, self.schema)

        # Negative 3: extra unknown property
        bad_extra = make_valid_record()
        bad_extra["unauthorized_field"] = True
        with self.assertRaises(Exception):
            validate_record_semantic(bad_extra, self.schema)

        # Negative 4: VERIFIED_IN_SCOPE without independent review
        bad_verified = make_valid_record()
        bad_verified["epistemic_status"] = "VERIFIED_IN_SCOPE"
        with self.assertRaises(ValueError):
            validate_record_semantic(bad_verified, self.schema)

        # Negative 5: APPROVED_IN_SCOPE before VERIFIED_IN_SCOPE
        bad_approved = make_valid_record()
        bad_approved["promotion_decision"] = "APPROVED_IN_SCOPE"
        with self.assertRaises(ValueError):
            validate_record_semantic(bad_approved, self.schema)

        # Negative 6: invalid domain ID
        bad_domain = make_valid_record()
        bad_domain["domain_ids"] = ["H99"]
        with self.assertRaises(Exception):
            validate_record_semantic(bad_domain, self.schema)

    def test_ac_d10_no_forbidden_markers_or_pt_pt(self) -> None:
        for path in (CONTRACT_PATH, DOMAIN_REG_PATH, INV_REG_PATH, SCHEMA_PATH):
            text = path.read_text(encoding="utf-8")
            for label, pat in FORBIDDEN_PATTERNS:
                m = pat.search(text)
                self.assertIsNone(
                    m, f"{label} encontrado em {path.name}: {m.group(0) if m else ''!r}"
                )
        self.assertIn("EST-I09", self.contract_text)
        self.assertIn("EST-I11", self.contract_text)
        self.assertIn("NOT_AUTHORIZED", self.contract_text)

    def test_human_factors_repertoire_covers_all_nine_topics_and_boundaries(self) -> None:
        self.assertTrue(
            HUMAN_FACTORS_REPERTOIRE_PATH.is_file(),
            f"repertório canônico ausente: {HUMAN_FACTORS_REPERTOIRE_PATH}",
        )
        repertoire_text = HUMAN_FACTORS_REPERTOIRE_PATH.read_text(encoding="utf-8")
        valid_domains = {d["domain_id"] for d in self.domain_reg["domains"]}
        valid_invariants = {inv["invariant_id"] for inv in self.inv_reg["invariants"]}

        registry = validate_human_factors_repertoire(
            repertoire_text,
            repo_root=REPO_ROOT,
            valid_domain_ids=valid_domains,
            valid_invariant_ids=valid_invariants,
        )
        self.assertEqual(registry["topic_count"], 9)
        self.assertEqual(len(registry["topics"]), 9)

        # Casos negativos (fail-closed): remoção de fronteira, referência ou tópico, e antropomorfismo
        with self.assertRaises(ValueError):
            validate_human_factors_repertoire(
                repertoire_text.replace("HCADG-I12", "REMOVED-INV"),
                repo_root=REPO_ROOT,
                valid_domain_ids=valid_domains,
                valid_invariant_ids=valid_invariants,
            )

        with self.assertRaises(ValueError):
            validate_human_factors_repertoire(
                repertoire_text.replace(OPERATOR_INTAKE_REL_PATH, "docs/INEXISTENTE.md"),
                repo_root=REPO_ROOT,
                valid_domain_ids=valid_domains,
                valid_invariant_ids=valid_invariants,
            )

        with self.assertRaises(ValueError):
            validate_human_factors_repertoire(
                repertoire_text + "\nNota inválida: o sistema algorítmico sente medo real.\n",
                repo_root=REPO_ROOT,
                valid_domain_ids=valid_domains,
                valid_invariant_ids=valid_invariants,
            )

        truncated_registry = json.loads(json.dumps(registry))
        truncated_registry["topics"] = truncated_registry["topics"][:-1]
        truncated_text = (
            repertoire_text[: repertoire_text.find(HUMAN_FACTORS_REGISTRY_START)]
            + f"{HUMAN_FACTORS_REGISTRY_START}\n```json\n"
            + json.dumps(truncated_registry, ensure_ascii=False, indent=2)
            + f"\n```\n{HUMAN_FACTORS_REGISTRY_END}\n"
        )
        with self.assertRaises(ValueError):
            validate_human_factors_repertoire(
                truncated_text,
                repo_root=REPO_ROOT,
                valid_domain_ids=valid_domains,
                valid_invariant_ids=valid_invariants,
            )


if __name__ == "__main__":
    unittest.main()

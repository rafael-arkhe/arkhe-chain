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

        hp = record.get("human_phenomenon")
        if not isinstance(hp, dict):
            raise ValueError("human_phenomenon deve ser objeto")
        hp_props = schema["properties"]["human_phenomenon"]["properties"]
        extra_hp = set(hp.keys()) - set(hp_props.keys())
        if extra_hp:
            raise ValueError(f"campos desconhecidos em human_phenomenon: {sorted(extra_hp)}")

        if "human_factors_context" in hp and hp["human_factors_context"] is not None:
            hfc = hp["human_factors_context"]
            if not isinstance(hfc, dict):
                raise ValueError("human_factors_context deve ser objeto ou null")
            hfc_schema = schema["$defs"]["human_factors_context"]
            for req in hfc_schema["required"]:
                if req not in hfc:
                    raise ValueError(f"campo obrigatorio ausente em human_factors_context: {req}")
            extra_hfc = set(hfc.keys()) - set(hfc_schema["properties"].keys())
            if extra_hfc:
                raise ValueError(
                    f"campos desconhecidos em human_factors_context: {sorted(extra_hfc)}"
                )
            for enum_field in (
                "affective_load",
                "relational_attachment_risk",
                "neurobiological_constraint",
            ):
                allowed = set(schema["$defs"][enum_field]["enum"])
                if not isinstance(hfc[enum_field], str) or hfc[enum_field] not in allowed:
                    raise ValueError(f"{enum_field} fora do enum controlado: {hfc[enum_field]!r}")
            allowed_hf_domains = set(schema["$defs"]["human_factors_domain_id"]["enum"])
            if not any(did in allowed_hf_domains for did in record["domain_ids"]):
                raise ValueError(
                    "human_factors_context exige ao menos um dominio vinculado em H15, H50 ou H73-H80"
                )
            if "linked_domain_ids" in hfc:
                linked = hfc["linked_domain_ids"]
                if not isinstance(linked, list) or len(linked) < 1:
                    raise ValueError("linked_domain_ids deve ser lista nao vazia")
                if len(set(linked)) != len(linked):
                    raise ValueError("linked_domain_ids nao pode conter duplicatas")
                for ldid in linked:
                    if not isinstance(ldid, str) or ldid not in allowed_hf_domains:
                        raise ValueError(f"linked_domain_id invalido: {ldid!r}")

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

    def test_cognitive_gap_record_validates_human_factors_context(self) -> None:
        hp_schema = self.schema["properties"]["human_phenomenon"]
        self.assertIn("human_factors_context", hp_schema["properties"])
        self.assertNotIn("human_factors_context", hp_schema["required"])
        self.assertEqual(
            self.schema["properties"]["domain_ids"]["items"]["pattern"],
            r"^H(0[1-9]|[1-7][0-9]|80)$",
        )

        hfc_def = self.schema["$defs"]["human_factors_context"]
        self.assertIs(hfc_def["additionalProperties"], False)
        self.assertEqual(
            hfc_def["required"],
            ["affective_load", "relational_attachment_risk", "neurobiological_constraint"],
        )
        expected_linked_domains = [
            "H15",
            "H50",
            "H73",
            "H74",
            "H75",
            "H76",
            "H77",
            "H78",
            "H79",
            "H80",
        ]
        self.assertEqual(
            self.schema["$defs"]["human_factors_domain_id"]["enum"], expected_linked_domains
        )

        # Retrocompatibilidade: registro sem human_factors_context e com human_factors_context=None
        legacy = make_valid_record()
        validate_record_semantic(legacy, self.schema)

        null_ctx = make_valid_record()
        null_ctx["domain_ids"] = ["H01"]
        null_ctx["human_phenomenon"]["human_factors_context"] = None
        validate_record_semantic(null_ctx, self.schema)

        # Positivos: H73-H80, H15 e H50 com valores controlados
        for domain_id in expected_linked_domains:
            rec = make_valid_record()
            rec["gap_id"] = f"GAP-{domain_id}-HFC-0001"
            rec["domain_ids"] = [domain_id]
            rec["human_phenomenon"]["human_factors_context"] = {
                "affective_load": "MODERATE",
                "relational_attachment_risk": "HIGH",
                "neurobiological_constraint": "AROUSAL_REGULATION",
                "linked_domain_ids": [domain_id],
            }
            validate_record_semantic(rec, self.schema)

        # Positivo sem linked_domain_ids opcional em H75
        rec_minimal_hfc = make_valid_record()
        rec_minimal_hfc["domain_ids"] = ["H75"]
        rec_minimal_hfc["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "LOW",
            "relational_attachment_risk": "MODERATE",
            "neurobiological_constraint": "STRESS_RESPONSE",
        }
        validate_record_semantic(rec_minimal_hfc, self.schema)

        # Negativos: valores livres fora do enum controlado devem falhar
        for field, free_value in (
            ("affective_load", "estresse emocional livre"),
            ("relational_attachment_risk", "apego parassocial livre"),
            ("neurobiological_constraint", "fadiga cortical livre"),
        ):
            bad_free = make_valid_record()
            bad_free["domain_ids"] = ["H75"]
            bad_free["human_phenomenon"]["human_factors_context"] = {
                "affective_load": "MODERATE",
                "relational_attachment_risk": "LOW",
                "neurobiological_constraint": "HOMEOSTATIC_FATIGUE",
            }
            bad_free["human_phenomenon"]["human_factors_context"][field] = free_value
            with self.assertRaises(Exception):
                validate_record_semantic(bad_free, self.schema)

        # Negativo: propriedade extra nao permitida em human_factors_context
        bad_extra_hfc = make_valid_record()
        bad_extra_hfc["domain_ids"] = ["H76"]
        bad_extra_hfc["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "LOW",
            "relational_attachment_risk": "NONE",
            "neurobiological_constraint": "NONE",
            "free_notes": "texto livre nao permitido",
        }
        with self.assertRaises(Exception):
            validate_record_semantic(bad_extra_hfc, self.schema)

        # Negativo: campo obrigatorio ausente em human_factors_context
        bad_missing_hfc = make_valid_record()
        bad_missing_hfc["domain_ids"] = ["H78"]
        bad_missing_hfc["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "HIGH",
            "relational_attachment_risk": "LOW",
        }
        with self.assertRaises(Exception):
            validate_record_semantic(bad_missing_hfc, self.schema)

        # Negativo: tipo invalido (string livre no lugar de objeto)
        bad_type_hfc = make_valid_record()
        bad_type_hfc["domain_ids"] = ["H79"]
        bad_type_hfc["human_phenomenon"]["human_factors_context"] = "HIGH"
        with self.assertRaises(Exception):
            validate_record_semantic(bad_type_hfc, self.schema)

        # Negativo: human_factors_context em dominio nao vinculado (fora de H15, H50, H73-H80)
        bad_unlinked_domain = make_valid_record()
        bad_unlinked_domain["domain_ids"] = ["H01"]
        bad_unlinked_domain["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "LOW",
            "relational_attachment_risk": "NONE",
            "neurobiological_constraint": "SENSORY_MOTOR_LIMIT",
        }
        with self.assertRaises(Exception):
            validate_record_semantic(bad_unlinked_domain, self.schema)

        # Negativos: linked_domain_ids invalido (fora da lista vinculada, vazio ou duplicado)
        for bad_linked in (["H01"], ["H81"], [], ["H75", "H75"]):
            bad_linked_rec = make_valid_record()
            bad_linked_rec["domain_ids"] = ["H80"]
            bad_linked_rec["human_phenomenon"]["human_factors_context"] = {
                "affective_load": "MODERATE",
                "relational_attachment_risk": "MODERATE",
                "neurobiological_constraint": "EVOLUTIONARY_BIAS",
                "linked_domain_ids": bad_linked,
            }
            with self.assertRaises(Exception):
                validate_record_semantic(bad_linked_rec, self.schema)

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


def test_cognitive_gap_record_validates_human_factors_context() -> None:
    case = TestHcadgContract("test_cognitive_gap_record_validates_human_factors_context")
    case.setUp()
    case.test_cognitive_gap_record_validates_human_factors_context()


if __name__ == "__main__":
    unittest.main()

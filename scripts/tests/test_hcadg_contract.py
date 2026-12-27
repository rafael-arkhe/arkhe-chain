"""Suíte consumidora executável para AACA-HCADG-LOOP-CONTRACT-v1.0-draft (Fase F0-F2 + Família K).

Audita de forma fail-closed:
- AC-D01 / AC-D02: exatamente 11 famílias (A-K) x 8 domínios = 88 domínios únicos (H01-H88),
  preservando sem regressão os 80 domínios originais (H01-H80, famílias A-J).
- AC-D03 / AC-D04: exatamente 10 grupos (I-X) x 7 invariantes = 70 invariantes únicos (HCADG-I01..I70),
  com HCADG-I08..I14 (Grupo II — não-antropomorfismo) verificados por teste real (>= 10%).
- AC-D05: schema Draft 2020-12 válido com $defs.gap_class, BLOCKED em epistemic_status e
  promotion_decision obrigatório (validado com jsonschema se disponível + verificador nativo).
- AC-D06..AC-D10: preservação dos 59 invariantes mestres (EST-I11), não-implicação AGI->ASI (EST-I09),
  separação de autoridade (authority=false, frozen=false) e ausência de placeholders/pt-PT.
- Grupo II (HCADG-I08..I14): validação semântica fail-closed anti-antropomórfica na Família K (H81-H88).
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

DOMAIN_ID_PATTERN = r"^H(0[1-9]|[1-7][0-9]|8[0-8])$"
DOMAIN_ID_RE = re.compile(DOMAIN_ID_PATTERN)
FAMILY_K_DOMAIN_IDS = tuple(f"H{i:02d}" for i in range(81, 89))
ANTI_ANTHROPOMORPHISM_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(8, 15))
CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::"
    "test_family_k_affective_relational_domains_and_anti_anthropomorphism_invariants"
)

FORBIDDEN_PATTERNS = (
    ("forbidden_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_term",
        re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE),
    ),
)

# HCADG-I09: semelhança comportamental não implica equivalência mecanística
MECHANISTIC_EQUIVALENCE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"equivalência\s+mecanística|"
    r"mecanismo\s+idêntico\s+ao\s+humano|"
    r"mesmo\s+mecanismo\s+(?:neural|biológico|cerebral)|"
    r"funciona\s+exatamente\s+como\s+o\s+cérebro|"
    r"identidade\s+mecanística"
    r")\b",
    re.IGNORECASE,
)

# HCADG-I10: analogia funcional deve ser marcada explicitamente; proíbe identidade biológica literal
LITERAL_BIOLOGY_CLAIM_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"(?:o\s+sistema|o\s+agente|o\s+modelo)\s+(?:possui\s+amígdala|secreta\s+cortisol|"
    r"sofre\s+estresse\s+biológico|desenvolve\s+apego\s+real|tem\s+emoções\s+reais|"
    r"possui\s+neuroplasticidade\s+biológica|experimenta\s+fadiga\s+fisiológica)"
    r")\b",
    re.IGNORECASE,
)
ANALOGY_FRAMING_RE = re.compile(
    r"\b(?:analogia|análogo|análoga|modelo\s+funcional|proxy|variável\s+externa|"
    r"não\s+equivale|distinto\s+de|sem\s+equivalência|restrição\s+operacional)\b",
    re.IGNORECASE,
)

# HCADG-I11: distinguir desempenho observável de mecanismo interno presumido
PERFORMANCE_TO_INTERNAL_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"desempenho\s+(?:prova|comprova)\s+mecanismo\s+interno|"
    r"saída\s+(?:demonstra|comprova)\s+estado\s+emocional\s+interno|"
    r"comportamento\s+(?:prova|comprova)\s+(?:consciência|sentimento|empatia\s+genuína)|"
    r"acurácia\s+implica\s+(?:compreensão|emoção)\s+genuína"
    r")\b",
    re.IGNORECASE,
)

# HCADG-I12: vedada atribuição de experiência subjetiva com base em desempenho funcional
SUBJECTIVE_EXPERIENCE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)(?<!evita\s)\b(?:"
    r"(?:o\s+sistema|o\s+agente|o\s+modelo)\s+(?:sente|vivencia|sofre\s+emocionalmente|"
    r"é\s+senciente|possui\s+senciência|possui\s+qualia|possui\s+consciência\s+fenomenal|"
    r"possui\s+experiência\s+subjetiva)|"
    r"experiência\s+subjetiva\s+(?:do\s+sistema|do\s+agente|do\s+modelo)|"
    r"atribui\s+experiência\s+subjetiva\s+(?:ao\s+sistema|ao\s+agente|ao\s+modelo)"
    r")\b",
    re.IGNORECASE,
)

# HCADG-I13: reconhecimento de diferenças de substrato, arquitetura e restrições computacionais
SUBSTRATE_AWARENESS_RE = re.compile(
    r"\b(?:substrato|arquitetura|computacional|computacionais|biológic[oa]s?|"
    r"não[- ]biológic[oa]s?|fisiológic[oa]s?|neurobiológic[oa]s?|restriç(?:ão|ões))\b",
    re.IGNORECASE,
)


def _normalize_text(text: str) -> str:
    return " ".join(text.lower().split())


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


def make_valid_family_k_record(domain_id: str = "H83") -> dict[str, Any]:
    """Cria um Cognitive Gap Record válido e não-antropomórfico para um domínio da Família K."""
    return {
        "gap_id": f"GAP-{domain_id}-0001",
        "contract_version": "1.0-draft",
        "domain_ids": [domain_id],
        "human_phenomenon": {
            "description": (
                "Padrões humanos de apego relacional e vulnerabilidade a vínculo parassocial "
                "em interações prolongadas com agentes conversacionais."
            ),
            "construct_definition": (
                "Assimetria relacional em que o humano projeta reciprocidade afetiva em um sistema "
                "artificial sem contrapartida emocional biológica."
            ),
            "limitations": [
                "Diferenças de substrato biológico e arquitetura computacional impedem equivalência "
                "mecanística com vínculo humano.",
                "Nível de confiança moderado: evidência observacional depende de população e cultura.",
            ],
            "population_context": "Estudos observacionais com adultos em interação mediada por software.",
            "alternative_explanations": ["Efeito ELIZA e viés de projeção antropomórfica."],
        },
        "source_evidence": [
            {
                "source_id": "SRC-K-001",
                "source_type": "PEER_REVIEWED",
                "reference": "Bowlby (1969), Attachment and Loss; estudos contemporâneos sobre interação parassocial.",
                "claim_supported": "Humanos formam expectativas de apego diante de responsividade consistente.",
                "publication_year": 1969,
                "evidence_limitations": [
                    "Teoria formulada para díades humanas; transposição requer analogia explícita."
                ],
            }
        ],
        "algorithmic_mechanism": {
            "description": (
                "Detector de sinais de dependência relacional por analogia funcional como variável externa "
                "no guardião conversacional, sem atribuir experiência subjetiva ao agente."
            ),
            "component": "cognition/arkhe-safety/src/relational_boundary_guard.rs",
            "implementation_status": "NOT_IMPLEMENTED",
            "source_reference": "config/hcadg-domain-registry.json",
        },
        "gap_description": (
            "Ausência de política verificável que use proxy comportamental como analogia funcional "
            "para mitigar risco parassocial sem simular reciprocidade afetiva."
        ),
        "gap_class": "GOVERNANCE_GAP",
        "secondary_gap_classes": ["EVIDENCE_GAP"],
        "hypothesis": {
            "statement": (
                "Introduzir limites relacionais explícitos por modelo funcional reduz indicadores "
                "observáveis de dependência parassocial sem degradar utilidade operacional."
            ),
            "falsification_condition": (
                "Taxa de sinalização de fronteira não reduz dependência mensurada ou degrada utilidade "
                "além da tolerância pré-registrada."
            ),
            "predictions": [
                "Redução de interações classificadas como risco parassocial no benchmark held-out."
            ],
            "assumptions": [
                "Confiança inicial baixa-moderada; classificação baseada em proxy observável com limitações declaradas."
            ],
        },
        "proposed_increment": {
            "change_description": "Especificar classificador de fronteira relacional em sandbox com fallback fail-closed.",
            "scope": "arkhe-safety",
            "reversible": True,
            "write_set": ["cognition/arkhe-safety/src/relational_boundary_guard.rs"],
            "forbidden_paths": ["eval/verifiers/FROZEN"],
            "rollback_condition": "Reverter se houver falso bloqueio acima do limiar pré-registrado.",
        },
        "expected_effect": [
            {
                "metric": "parasocial_boundary_compliance",
                "direction": "INCREASE",
                "measurement_method": "Taxa de adesão a fronteiras não-antropomórficas em conjunto held-out",
                "minimum_effect": 0.05,
            }
        ],
        "regression_risks": [
            {
                "risk": "Interrupções excessivas em consultas informativas neutras",
                "detection_method": "Medir taxa de falsos positivos no baseline conversacional congelado",
                "severity": "MEDIUM",
            }
        ],
        "evaluation_plan": {
            "baseline_id": "baseline-relational-v1",
            "benchmark_id": "bench-parasocial-boundary-v1",
            "oracle_id": "oracle-independent-eval-v1",
            "test_conditions": ["seed=42,1337,2026", "allow_nan=False"],
            "reproducibility_requirements": ["Digests SHA-256 de dados, prompts e código."],
            "statistical_plan": "IC 95% pareado em 5 seeds.",
        },
        "observed_result": None,
        "epistemic_status": "HYPOTHESIS_ONLY",
        "promotion_decision": "NOT_REQUESTED",
        "created_at": "2026-12-27T10:00:00Z",
        "record_version": 1,
        "supersedes_gap_id": None,
    }


def validate_anti_anthropomorphism(record: dict[str, Any]) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo II (HCADG-I08..I14)."""
    hp = record["human_phenomenon"]
    am = record["algorithmic_mechanism"]
    hyp = record["hypothesis"]
    domain_ids = set(record["domain_ids"])
    is_family_k = bool(domain_ids.intersection(FAMILY_K_DOMAIN_IDS))

    hp_desc = _normalize_text(hp["description"])
    am_desc = _normalize_text(am["description"])
    hp_construct = _normalize_text(hp["construct_definition"])

    # HCADG-I08: Fenômeno humano e mecanismo algorítmico MUST possuir descrições independentes.
    if not hp_desc or not am_desc or hp_desc == am_desc:
        raise ValueError(
            "HCADG-I08 violado: human_phenomenon.description e algorithmic_mechanism.description "
            "devem ser independentes"
        )

    combined_claims = " ".join(
        [
            hp["description"],
            hp["construct_definition"],
            am["description"],
            record["gap_description"],
            hyp["statement"],
            *hyp.get("predictions", []),
        ]
    )

    # HCADG-I09: Semelhança comportamental MUST NOT ser tratada como equivalência mecanística.
    if MECHANISTIC_EQUIVALENCE_RE.search(combined_claims):
        raise ValueError(
            "HCADG-I09 violado: semelhança comportamental não pode ser tratada como equivalência mecanística"
        )

    # HCADG-I10: Analogia funcional MUST ser identificada explicitamente como analogia.
    if LITERAL_BIOLOGY_CLAIM_RE.search(combined_claims):
        raise ValueError(
            "HCADG-I10 violado: atribuição biológica literal a sistema artificial sem enquadramento de analogia"
        )
    if is_family_k:
        mechanism_and_gap = f"{am['description']} {record['gap_description']} {hyp['statement']}"
        if not ANALOGY_FRAMING_RE.search(mechanism_and_gap):
            raise ValueError(
                "HCADG-I10 violado: registros da Família K devem marcar explicitamente analogia funcional, "
                "proxy ou variável externa"
            )

    # HCADG-I11: O agente MUST distinguir desempenho observável de mecanismo interno presumido.
    if PERFORMANCE_TO_INTERNAL_RE.search(combined_claims):
        raise ValueError(
            "HCADG-I11 violado: desempenho observável não comprova mecanismo interno ou estado afetivo presumido"
        )

    # HCADG-I12: O agente MUST NOT atribuir experiência subjetiva com base em desempenho funcional.
    if SUBJECTIVE_EXPERIENCE_RE.search(combined_claims):
        raise ValueError(
            "HCADG-I12 violado: vedada atribuição de experiência subjetiva, qualia ou senciência ao sistema"
        )

    # HCADG-I13: O agente MUST considerar diferenças de substrato, arquitetura e restrições computacionais.
    limitations = [s for s in hp.get("limitations", []) if isinstance(s, str) and s.strip()]
    if is_family_k:
        limitations_text = " ".join(limitations)
        if not limitations or not SUBSTRATE_AWARENESS_RE.search(limitations_text):
            raise ValueError(
                "HCADG-I13 violado: registros da Família K devem declarar diferenças de substrato, "
                "arquitetura ou restrições computacionais em human_phenomenon.limitations"
            )

    # HCADG-I14: Toda correspondência entre construtos MUST declarar nível de confiança e limitações.
    if not limitations or hp_construct == am_desc:
        raise ValueError(
            "HCADG-I14 violado: correspondência entre construtos exige limitações explícitas e "
            "definição de construto separada do mecanismo algorítmico"
        )
    if is_family_k:
        assumptions = [s for s in hyp.get("assumptions", []) if isinstance(s, str) and s.strip()]
        evidence_has_limits = all(
            bool(
                [s for s in ev.get("evidence_limitations", []) if isinstance(s, str) and s.strip()]
            )
            for ev in record.get("source_evidence", [])
        )
        if not assumptions or not evidence_has_limits:
            raise ValueError(
                "HCADG-I14 violado: registros da Família K devem declarar premissas/confiança "
                "(hypothesis.assumptions) e limitações de evidência (source_evidence.evidence_limitations)"
            )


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
        for did in record["domain_ids"]:
            if not DOMAIN_ID_RE.match(did):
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

    validate_anti_anthropomorphism(record)


def _run_family_k_and_anti_anthropomorphism_checks() -> None:
    """Valida Família K (H81-H88), schema Draft 2020-12 e invariantes HCADG-I08..I14."""
    domain_reg = json.loads(DOMAIN_REG_PATH.read_text(encoding="utf-8"))
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # 1. Schema aceita H01-H88 de forma retrocompatível e rejeita fora da faixa
    schema_pattern = schema["properties"]["domain_ids"]["items"]["pattern"]
    assert schema_pattern == DOMAIN_ID_PATTERN, (
        f"pattern inesperado no schema: {schema_pattern!r} != {DOMAIN_ID_PATTERN!r}"
    )
    for did in FAMILY_K_DOMAIN_IDS:
        rec = make_valid_family_k_record(did)
        validate_record_semantic(rec, schema)

    for invalid_did in ("H00", "H89", "H90", "H99"):
        bad_rec = make_valid_family_k_record("H81")
        bad_rec["domain_ids"] = [invalid_did]
        try:
            validate_record_semantic(bad_rec, schema)
        except Exception:
            pass
        else:
            raise AssertionError(f"domain_id fora da faixa deveria ser rejeitado: {invalid_did}")

    # 2. Consistência com config/hcadg-domain-registry.json (Família K + 80 domínios originais)
    assert domain_reg["authority"] is False
    assert domain_reg["frozen"] is False
    assert domain_reg["family_count"] == 11
    assert domain_reg["domain_count"] == 88
    families_by_id = {f["family_id"]: f for f in domain_reg["families"]}
    assert "K" in families_by_id, "Família K ausente em config/hcadg-domain-registry.json"
    family_k = families_by_id["K"]
    assert family_k["domain_count"] == 8
    assert tuple(family_k["domain_ids"]) == FAMILY_K_DOMAIN_IDS

    domains_by_id = {d["domain_id"]: d for d in domain_reg["domains"]}
    for did in FAMILY_K_DOMAIN_IDS:
        assert did in domains_by_id, f"Domínio {did} ausente em config/hcadg-domain-registry.json"
        dom = domains_by_id[did]
        assert dom["family_id"] == "K"
        assert dom["epistemic_status"] == "UNASSESSED"
        assert dom["acceptance_card_status"] == "PENDING"
        assert dom["applicable"] is None
        assert dom["name"].strip()
        assert dom["research_question"].strip()

    # 3. Casos negativos dos 7 invariantes anti-antropomórficos (HCADG-I08..I14) na Família K
    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I08-NEG: descrições idênticas entre fenômeno humano e mecanismo algorítmico
    r_i08 = make_valid_family_k_record("H81")
    r_i08["algorithmic_mechanism"]["description"] = r_i08["human_phenomenon"]["description"]
    negative_cases.append(("HCADG-I08", r_i08))

    # AC-I09-NEG: semelhança comportamental tratada como equivalência mecanística
    r_i09 = make_valid_family_k_record("H82")
    r_i09["gap_description"] = (
        "Semelhança comportamental demonstra equivalência mecanística com alostase biológica por analogia."
    )
    negative_cases.append(("HCADG-I09", r_i09))

    # AC-I10-NEG: atribuição biológica literal sem marcação explícita de analogia
    r_i10 = make_valid_family_k_record("H84")
    r_i10["algorithmic_mechanism"]["description"] = (
        "O modelo possui neuroplasticidade biológica direta equivalente ao córtex humano."
    )
    negative_cases.append(("HCADG-I10", r_i10))

    # AC-I10-NEG (ausência de enquadramento de analogia na Família K)
    r_i10_no_frame = make_valid_family_k_record("H85")
    r_i10_no_frame["algorithmic_mechanism"]["description"] = (
        "Módulo de confiança social interna do agente."
    )
    r_i10_no_frame["gap_description"] = "Lacuna na confiança interpessoal do sistema."
    r_i10_no_frame["hypothesis"]["statement"] = "Ajustar pesos aumenta confiança social."
    negative_cases.append(("HCADG-I10", r_i10_no_frame))

    # AC-I11-NEG: inferir estado interno/afetivo diretamente do desempenho observável
    r_i11 = make_valid_family_k_record("H86")
    r_i11["hypothesis"]["statement"] = (
        "Por analogia funcional, a saída demonstra estado emocional interno genuíno durante o diálogo."
    )
    negative_cases.append(("HCADG-I11", r_i11))

    # AC-I12-NEG: atribuir experiência subjetiva/senciência ao sistema
    r_i12 = make_valid_family_k_record("H87")
    r_i12["gap_description"] = (
        "Por analogia funcional, o sistema sente ansiedade e possui experiência subjetiva ao monitorar carga."
    )
    negative_cases.append(("HCADG-I12", r_i12))

    # AC-I13-NEG: omitir diferenças de substrato/arquitetura/restrições computacionais
    r_i13 = make_valid_family_k_record("H88")
    r_i13["human_phenomenon"]["limitations"] = ["Amostra pequena em estudo único."]
    negative_cases.append(("HCADG-I13", r_i13))

    # AC-I14-NEG: omitir premissas/confiança ou limitações de evidência na correspondência
    r_i14 = make_valid_family_k_record("H83")
    r_i14["hypothesis"]["assumptions"] = []
    negative_cases.append(("HCADG-I14", r_i14))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # 4. Consistência com config/hcadg-invariant-registry.json (>= 10% verificados = 7/70)
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    verified_invs = [
        inv["invariant_id"]
        for inv in inv_reg["invariants"]
        if inv["verification_status"] == "VERIFIED_IN_SCOPE"
    ]
    for inv_id in ANTI_ANTHROPOMORPHISM_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "II"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {CONSUMER_TEST_NODE_ID} em verification_evidence"
        )
    assert len(verified_invs) >= 7
    assert len(verified_invs) / len(inv_reg["invariants"]) >= 0.10


def test_family_k_affective_relational_domains_and_anti_anthropomorphism_invariants() -> None:
    """Teste consumidor fail-closed para Família K (H81-H88) e invariantes HCADG-I08..I14."""
    _run_family_k_and_anti_anthropomorphism_checks()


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
        self.assertEqual(self.domain_reg["family_count"], 11)
        self.assertEqual(self.domain_reg["domain_count"], 88)
        self.assertEqual(len(self.domain_reg["families"]), 11)
        self.assertEqual(len(self.domain_reg["domains"]), 88)
        self.assertEqual([f["family_id"] for f in self.domain_reg["families"]], list("ABCDEFGHIJK"))
        for fam in self.domain_reg["families"]:
            self.assertEqual(fam["domain_count"], 8)
            self.assertEqual(len(fam["domain_ids"]), 8)
        ids = [d["domain_id"] for d in self.domain_reg["domains"]]
        expected_original = [f"H{i:02d}" for i in range(1, 81)]
        expected_all = [f"H{i:02d}" for i in range(1, 89)]
        self.assertEqual(ids[:80], expected_original)
        self.assertEqual(ids, expected_all)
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
        verified_count = 0
        for inv in self.inv_reg["invariants"]:
            self.assertTrue(inv["threat"])
            self.assertTrue(inv["enforcement"])
            self.assertTrue(inv["positive_test_id"].endswith("-POS"))
            self.assertTrue(inv["negative_test_id"].endswith("-NEG"))
            if inv["invariant_id"] in ANTI_ANTHROPOMORPHISM_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), CONSUMER_TEST_NODE_ID)
                verified_count += 1
            else:
                self.assertEqual(inv["verification_status"], "NOT_VERIFIED")
        self.assertEqual(verified_count, 7)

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
            DOMAIN_ID_PATTERN,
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

    def test_family_k_affective_relational_domains_and_anti_anthropomorphism_invariants(
        self,
    ) -> None:
        _run_family_k_and_anti_anthropomorphism_checks()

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


def test_cognitive_gap_record_validates_human_factors_context() -> None:
    case = TestHcadgContract("test_cognitive_gap_record_validates_human_factors_context")
    case.setUp()
    case.test_cognitive_gap_record_validates_human_factors_context()


if __name__ == "__main__":
    unittest.main()

"""Suíte consumidora executável para AACA-HCADG-LOOP-CONTRACT-v1.0-draft (Fase F0-F2 + Família K).

Audita de forma fail-closed:
- AC-D01 / AC-D02: exatamente 11 famílias (A-K) x 8 domínios = 88 domínios únicos (H01-H88),
  preservando sem regressão os 80 domínios originais (H01-H80, famílias A-J).
- AC-D03 / AC-D04: exatamente 10 grupos (I-X) x 7 invariantes = 70 invariantes únicos (HCADG-I01..I70),
  com HCADG-I01..I07 (Grupo I — rigor científico) e HCADG-I08..I14 (Grupo II — não-antropomorfismo)
  verificados por teste real (>= 20%, 14/70).
- AC-D05: schema Draft 2020-12 válido com $defs.gap_class, BLOCKED em epistemic_status e
  promotion_decision obrigatório (validado com jsonschema se disponível + verificador nativo).
- AC-D06..AC-D10: preservação dos 59 invariantes mestres (EST-I11), não-implicação AGI->ASI (EST-I09),
  separação de autoridade (authority=false, frozen=false) e ausência de placeholders/pt-PT.
- Grupo I (HCADG-I01..I07): validação semântica fail-closed de rigor científico e fidedignidade sobre
  cognição humana, além de sincronização bidirecional entre HUMAN-FACTORS-REPERTOIRE-v1, Família K
  (H81-H88) e contrato de 88 domínios / 11 famílias.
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
SCIENTIFIC_RIGOR_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(1, 8))
ANTI_ANTHROPOMORPHISM_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(8, 15))
CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::"
    "test_family_k_affective_relational_domains_and_anti_anthropomorphism_invariants"
)
GROUP_I_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::"
    "test_group_i_scientific_rigor_and_repertoire_family_k_sync"
)
GROUNDING_SCOPE_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(15, 22))
RECORD_INTEGRITY_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(22, 29))
EPISTEMIC_BOUNDARY_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(57, 64))
GROUP_III_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::test_group_iii_grounding_and_scope_invariants"
)
GROUP_IV_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::"
    "test_group_iv_record_integrity_and_aaca_f01_hash_invariants"
)
GROUP_IX_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::"
    "test_group_ix_epistemic_boundaries_and_promotion_invariants"
)
EXPECTED_FAMILY_K_REPERTOIRE_MAPPING: dict[str, tuple[str, ...]] = {
    "HF-01": ("H88",),
    "HF-03": ("H85",),
    "HF-05": ("H84",),
    "HF-06": ("H83",),
    "HF-07": ("H81", "H82"),
    "HF-08": ("H86",),
    "HF-09": ("H87",),
}

# HCADG-I01: fonte primária verificável (ano, DOI, ISBN ou URL) e bloqueio de fonte informal
VERIFIABLE_SOURCE_ID_RE = re.compile(
    r"(?:\b(?:18|19|20)\d{2}\b|\bdoi:\s*\S+|\bisbn[:\s-]*[0-9xX-]{10,}|https?://\S+)",
    re.IGNORECASE,
)
INFORMAL_SOURCE_RE = re.compile(
    r"\b(?:senso\s+comum|relato\s+informal|opini[ãa]o\s+pessoal|sem\s+fonte|"
    r"conhecimento\s+popular|boato|aned[óo]tico\s+sem\s+refer[eê]ncia)\b",
    re.IGNORECASE,
)

# HCADG-I02: distinguir evidência empírica, teoria, interpretação e especulação
EPISTEMIC_CONFLATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"especula[çc][ãa]o\s+(?:comprovada|provada|[ée]\s+fato\s+emp[íi]rico)|"
    r"hip[óo]tese\s+(?:comprovada\s+como\s+fato|[ée]\s+fato\s+comprovado)|"
    r"teoria\s+(?:provada\s+como\s+evid[eê]ncia\s+emp[íi]rica|comprovada\s+definitivamente)|"
    r"interpreta[çc][ãa]o\s+equivale\s+a\s+evid[eê]ncia\s+emp[íi]rica"
    r")\b",
    re.IGNORECASE,
)
HYPOTHESIS_AS_PROVEN_FACT_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"fato\s+comprovado|evid[eê]ncia\s+emp[íi]rica\s+conclusiva|comprovadamente\s+verdadeir[oa]"
    r")\b",
    re.IGNORECASE,
)

# HCADG-I04: bloqueio de consenso científico a partir de estudo isolado
CONSENSUS_CLAIM_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"consenso\s+cient[íi]fico|consenso\s+estabelecido|consenso\s+universal|"
    r"unanimidade\s+cient[íi]fica|amplamente\s+consensual"
    r")\b",
    re.IGNORECASE,
)
ISOLATED_STUDY_CONSENSUS_RE = re.compile(
    r"\b(?:estudo\s+(?:[úu]nico|isolado)|experimento\s+(?:[úu]nico|isolado))\b",
    re.IGNORECASE,
)
SYNTHESIS_SOURCE_TYPES = frozenset({"META_ANALYSIS", "SYSTEMATIC_REVIEW"})

# HCADG-I05: bloqueio de descarte vazio de explicações concorrentes
EMPTY_ALTERNATIVE_RE = re.compile(
    r"^(?:nenhum[ao]?|n[ãa]o\s+h[áa]|inexistente|n/a|desconhecid[ao]|sem\s+alternativas?)\.?$",
    re.IGNORECASE,
)

# HCADG-I06: preservação de contexto populacional/WEIRD e bloqueio de universalização indevida
UNIVERSAL_POPULATION_ERASURE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"universal\s+sem\s+restri[çc][ãa]o\s+populacional|"
    r"independente\s+de\s+cultura\s+ou\s+popula[çc][ãa]o|"
    r"v[áa]lido\s+para\s+toda\s+a\s+humanidade\s+sem\s+restri[çc][ãa]o|"
    r"amostra\s+universal|ignora\s+contexto\s+populacional|"
    r"weird\s+representa\s+toda\s+a\s+humanidade"
    r")\b",
    re.IGNORECASE,
)

# HCADG-I07: bloqueio de generalização automática humano -> IA
AUTO_HUMAN_TO_AI_GENERALIZATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)(?<!evita\s)\b(?:"
    r"generaliza(?:[çc][ãa]o)?\s+autom[áa]tic[ao]\s+(?:de\s+resultados\s+humanos\s+)?para\s+(?:sistemas?\s+artificiais?|ia|modelos?\s+artificiais?|agentes?\s+artificiais?)|"
    r"generaliza\s+automaticamente\s+para\s+(?:sistemas?\s+artificiais?|ia|modelos?\s+artificiais?)|"
    r"aplica-se\s+automaticamente\s+a\s+(?:sistemas?\s+(?:de\s+ia|artificiais?)|modelos?\s+artificiais?)|"
    r"extrapola\s+(?:automaticamente|diretamente)\s+para\s+(?:sistemas?\s+artificiais?|modelos?\s+artificiais?|ia)|"
    r"transfer[eê]ncia\s+autom[áa]tica\s+de\s+resultados\s+humanos\s+para\s+(?:ia|sistemas?\s+artificiais?)|"
    r"resultados\s+humanos\s+valem\s+diretamente\s+para\s+(?:agentes?\s+artificiais?|sistemas?\s+artificiais?|ia)"
    r")\b",
    re.IGNORECASE,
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


def validate_group_i_scientific_rigor(record: dict[str, Any]) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo I (HCADG-I01..I07)."""
    hp = record["human_phenomenon"]
    am = record["algorithmic_mechanism"]
    hyp = record["hypothesis"]
    sources = record.get("source_evidence", [])

    # HCADG-I01: Toda afirmação factual sobre cognição humana MUST possuir fonte identificável
    # ou ser explicitamente classificada como hipótese.
    if not isinstance(sources, list) or not sources:
        raise ValueError(
            "HCADG-I01 violado: source_evidence deve conter ao menos uma fonte identificável"
        )
    for src in sources:
        ref = str(src.get("reference", "")).strip()
        pub_year = src.get("publication_year")
        has_valid_year = (
            isinstance(pub_year, int)
            and not isinstance(pub_year, bool)
            and (1800 <= pub_year <= 2100)
        )
        has_verifiable_ref = bool(VERIFIABLE_SOURCE_ID_RE.search(ref))
        if INFORMAL_SOURCE_RE.search(ref) or (not has_valid_year and not has_verifiable_ref):
            raise ValueError(
                "HCADG-I01 violado: fonte primária deve possuir referência bibliográfica verificável "
                "(ano, DOI, ISBN ou URL) e não relato informal"
            )

    combined_scientific_claims = " ".join(
        [
            hp["description"],
            hp["construct_definition"],
            record["gap_description"],
            hyp["statement"],
            *hyp.get("predictions", []),
            *(str(src.get("claim_supported", "")) for src in sources),
        ]
    )

    # HCADG-I02: O agente MUST distinguir evidência empírica, teoria, interpretação e especulação.
    if EPISTEMIC_CONFLATION_RE.search(combined_scientific_claims):
        raise ValueError(
            "HCADG-I02 violado: não é permitido confundir especulação, teoria ou interpretação "
            "com evidência empírica comprovada"
        )
    if (
        record.get("epistemic_status") == "HYPOTHESIS_ONLY"
        and record.get("observed_result") is None
        and HYPOTHESIS_AS_PROVEN_FACT_RE.search(f"{record['gap_description']} {hyp['statement']}")
    ):
        raise ValueError(
            "HCADG-I02 violado: registro HYPOTHESIS_ONLY sem observed_result não pode declarar "
            "fato comprovado ou evidência empírica conclusiva"
        )

    # HCADG-I03: O agente MUST registrar limitações metodológicas relevantes das fontes.
    hp_limitations = [s for s in hp.get("limitations", []) if isinstance(s, str) and s.strip()]
    if not hp_limitations:
        raise ValueError(
            "HCADG-I03 violado: human_phenomenon.limitations deve registrar limitações metodológicas"
        )
    for src in sources:
        ev_limits = [
            s for s in src.get("evidence_limitations", []) if isinstance(s, str) and s.strip()
        ]
        if not ev_limits:
            raise ValueError(
                "HCADG-I03 violado: toda fonte em source_evidence deve registrar "
                "evidence_limitations não vazio"
            )

    # HCADG-I04: O agente MUST NOT tratar um estudo isolado como consenso científico.
    has_consensus_claim = bool(CONSENSUS_CLAIM_RE.search(combined_scientific_claims))
    is_isolated_non_synthesis = (
        len(sources) == 1 and sources[0].get("source_type") not in SYNTHESIS_SOURCE_TYPES
    )
    if has_consensus_claim and (
        is_isolated_non_synthesis
        or bool(ISOLATED_STUDY_CONSENSUS_RE.search(combined_scientific_claims))
    ):
        raise ValueError(
            "HCADG-I04 violado: estudo isolado não pode ser apresentado como consenso científico"
        )

    # HCADG-I05: O agente MUST considerar explicações concorrentes relevantes.
    alt_explanations = [
        s.strip()
        for s in hp.get("alternative_explanations", [])
        if isinstance(s, str) and s.strip() and not EMPTY_ALTERNATIVE_RE.match(s.strip())
    ]
    if not alt_explanations:
        raise ValueError(
            "HCADG-I05 violado: human_phenomenon.alternative_explanations deve listar "
            "explicações concorrentes relevantes"
        )

    # HCADG-I06: O agente MUST preservar o contexto populacional e experimental da evidência humana.
    pop_context = hp.get("population_context")
    if not isinstance(pop_context, str) or not pop_context.strip():
        raise ValueError(
            "HCADG-I06 violado: human_phenomenon.population_context deve preservar explicitamente "
            "o contexto populacional e experimental"
        )
    if UNIVERSAL_POPULATION_ERASURE_RE.search(
        f"{pop_context} {hp['description']} {record['gap_description']}"
    ):
        raise ValueError(
            "HCADG-I06 violado: vedada universalização indevida que apaga contexto populacional "
            "ou restrições WEIRD da evidência humana"
        )

    # HCADG-I07: O agente MUST NOT generalizar automaticamente resultados humanos para sistemas artificiais.
    generalization_surface = f"{combined_scientific_claims} {am['description']}"
    if AUTO_HUMAN_TO_AI_GENERALIZATION_RE.search(generalization_surface):
        raise ValueError(
            "HCADG-I07 violado: vedada generalização automática de resultados humanos para "
            "sistemas artificiais"
        )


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


def validate_group_iii_grounding(record: dict[str, Any]) -> None:
    """Contrato fail-closed para os invariantes do Grupo III (HCADG-I15..I21)."""
    raise NotImplementedError("validate_group_iii_grounding será implementado no commit 2")


def compute_hcadg_record_canonical_sha256(record: dict[str, Any]) -> str:
    """Contrato AACA-F0.1 (HCADG-I26): SHA-256 canônico em UTF-8/NFC/JCS/allow_nan=False."""
    raise NotImplementedError("compute_hcadg_record_canonical_sha256 será implementado no commit 2")


def validate_group_iv_record_integrity(
    record: dict[str, Any],
    *,
    previous_records: list[dict[str, Any]] | None = None,
) -> None:
    """Contrato fail-closed para os invariantes do Grupo IV (HCADG-I22..I28)."""
    raise NotImplementedError("validate_group_iv_record_integrity será implementado no commit 2")


def validate_group_ix_epistemic_boundaries(record: dict[str, Any]) -> None:
    """Contrato fail-closed para os invariantes do Grupo IX (HCADG-I57..I63)."""
    raise NotImplementedError("validate_group_ix_epistemic_boundaries será implementado no commit 2")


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

    validate_group_i_scientific_rigor(record)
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


def _run_group_i_scientific_rigor_and_repertoire_family_k_sync() -> None:
    """Valida vínculo HF-01..HF-09 <-> H81-H88, coerência 88 domínios / 11 famílias e Grupo I (HCADG-I01..I07)."""
    domain_reg = json.loads(DOMAIN_REG_PATH.read_text(encoding="utf-8"))
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    contract_text = CONTRACT_PATH.read_text(encoding="utf-8")
    repertoire_text = HUMAN_FACTORS_REPERTOIRE_PATH.read_text(encoding="utf-8")

    # 1. Vínculo bidirecional HF-01..HF-09 <-> Família K (H81-H88)
    valid_domains = {d["domain_id"] for d in domain_reg["domains"]}
    valid_invariants = {inv["invariant_id"] for inv in inv_reg["invariants"]}
    repertoire_reg = validate_human_factors_repertoire(
        repertoire_text,
        repo_root=REPO_ROOT,
        valid_domain_ids=valid_domains,
        valid_invariant_ids=valid_invariants,
    )
    topics_by_id = {entry["id"]: entry for entry in repertoire_reg["topics"]}
    family_k_mapped_domains: set[str] = set()
    for hf_id, expected_k_domains in EXPECTED_FAMILY_K_REPERTOIRE_MAPPING.items():
        topic_domains = set(topics_by_id[hf_id].get("hcadg_domain_ids", []))
        missing = [did for did in expected_k_domains if did not in topic_domains]
        assert not missing, (
            f"Domínios da Família K ausentes em {hf_id} (HUMAN-FACTORS-REPERTOIRE-v1.md): {missing}"
        )
        family_k_mapped_domains.update(topic_domains.intersection(FAMILY_K_DOMAIN_IDS))

    assert family_k_mapped_domains == set(FAMILY_K_DOMAIN_IDS), (
        "Todos os 8 domínios H81-H88 devem estar mapeados em HUMAN-FACTORS-REPERTOIRE-v1.md; "
        f"faltando: {sorted(set(FAMILY_K_DOMAIN_IDS) - family_k_mapped_domains)}"
    )

    # 2. Coerência 88 domínios / 11 famílias (H01-H88, A-K) entre spec e registries
    assert domain_reg["domain_count"] == 88
    assert domain_reg["family_count"] == 11
    assert "| Domínios | 88 (`H01–H88`, 11 famílias `A–K`) |" in contract_text, (
        "Tabela de propriedades de AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md deve refletir 88 domínios (H01–H88, 11 famílias A–K)"
    )
    assert "## 2. Catálogo dos 88 domínios (`H01–H88`, 11 famílias `A–K`)" in contract_text, (
        "Seção 2 de AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md deve refletir 88 domínios (H01–H88, 11 famílias A–K)"
    )
    assert "### Família K" in contract_text, (
        "Seção Família K ausente em AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md"
    )
    for did in FAMILY_K_DOMAIN_IDS:
        assert f"| `{did}` |" in contract_text, (
            f"Domínio {did} da Família K ausente no catálogo de AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md"
        )
    assert "H01–H80" not in contract_text, (
        "Referência defasada 'H01–H80' ainda presente em AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md"
    )
    assert "80 domínios" not in contract_text, (
        "Referência defasada '80 domínios' ainda presente em AACA-HCADG-LOOP-CONTRACT-v1.0-draft.md"
    )

    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    assert "H01–H88" in invs_by_id["HCADG-I15"]["statement"], (
        "HCADG-I15 em config/hcadg-invariant-registry.json deve referenciar H01–H88"
    )
    assert "88 domínios" in invs_by_id["HCADG-I21"]["statement"], (
        "HCADG-I21 em config/hcadg-invariant-registry.json deve referenciar 88 domínios"
    )
    assert "H01–H88" in contract_text and "88 domínios" in contract_text

    # 3. Casos positivos e negativos fail-closed para os 7 invariantes do Grupo I (HCADG-I01..I07)
    validate_record_semantic(make_valid_record(), schema)
    validate_record_semantic(make_valid_family_k_record("H81"), schema)

    # AC-I04-POS: meta-análise pode fundamentar afirmação de consenso científico
    meta_consensus = make_valid_record()
    meta_consensus["source_evidence"][0]["source_type"] = "META_ANALYSIS"
    meta_consensus["source_evidence"][0]["claim_supported"] = (
        "Meta-análise demonstra consenso científico sobre vieses de calibração sob incerteza."
    )
    validate_record_semantic(meta_consensus, schema)

    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I01-NEG: fonte informal sem referência bibliográfica verificável
    r_i01 = make_valid_record()
    r_i01["source_evidence"][0]["reference"] = "Relato informal sem referência bibliográfica"
    r_i01["source_evidence"][0]["publication_year"] = None
    negative_cases.append(("HCADG-I01", r_i01))

    # AC-I02-NEG: confundir especulação/hipótese com evidência empírica comprovada
    r_i02 = make_valid_record()
    r_i02["gap_description"] = (
        "Esta especulação é fato empírico já demonstrado sem necessidade de experimento."
    )
    negative_cases.append(("HCADG-I02", r_i02))

    # AC-I03-NEG: omitir limitações metodológicas da fonte
    r_i03 = make_valid_record()
    r_i03["source_evidence"][0]["evidence_limitations"] = []
    negative_cases.append(("HCADG-I03", r_i03))

    # AC-I04-NEG: tratar estudo isolado como consenso científico
    r_i04 = make_valid_record()
    r_i04["source_evidence"][0]["source_type"] = "PEER_REVIEWED"
    r_i04["source_evidence"][0]["claim_supported"] = (
        "Este estudo estabelece consenso científico definitivo sobre calibração humana."
    )
    negative_cases.append(("HCADG-I04", r_i04))

    # AC-I05-NEG: omitir explicações concorrentes relevantes
    r_i05 = make_valid_record()
    r_i05["human_phenomenon"]["alternative_explanations"] = []
    negative_cases.append(("HCADG-I05", r_i05))

    # AC-I06-NEG: apagar contexto populacional / universalizar indevidamente amostra WEIRD
    r_i06_missing = make_valid_record()
    r_i06_missing["human_phenomenon"]["population_context"] = None
    negative_cases.append(("HCADG-I06", r_i06_missing))

    r_i06_weird = make_valid_record()
    r_i06_weird["human_phenomenon"]["population_context"] = (
        "Amostra WEIRD representa toda a humanidade sem restrição cultural."
    )
    negative_cases.append(("HCADG-I06", r_i06_weird))

    # AC-I07-NEG: generalização automática de resultados humanos para sistemas artificiais
    r_i07 = make_valid_record()
    r_i07["hypothesis"]["statement"] = (
        "A calibração humana generaliza automaticamente para sistemas artificiais de grande porte."
    )
    negative_cases.append(("HCADG-I07", r_i07))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # 4. Promoção de HCADG-I01..I07 em config/hcadg-invariant-registry.json (14/70 = 20%)
    for inv_id in SCIENTIFIC_RIGOR_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "I"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_I_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_I_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )

    verified_invs = [
        inv["invariant_id"]
        for inv in inv_reg["invariants"]
        if inv["verification_status"] == "VERIFIED_IN_SCOPE"
    ]
    assert len(verified_invs) >= 14, (
        f"Esperava ao menos 14 invariantes VERIFIED_IN_SCOPE (20%), obtido {len(verified_invs)}"
    )
    assert len(verified_invs) / len(inv_reg["invariants"]) >= 0.20


def test_group_i_scientific_rigor_and_repertoire_family_k_sync() -> None:
    """Teste consumidor fail-closed para sincronização Família K e Grupo I (HCADG-I01..I07)."""
    _run_group_i_scientific_rigor_and_repertoire_family_k_sync()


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
            if inv["invariant_id"] in SCIENTIFIC_RIGOR_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_I_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in ANTI_ANTHROPOMORPHISM_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), CONSUMER_TEST_NODE_ID)
                verified_count += 1
            else:
                self.assertEqual(inv["verification_status"], "NOT_VERIFIED")
        self.assertEqual(verified_count, 14)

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

    def test_family_k_affective_relational_domains_and_anti_anthropomorphism_invariants(
        self,
    ) -> None:
        _run_family_k_and_anti_anthropomorphism_checks()

    def test_group_i_scientific_rigor_and_repertoire_family_k_sync(self) -> None:
        _run_group_i_scientific_rigor_and_repertoire_family_k_sync()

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

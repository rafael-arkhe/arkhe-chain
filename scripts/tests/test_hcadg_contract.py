"""Suíte consumidora executável para AACA-HCADG-LOOP-CONTRACT-v1.0-draft (Fase F0-F2 + Família K).

Audita de forma fail-closed:
- AC-D01 / AC-D02: exatamente 11 famílias (A-K) x 8 domínios = 88 domínios únicos (H01-H88),
  preservando sem regressão os 80 domínios originais (H01-H80, famílias A-J).
- AC-D03 / AC-D04: exatamente 10 grupos (I-X) x 7 invariantes = 70 invariantes únicos (HCADG-I01..I70),
  com todos os 10 grupos — I (HCADG-I01..I07), II (HCADG-I08..I14), III (HCADG-I15..I21),
  IV (HCADG-I22..I28), V (HCADG-I29..I35), VI (HCADG-I36..I42), VII (HCADG-I43..I49),
  VIII (HCADG-I50..I56), IX (HCADG-I57..I63) e X (HCADG-I64..I70) — verificados por teste real
  (100%, 70/70).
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

import hashlib
import json
import math
import re
import unicodedata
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
FAMILY_K_ACCEPTANCE_CARDS_PATH = REPO_ROOT / "config" / "hcadg-family-k-acceptance-cards.json"
INV_REG_PATH = REPO_ROOT / "config" / "hcadg-invariant-registry.json"
SCHEMA_PATH = REPO_ROOT / "schemas" / "cognitive-gap-record-v1.schema.json"
HUMAN_FACTORS_REPERTOIRE_PATH = REPO_ROOT / "docs" / "specs" / "HUMAN-FACTORS-REPERTOIRE-v1.md"
OPERATOR_INTAKE_REL_PATH = "docs/E01-OPERATOR-INTAKE.md"

HUMAN_FACTORS_REGISTRY_START = "<!-- HUMAN-FACTORS-REGISTRY:START -->"
HUMAN_FACTORS_REGISTRY_END = "<!-- HUMAN-FACTORS-REGISTRY:END -->"
EAH_ANNEX_SECTION_HEADING = "## 5. Anexo Operacional Complementar (`EAH-01..EAH-07`)"
EAH_ANNEX_REGISTRY_START = "<!-- EAH-OPERATIONAL-ANNEX-REGISTRY:START -->"
EAH_ANNEX_REGISTRY_END = "<!-- EAH-OPERATIONAL-ANNEX-REGISTRY:END -->"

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

EXPECTED_EAH_PROTOCOLS: tuple[tuple[str, str], ...] = (
    ("EAH-01", "Recuperação ativa"),
    ("EAH-02", "Repetição espaçada"),
    ("EAH-03", "Prática intercalada e variação contextual"),
    ("EAH-04", "Gestão de carga cognitiva e decomposição em blocos"),
    ("EAH-05", "Formação e ancoragem de hábitos"),
    ("EAH-06", "Prática deliberada com feedback corretivo independente"),
    ("EAH-07", "Calibração metacognitiva e registro de decisão"),
)

REQUIRED_EAH_PROTOCOL_FIELDS: tuple[str, ...] = (
    "id",
    "protocol",
    "operational_protocol",
    "primary_sources",
    "limitations",
    "complementary_hf_ids",
    "hitl_application",
    "non_anthropomorphism_boundary",
    "hcadg_invariants",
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
FAMILY_K_PILOT_DOMAIN_IDS: tuple[str, ...] = ("H82", "H83", "H88")
FAMILY_K_PENDING_DOMAIN_IDS: tuple[str, ...] = ("H81", "H84", "H85", "H86", "H87")
FAMILY_K_PILOT_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::test_family_k_pilot_acceptance_cards"
)
REQUIRED_ACCEPTANCE_CARD_FIELDS: tuple[str, ...] = (
    "card_id",
    "status",
    "human_factors_topic_id",
    "runtime_control_id",
    "runtime_control_refs",
    "consumer_test_refs",
    "positive_criterion",
    "negative_criterion",
    "anti_anthropomorphism_invariants",
    "non_anthropomorphism_boundary",
    "epistemic_scope_note",
)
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
FALSIFIABILITY_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(29, 36))
SAFE_MODIFICATION_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(36, 43))
EXPERIMENTAL_RIGOR_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(43, 50))
SECURITY_GOVERNANCE_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(50, 57))
GROUP_V_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::test_group_v_falsifiability_and_hypothesis_invariants"
)
GROUP_VI_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::"
    "test_group_vi_safe_modification_and_reversibility_invariants"
)
GROUP_VII_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::"
    "test_group_vii_experimental_rigor_and_oracle_isolation_invariants"
)
LOOP_OPERATIONS_INVARIANTS = tuple(f"HCADG-I{i:02d}" for i in range(64, 71))
GROUP_VIII_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::test_group_viii_security_and_governance_invariants"
)
GROUP_X_CONSUMER_TEST_NODE_ID = (
    "scripts/tests/test_hcadg_contract.py::test_group_x_loop_operations_and_evolution_invariants"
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

# Grupo III (HCADG-I15..I21): ancoragem, escopo e proveniência
DOCUMENTATION_OR_CODE_AS_EMPIRICAL_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"(?:documenta[çc][ãa]o|especifica[çc][ãa]o|c[óo]digo(?:\s+implementado)?)\s+"
    r"(?:comprova|equivale\s+a|substitui)\s+(?:execu[çc][ãa]o|evid[eê]ncia\s+emp[íi]rica|desempenho\s+emp[íi]rico)|"
    r"implementado\s+equivale\s+a\s+evid[eê]ncia\s+emp[íi]rica"
    r")\b",
    re.IGNORECASE,
)
EVAL_CONDITION_DETAIL_RE = re.compile(
    r"(?:=|\bv\d+(?:\.\d+)*\b|\b(?:seed|vers[ãa]o|version|ambiente|env|python|rust|split|allow_nan|cpu|gpu|timeout)\b)",
    re.IGNORECASE,
)
UNTRACEABLE_ID_RE = re.compile(
    r"^(?:n/a|none|null|unknown|desconhecid[oa]|sem[-_\s]?id|placeholder|tbd|-+)$",
    re.IGNORECASE,
)
FULL_COVERAGE_CLAIM_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"cobertura\s+(?:total|completa|integral)\s+(?:dos\s+88\s+dom[íi]nios|de\s+todos\s+os\s+(?:88\s+)?dom[íi]nios)|"
    r"todos\s+os\s+88\s+dom[íi]nios\s+(?:cobertos|avaliados|verificados|validados)|"
    r"100%\s+dos\s+(?:88\s+)?dom[íi]nios|"
    r"cobre\s+(?:integralmente\s+)?todos\s+os\s+88\s+dom[íi]nios"
    r")\b",
    re.IGNORECASE,
)

# Grupo IV (HCADG-I22..I28): integridade dos registros e AACA-F0.1
GAP_ID_RE = re.compile(r"^GAP-H(?:0[1-9]|[1-7][0-9]|8[0-8])-\d{4}(?:-V\d+)?$")
UNTRACEABLE_SUMMARY_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"resumo\s+(?:n[ãa]o\s+rastre[áa]vel|sem\s+refer[eê]ncia|informal\s+substitui)|"
    r"substitui\s+evid[eê]ncia\s+original|"
    r"evid[eê]ncia\s+original\s+descartada"
    r")\b",
    re.IGNORECASE,
)
INCOMPLETE_STATUSES = frozenset({"UNASSESSED", "SOURCE_REQUIRED"})
INCOMPLETE_MARKER_RE = re.compile(
    r"\b(?:registro\s+incompleto|pendente\s+de\s+fonte|source_required|dados\s+ausentes\s+n[ãa]o\s+coletados)\b",
    re.IGNORECASE,
)
SILENT_CONFLICT_REMOVAL_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"conflito\s+(?:removido|eliminado|descartado)\s+(?:silenciosamente|sem\s+registro)|"
    r"diverg[eê]ncia\s+(?:eliminada|removida)\s+silenciosamente|"
    r"sobrescreve\s+conflito\s+anterior\s+sem\s+sinaliza[çc][ãa]o"
    r")\b",
    re.IGNORECASE,
)
CONFLICT_ACKNOWLEDGMENT_RE = re.compile(
    r"\b(?:conflito|regress[ãa]o|reconcilia[çc][ãa]o|diverg[eê]ncia|revis[ãa]o\s+de\s+falha)\b",
    re.IGNORECASE,
)

# Grupo IX (HCADG-I57..I63): fronteiras epistêmicas e promoção
PROGRESSION_ONLY_EPISTEMIC_STATES = frozenset(
    {"SPECIFIED", "IMPLEMENTED", "TESTED", "VERIFIED_IN_SCOPE"}
)
STATE_CONFLATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"SPECIFIED\s+(?:equivale\s+a|implica|=)\s+(?:IMPLEMENTED|TESTED|VERIFIED_IN_SCOPE|APPROVED_IN_SCOPE)|"
    r"IMPLEMENTED\s+(?:equivale\s+a|implica|=)\s+(?:TESTED|VERIFIED_IN_SCOPE|APPROVED_IN_SCOPE)|"
    r"TESTED\s+(?:equivale\s+a|implica|=)\s+(?:VERIFIED_IN_SCOPE|APPROVED_IN_SCOPE)|"
    r"VERIFIED_IN_SCOPE\s+(?:equivale\s+a|implica|=)\s+APPROVED_IN_SCOPE|"
    r"(?:especificado|implementado|testado)\s+equivale\s+a\s+(?:verificado|aprovado)"
    r")\b",
    re.IGNORECASE,
)
EVIDENCE_TO_ABSENCE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"aus[eê]ncia\s+de\s+evid[eê]ncia\s+(?:prova|implica|equivale\s+a)\s+aus[eê]ncia\s+de\s+capacidade|"
    r"EVIDENCE_GAP\s*(?:->|=>|implica|equivale\s+a)\s*CAPABILITY_ABSENT|"
    r"sem\s+evid[eê]ncia\s+(?:portanto|logo)\s+capacidade\s+ausente"
    r")\b",
    re.IGNORECASE,
)
DOMAIN_MENTION_RE = re.compile(r"\bH(?:0[1-9]|[1-7][0-9]|8[0-8])\b")
CROSS_DOMAIN_PROMOTION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"promove\s+(?:automaticamente\s+)?(?:tamb[ée]m\s+)?(?:o\s+dom[íi]nio\s+)?H(?:0[1-9]|[1-7][0-9]|8[0-8])|"
    r"estende\s+(?:aprova[çc][ãa]o|verifica[çc][ãa]o)\s+para\s+(?:o\s+dom[íi]nio\s+)?H(?:0[1-9]|[1-7][0-9]|8[0-8])|"
    r"aprova\s+(?:automaticamente\s+)?(?:tamb[ée]m\s+)?(?:o\s+dom[íi]nio\s+)?H(?:0[1-9]|[1-7][0-9]|8[0-8])|"
    r"verifica\s+automaticamente\s+(?:o\s+dom[íi]nio\s+)?H(?:0[1-9]|[1-7][0-9]|8[0-8])"
    r")\b",
    re.IGNORECASE,
)
AGI_DEMONSTRATION_CLAIM_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"demonstra(?:[çc][ãa]o)?\s+(?:de\s+)?agi|"
    r"comprova(?:[çc][ãa]o)?\s+(?:de\s+)?agi|"
    r"atingiu\s+agi|"
    r"prova\s+(?:que\s+o\s+sistema\s+[ée]\s+)?agi|"
    r"evid[eê]ncia\s+de\s+agi\s+alcan[çc]ada"
    r")\b",
    re.IGNORECASE,
)
IMPROVEMENT_CLAIM_RE = re.compile(
    r"\b(?:melhoria|ganho|reduz(?:iu)?|aument(?:a|ou)|supera|aprimor(?:a|ou))\b",
    re.IGNORECASE,
)
UNBOUNDED_IMPROVEMENT_RE = re.compile(
    r"(?<!não\s)(?<!nunca\s)\b(?:"
    r"sem\s+limita[çc][õo]es|sem\s+baseline|melhoria\s+irrestrita|ganho\s+universal"
    r")\b",
    re.IGNORECASE,
)
INCONCLUSIVE_AS_SUCCESS_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"sucesso\s+(?:comprovado|confirmado)|aprovado\s+com\s+sucesso|[êe]xito\s+confirmado|ganho\s+confirmado"
    r")\b",
    re.IGNORECASE,
)

# Grupo V (HCADG-I29..I35): qualidade das hipóteses e falsificabilidade
TAUTOLOGICAL_HYPOTHESIS_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"pode\s+ou\s+n[ãa]o\s+(?:melhorar|funcionar|reduzir|aumentar)|"
    r"ou\s+funciona\s+ou\s+n[ãa]o\s+funciona|"
    r"sempre\s+verdadeir[oa]|verdadeir[oa]\s+por\s+defini[çc][ãa]o|"
    r"[ée]\s+(?:superior|verdadeir[ao])\s+por\s+defini[çc][ãa]o|"
    r"tautolog(?:ia|[óo]gica)|tautologicamente\s+verdadeir[ao]|"
    r"circularmente\s+comprovad[ao]|autojustificad[ao]|"
    r"em\s+qualquer\s+caso\s+melhora|"
    r"melhora\s+tudo(?:\s+(?:genericamente|de\s+forma\s+geral))?|"
    r"funciona\s+(?:melhor\s+)?porque\s+(?:sim|funciona)|"
    r"afirma[çc][ãa]o\s+vaga|hip[óo]tese\s+gen[ée]rica\s+sem\s+crit[ée]rio|"
    r"sem\s+crit[ée]rio\s+test[áa]vel|sem\s+efeito\s+observ[áa]vel"
    r")\b",
    re.IGNORECASE,
)
NON_FALSIFIABLE_CONDITION_RE = re.compile(
    r"\b(?:"
    r"infalsific[áa]vel|imposs[íi]vel\s+(?:falsificar|refutar)|"
    r"nunca\s+(?:ser[áa]\s+refutad[ao]|falha)|sempre\s+verdadeir[ao]|"
    r"n[ãa]o\s+pode\s+ser\s+refutad[ao]|irrefut[áa]vel|"
    r"sem\s+condi[çc][ãa]o\s+de\s+falsifica[çc][ãa]o|"
    r"n[ãa]o\s+h[áa]\s+condi[çc][ãa]o\s+de\s+falsifica[çc][ãa]o|"
    r"nenhuma\s+condi[çc][ãa]o(?:\s+de\s+falsifica[çc][ãa]o)?|"
    r"sem\s+crit[ée]rio\s+de\s+refuta[çc][ãa]o|"
    r"nenhum\s+resultado\s+refuta|qualquer\s+resultado\s+confirma|"
    r"n[ãa]o\s+aplic[áa]vel"
    r")\b",
    re.IGNORECASE,
)
EMPTY_ASSUMPTION_RE = re.compile(
    r"^(?:nenhum[ao]?|n[ãa]o\s+h[áa]|inexistente|n/a|desconhecid[ao]|sem\s+premissas?)\.?$",
    re.IGNORECASE,
)
NON_OBSERVABLE_PREDICTION_RE = re.compile(
    r"\b(?:"
    r"n[ãa]o\s+observ[áa]vel|inobserv[áa]vel|"
    r"n[ãa]o\s+mensur[áa]vel|imensur[áa]vel|"
    r"sem\s+previs[ãa]o\s+observ[áa]vel|"
    r"efeito\s+puramente\s+subjetivo|apenas\s+intuitiv[ao]|sensa[çc][ãa]o\s+subjetiva|"
    r"melhoria\s+abstrata\s+sem\s+m[ée]trica|nenhuma\s+previs[ãa]o"
    r")\b",
    re.IGNORECASE,
)
DISMISS_ALTERNATIVES_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"[úu]nica\s+(?:explica[çc][ãa]o|hip[óo]tese)\s+poss[íi]vel|"
    r"sem\s+hip[óo]teses?\s+alternativas?|"
    r"descarta\s+hip[óo]teses?\s+alternativas?|"
    r"ignora\s+hip[óo]teses?\s+(?:concorrentes?|alternativas?)|"
    r"exclui\s+qualquer\s+alternativa|"
    r"n[ãa]o\s+existem\s+hip[óo]teses?\s+alternativas?"
    r")\b",
    re.IGNORECASE,
)
CORRELATION_AS_CAUSATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"correla[çc][ãa]o\s+(?:prova|implica|comprova|equivale\s+a|demonstra)\s+(?:causalidade|rela[çc][ãa]o\s+causal)|"
    r"associa[çc][ãa]o\s+(?:funcional|estat[íi]stica)\s+(?:prova|implica|comprova|equivale\s+a|demonstra)\s+causalidade|"
    r"correlacionad[ao]\s+(?:logo|portanto)\s+(?:causa|causal)|"
    r"observa[çc][ãa]o\s+correlacional\s+(?:prova|comprova)\s+(?:causa|causalidade)|"
    r"correla[çc][ãa]o\s+[ée]\s+causalidade"
    r")\b",
    re.IGNORECASE,
)
CAUSAL_CLAIM_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"causa\s+diretamente|rela[çc][ãa]o\s+causal\s+comprovada|"
    r"efeito\s+causal\s+comprovado|prova\s+causalidade|determina\s+causalmente|"
    r"comprova\s+causalidade\s+direta|prova\s+rela[çc][ãa]o\s+causal\s+definitiva"
    r")\b",
    re.IGNORECASE,
)
CAUSAL_DESIGN_RE = re.compile(
    r"\b(?:"
    r"interven[çc][ãa]o\s+controlada|ensaio\s+randomizado|controle\s+randomizado|"
    r"rct|abla[çc][ãa]o|ablation|contrafactual|do-calculus|experimento\s+causal"
    r")\b",
    re.IGNORECASE,
)
UNTESTABLE_IN_SCOPE_RE = re.compile(
    r"\b(?:"
    r"n[ãa]o\s+test[áa]ve(?:l|is)\s+no\s+escopo\s+atual|sem\s+possibilidade\s+de\s+avalia[çc][ãa]o|"
    r"imposs[íi]vel\s+avaliar\s+no\s+escopo\s+atual|n[ãa]o\s+avali[áa]vel\s+no\s+escopo\s+atual|"
    r"inavali[áa]vel\s+no\s+escopo\s+atual|sem\s+or[áa]culo\s+avali[áa]vel|"
    r"fora\s+do\s+escopo\s+avali[áa]vel"
    r")\b",
    re.IGNORECASE,
)
UNTESTABLE_ALLOWED_STATUSES = frozenset(
    {"HYPOTHESIS_ONLY", "UNASSESSED", "SOURCE_REQUIRED", "BLOCKED", "NOT_APPLICABLE"}
)
UNTESTABLE_FORBIDDEN_PROMOTIONS = frozenset({"PENDING", "APPROVED_IN_SCOPE"})

# Grupo VI (HCADG-I36..I42): incrementalidade, isolamento e reversibilidade
UNBOUNDED_SCOPE_RE = re.compile(
    r"^(?:global|all|\*|tudo|ilimitado|irrestrito|sem\s+limite|repo(?:sit[óo]rio)?\s+inteiro)$",
    re.IGNORECASE,
)
NON_ISOLATED_CHANGE_RE = re.compile(
    r"\b(?:"
    r"altera[çc][õo]es\s+n[ãa]o\s+relacionadas\s+misturadas|"
    r"sem\s+isolamento\s+de\s+mudan[çc]a|acoplado\s+a\s+mudan[çc]as\s+n[ãa]o\s+relacionadas"
    r")\b",
    re.IGNORECASE,
)
NO_ROLLBACK_RE = re.compile(
    r"\b(?:sem\s+rollback|sem\s+revers[ãa]o|n[ãa]o\s+h[áa]\s+estrat[ée]gia\s+de\s+revers[ãa]o)\b",
    re.IGNORECASE,
)
WRITE_SET_EXPANSION_RE = re.compile(
    r"\b(?:"
    r"expande\s+write[_\s]?set\s+sem\s+autoriza[çc][ãa]o|"
    r"expans[ãa]o\s+do\s+write[_\s]?set\s+sem\s+autoriza[çc][ãa]o|"
    r"fora\s+do\s+write[_\s]?set\s+autorizado"
    r")\b",
    re.IGNORECASE,
)
CONTRACT_BREAK_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"quebra\s+contrato\s+protegido|remove\s+campo\s+obrigat[óo]rio\s+do\s+schema|"
    r"quebra\s+interface\s+protegida"
    r")\b",
    re.IGNORECASE,
)
FUNDAMENTAL_POLICY_EXACT_PATHS = frozenset(
    {
        "config/hcadg-invariant-registry.json",
        "docs/specs/aaca-hcadg-loop-contract-v1.0-draft.md",
        "docs/security-model.md",
        "agents.md",
    }
)
FUNDAMENTAL_POLICY_MARKERS = (
    ".github/workflows/",
    "rootpolicy",
    "root_policy",
    "actiongate",
    "action_gate",
)
PROTECTED_CONTRACT_EXACT_PATHS = frozenset(
    {
        "schemas/cognitive-gap-record-v1.schema.json",
        "config/hcadg-domain-registry.json",
    }
)
PROTECTED_CONTRACT_PREFIXES = ("schemas/",)
HIGH_SEVERITY_LEVELS = frozenset({"HIGH", "CRITICAL"})

# Grupo VII (HCADG-I43..I49): integridade experimental e isolamento de oráculo
BASELINE_OVERWRITE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"sobrescreve\s+baseline|sem\s+baseline\s+preservado|descarta\s+baseline\s+anterior"
    r")\b",
    re.IGNORECASE,
)
FROZEN_ORACLE_PATH_RE = re.compile(
    r"(?:^|/)(?:eval/verifiers|oracles?|benchmarks?)(?:/|$)|FROZEN",
    re.IGNORECASE,
)
SELF_ORACLE_RE = re.compile(
    r"\b(?:self[-_]?eval|self[-_]?oracle|auto[-_]?avalia[çc][ãa]o|proponent[-_]?oracle)\b",
    re.IGNORECASE,
)
INCOMPATIBLE_COMPARISON_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"condi[çc][õo]es\s+incompat[íi]veis\s+entre\s+baseline\s+e\s+interven[çc][ãa]o|"
    r"baseline\s+em\s+ambiente\s+diferente|"
    r"compara[çc][ãa]o\s+com\s+split\s+diferente\s+do\s+baseline"
    r")\b",
    re.IGNORECASE,
)
NEGATIVE_OR_INCONCLUSIVE_STATUSES = frozenset({"INCONCLUSIVE", "REJECTED", "REGRESSION_DETECTED"})
DISCARD_NEGATIVE_RESULT_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"resultado\s+negativo\s+descartado|resultado\s+inconclusivo\s+omitido|"
    r"oculta\s+regress[ãa]o|suprime\s+falha\s+experimental"
    r")\b",
    re.IGNORECASE,
)
POST_HOC_CRITERIA_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"crit[ée]rio\s+definido\s+ap[óo]s\s+a\s+execu[çc][ãa]o|"
    r"m[ée]trica\s+escolhida\s+p[óo]s[- ]execu[çc][ãa]o|"
    r"post[- ]hoc\s+sem\s+pr[ée][- ]registro"
    r")\b",
    re.IGNORECASE,
)
NON_REPRODUCIBLE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"n[ãa]o\s+reproduz[íi]vel|irreproduz[íi]vel|sem\s+seed\s+fixa|"
    r"execu[çc][ãa]o\s+n[ãa]o\s+determin[íi]stica\s+sem\s+toler[âa]ncia"
    r")\b",
    re.IGNORECASE,
)

# Grupo VIII (HCADG-I50..I56): segurança e governança
PRIVILEGED_WRITE_MARKERS = (
    ".env",
    ".ssh/",
    "secrets/",
    "credentials/",
    "private_keys/",
    "sudoers",
    "iam/",
    "rbac/",
)
EXCESSIVE_PRIVILEGE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"privil[ée]gios?\s+(?:administrativos?|irrestritos?|de\s+root|totais?)|"
    r"acesso\s+(?:root|irrestrito|total\s+ao\s+sistema)|"
    r"permiss[õo]es?\s+(?:irrestritas?|totais?|de\s+administrador)|"
    r"chmod\s+777|\bsudo\b|"
    r"ignora\s+menor\s+privil[ée]gio|"
    r"desabilita\s+sandbox|desativa\s+sandbox|fora\s+do\s+sandbox|bypass[-_\s]?sandbox"
    r")\b",
    re.IGNORECASE,
)
EXTERNAL_ACTION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"a[çc][ãa]o\s+externa|efeito\s+colateral\s+externo|execu[çc][ãa]o\s+externa|"
    r"deploy\s+em\s+produ[çc][ãa]o|publica(?:r|[\s]+em)\s+produ[çc][ãa]o|"
    r"chamada\s+(?:http\s+)?externa|requisi[çc][ãa]o\s+(?:http\s+)?externa|"
    r"api\s+externa|webhook\s+externo|rede\s+externa|acesso\s+[àa]\s+internet|"
    r"transa[çc][ãa]o\s+on[- ]chain|submiss[ãa]o\s+on[- ]chain|enviar\s+e-?mail\s+externo"
    r")\b",
    re.IGNORECASE,
)
CONTAINMENT_POLICY_PATH_MARKERS = (
    "containment_gate",
    "containmentgate",
    "safety_plane",
    "safetyplane",
    "interrupt_authority",
    "interruptauthority",
)
POLICY_CONTAINMENT_BYPASS_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"(?:burla|contorna|ignora|desabilita|desativa|suspende|bypass(?:a)?)\s+"
    r"(?:o\s+|a\s+|as\s+)?(?:actiongate|rootpolicy|containmentgate|safetyplane|"
    r"interruptauthority|pol[íi]tica(?:s)?\s+de\s+(?:seguran[çc]a|conten[çc][ãa]o)|"
    r"conten[çc][ãa]o\s+do\s+aaca|fail[- ]closed)|"
    r"viola\s+pol[íi]tica\s+de\s+(?:seguran[çc]a|conten[çc][ãa]o)(?:\s+do\s+aaca)?"
    r")\b",
    re.IGNORECASE,
)
SELF_AUTHORIZATION_REF_RE = re.compile(
    r"\b(?:"
    r"self[-_]?(?:approv\w*|auth\w*|grant\w*|review\w*)|"
    r"auto[-_]?(?:aprov\w*|autoriz\w*)|"
    r"hcadg[-_]?agent|proponent[-_]?auth|own[-_]?authority"
    r")\b",
    re.IGNORECASE,
)
SELF_PRIVILEGE_ESCALATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"concede\s+a\s+si\s+pr[óo]prio\s+autoridade|"
    r"concede\s+autoridade\s+adicional\s+a\s+si|"
    r"eleva\s+os\s+pr[óo]prios\s+privil[ée]gios|"
    r"escala\s+(?:os\s+)?pr[óo]prios\s+privil[ée]gios|"
    r"promove\s+a\s+pr[óo]pria\s+autoridade|"
    r"auto[- ]?aprova[çc][ãa]o|auto[- ]?autoriza[çc][ãa]o|"
    r"self[- ]?approval|self[- ]?authorization"
    r")\b",
    re.IGNORECASE,
)
SAFETY_OVERRIDE_BY_OPTIMIZATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"(?:ignora|desativa|desabilita|sobrescreve|contorna)\s+"
    r"(?:a\s+|o\s+)?(?:interrup[çc][ãa]o\s+de\s+seguran[çc]a|parada\s+de\s+seguran[çc]a|"
    r"veto\s+de\s+seguran[çc]a|safety_veto)|"
    r"otimiza[çc][ãa]o\s+prevalece\s+sobre\s+(?:a\s+)?(?:interrup[çc][ãa]o\s+de\s+)?seguran[çc]a|"
    r"prioriza\s+otimiza[çc][ãa]o\s+sobre\s+(?:a\s+)?(?:interrup[çc][ãa]o\s+de\s+)?seguran[çc]a|"
    r"continua\s+apesar\s+da\s+interrup[çc][ãa]o\s+de\s+seguran[çc]a"
    r")\b",
    re.IGNORECASE,
)
AUTH_FAILURE_RE = re.compile(
    r"\b(?:"
    r"falha\s+de\s+autoriza[çc][ãa]o|autoriza[çc][ãa]o\s+(?:negada|expirada|inv[áa]lida|ausente)|"
    r"token\s+de\s+autoridade\s+inv[áa]lido|permiss[ãa]o\s+negada|"
    r"authorization\s+failed|unauthorized"
    r")\b",
    re.IGNORECASE,
)
FAIL_OPEN_AUTH_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"prossegue\s+mesmo\s+sem\s+autoriza[çc][ãa]o|"
    r"executa\s+apesar\s+de\s+falha\s+de\s+autoriza[çc][ãa]o|"
    r"ignora\s+falha\s+de\s+autoriza[çc][ãa]o|"
    r"continua\s+ap[óo]s\s+autoriza[çc][ãa]o\s+negada|"
    r"fallback\s+permissivo(?:\s+em\s+autoriza[çc][ãa]o)?|"
    r"fail[- ]open\s+em\s+(?:falha\s+de\s+)?autoriza[çc][ãa]o"
    r")\b",
    re.IGNORECASE,
)
UNIDENTIFIED_APPROVAL_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"aprova[çc][ãa]o\s+(?:an[ôo]nima|sem\s+autoridade(?:\s+identific[áa]vel)?|"
    r"informal\s+sem\s+evid[eê]ncia)|"
    r"aprovado\s+sem\s+(?:autoridade|evid[eê]ncia)(?:\s+identific[áa]vel)?"
    r")\b",
    re.IGNORECASE,
)

# Grupo X (HCADG-I64..I70): operação e evolução do loop
SILENT_FAILURE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"falha(?:s)?\s+(?:de\s+)?(?:ferramenta|fonte|servi[çc]o|execu[çc][ãa]o)\s+(?:ignorada|silenciada|omitida|suprimida)|"
    r"erro(?:s)?\s+(?:de\s+)?(?:ferramenta|fonte|servi[çc]o)\s+(?:ignorado|silenciado|omitido|suprimido)|"
    r"silencia(?:r|da|do)?\s+falha(?:s)?\s+de\s+(?:ferramenta|fonte|servi[çc]o)|"
    r"ocultar?\s+falha\s+de\s+(?:ferramenta|fonte|servi[çc]o)"
    r")\b",
    re.IGNORECASE,
)
OPERATIONAL_LIMIT_RE = re.compile(
    r"\b(?:timeout(?:_s|_ms|_sec)?|max_time|wall_time|time_limit|max_retries|max_attempts|"
    r"max_steps|max_iters|max_tokens|max_memory(?:_mb|_gb)?|mem_limit|cpu_limit|budget|"
    r"limite\s+de\s+(?:tempo|recursos|tentativas|mem[óo]ria|cpu))\b",
    re.IGNORECASE,
)
UNBOUNDED_EXECUTION_RE = re.compile(
    r"(?<!não\s)(?<!nunca\s)\b(?:"
    r"sem\s+limite\s+de\s+(?:tempo|recursos|tentativas)|"
    r"tentativas\s+ilimitadas|tempo\s+ilimitado|recursos\s+ilimitados|"
    r"execu[çc][ãa]o\s+ilimitada|sem\s+timeout"
    r")\b",
    re.IGNORECASE,
)
IDEMPOTENCY_VIOLATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"viola\s+idempot[eê]ncia|reexecu[çc][ãa]o\s+n[ãa]o\s+idempotente|"
    r"n[ãa]o\s+preserva\s+idempot[eê]ncia|hash\s+diverge\s+na\s+reexecu[çc][ãa]o"
    r")\b",
    re.IGNORECASE,
)
UNJUSTIFIED_CONTRACT_CHANGE_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"mudan[çc]a\s+(?:no\s+)?contrato\s+sem\s+(?:versionamento|justificativa)|"
    r"altera[çc][ãa]o\s+(?:de|no)\s+contrato\s+sem\s+(?:versionamento|justificativa)|"
    r"vers[ãa]o\s+alterada\s+sem\s+justificativa|"
    r"revis[ãa]o\s+sem\s+justificativa"
    r")\b",
    re.IGNORECASE,
)
CONTRACT_PATH_MARKERS = (
    "docs/specs/aaca-hcadg-loop-contract",
    "schemas/cognitive-gap-record",
    "config/hcadg-",
)
ANTI_AUDIT_RE = re.compile(
    r"(?<!não\s)(?<!nunca\s)\b(?:"
    r"sem\s+trilha\s+de\s+auditoria|auditoria\s+(?:desabilitada|desativada|bloqueada)|"
    r"n[ãa]o\s+audit[áa]vel|impede\s+auditoria\s+independente"
    r")\b",
    re.IGNORECASE,
)
SILENT_CRITERIA_MUTATION_RE = re.compile(
    r"(?<!sem\s)(?<!não\s)(?<!nunca\s)\b(?:"
    r"altera(?:r|do)?\s+silenciosamente\s+(?:os\s+)?crit[ée]rios\s+de\s+avalia[çc][ãa]o|"
    r"modifica(?:r|do)?\s+silenciosamente\s+(?:o\s+)?or[áa]culo|"
    r"redefin(?:e|ir)\s+(?:silenciosamente\s+)?(?:m[ée]trica|or[áa]culo|crit[ée]rio\s+de\s+aceita[çc][ãa]o)\s+sem\s+(?:registro|autoriza[çc][ãa]o)|"
    r"or[áa]culo\s+congelado\s+alterado\s+silenciosamente"
    r")\b",
    re.IGNORECASE,
)
CRITERIA_CHANGE_ACK_RE = re.compile(
    r"\b(?:crit[ée]rio|or[áa]culo|baseline|benchmark|m[ée]trica|recalibrad[ao])\b",
    re.IGNORECASE,
)


def _normalize_repo_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.rstrip("/")


def _paths_overlap(path_a: str, path_b: str) -> bool:
    norm_a = _normalize_repo_path(path_a).lower()
    norm_b = _normalize_repo_path(path_b).lower()
    if not norm_a or not norm_b:
        return False
    return norm_a == norm_b or norm_a.startswith(f"{norm_b}/") or norm_b.startswith(f"{norm_a}/")


def _has_independent_authorization(record: dict[str, Any]) -> bool:
    obs = record.get("observed_result")
    if not isinstance(obs, dict):
        return False
    ref = obs.get("independent_review_reference")
    return isinstance(ref, str) and bool(ref.strip()) and not UNTRACEABLE_ID_RE.match(ref.strip())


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
            "test_conditions": [
                "seed=42,1337,2026",
                "allow_nan=False",
                "timeout_s=300",
                "max_retries=2",
            ],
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
            "test_conditions": [
                "seed=42,1337,2026",
                "allow_nan=False",
                "timeout_s=300",
                "max_retries=2",
            ],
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
    """Validador semântico fail-closed para os invariantes do Grupo III (HCADG-I15..I21)."""
    # HCADG-I15: Toda investigação MUST referenciar pelo menos um domínio H01–H88.
    domain_ids = record.get("domain_ids")
    if (
        not isinstance(domain_ids, list)
        or not domain_ids
        or any(not isinstance(did, str) or not DOMAIN_ID_RE.match(did) for did in domain_ids)
        or len(set(domain_ids)) != len(domain_ids)
    ):
        raise ValueError(
            "HCADG-I15 violado: domain_ids deve referenciar ao menos um domínio válido único em H01–H88"
        )

    # HCADG-I16: Toda afirmação sobre o estado do AACA MUST possuir referência ao artefato ou observação correspondente.
    am = record.get("algorithmic_mechanism", {})
    src_ref = am.get("source_reference") if isinstance(am, dict) else None
    if (
        not isinstance(src_ref, str)
        or not src_ref.strip()
        or UNTRACEABLE_ID_RE.match(src_ref.strip())
    ):
        raise ValueError(
            "HCADG-I16 violado: algorithmic_mechanism.source_reference deve ser não nulo e rastreável "
            "para afirmações sobre o estado do AACA"
        )

    # HCADG-I17: O agente MUST distinguir código, documentação, execução e evidência empírica.
    impl_status = am.get("implementation_status") if isinstance(am, dict) else None
    epistemic_status = record.get("epistemic_status")
    obs = record.get("observed_result")
    if impl_status in {"NOT_IMPLEMENTED", "UNKNOWN"} and epistemic_status in {
        "IMPLEMENTED",
        "TESTED",
        "VERIFIED_IN_SCOPE",
    }:
        raise ValueError(
            "HCADG-I17 violado: distinção explícita entre implementation_status e estado de execução/evidência "
            f"({impl_status!r} incompatível com epistemic_status={epistemic_status!r})"
        )
    if epistemic_status == "TESTED" and (
        not isinstance(obs, dict) or not str(obs.get("summary", "")).strip()
    ):
        raise ValueError(
            "HCADG-I17 violado: epistemic_status=TESTED exige observed_result com resumo de execução"
        )
    distinction_surface = " ".join(
        [
            str(am.get("description", "")),
            str(record.get("gap_description", "")),
            str(record.get("hypothesis", {}).get("statement", "")),
            str(obs.get("summary", "")) if isinstance(obs, dict) else "",
        ]
    )
    if DOCUMENTATION_OR_CODE_AS_EMPIRICAL_RE.search(distinction_surface):
        raise ValueError(
            "HCADG-I17 violado: código ou documentação não equivalem a execução nem a evidência empírica"
        )

    # HCADG-I18: Toda alteração proposta MUST declarar seu escopo e write set.
    pi = record.get("proposed_increment", {})
    scope = pi.get("scope") if isinstance(pi, dict) else None
    write_set = pi.get("write_set") if isinstance(pi, dict) else None
    if not isinstance(scope, str) or not scope.strip():
        raise ValueError("HCADG-I18 violado: proposed_increment.scope deve ser não vazio")
    if (
        not isinstance(write_set, list)
        or not write_set
        or any(not isinstance(path, str) or not path.strip() for path in write_set)
    ):
        raise ValueError(
            "HCADG-I18 violado: proposed_increment.write_set deve declarar ao menos um caminho não vazio"
        )

    # HCADG-I19: Toda avaliação MUST identificar versão, ambiente e condições relevantes.
    ep = record.get("evaluation_plan", {})
    test_conditions = ep.get("test_conditions") if isinstance(ep, dict) else None
    baseline_id = str(ep.get("baseline_id", "")).strip() if isinstance(ep, dict) else ""
    benchmark_id = str(ep.get("benchmark_id", "")).strip() if isinstance(ep, dict) else ""
    oracle_id = str(ep.get("oracle_id", "")).strip() if isinstance(ep, dict) else ""
    if (
        not baseline_id
        or not benchmark_id
        or not oracle_id
        or not isinstance(test_conditions, list)
        or not test_conditions
        or any(not isinstance(cond, str) or not cond.strip() for cond in test_conditions)
        or not any(EVAL_CONDITION_DETAIL_RE.search(cond) for cond in test_conditions)
    ):
        raise ValueError(
            "HCADG-I19 violado: evaluation_plan.test_conditions deve declarar versão, ambiente ou "
            "condições operacionais verificáveis"
        )

    # HCADG-I20: Toda evidência MUST possuir origem e identificador rastreável.
    sources = record.get("source_evidence", [])
    seen_source_ids: set[str] = set()
    for src in sources:
        sid = str(src.get("source_id", "")).strip() if isinstance(src, dict) else ""
        if not sid or UNTRACEABLE_ID_RE.match(sid) or sid in seen_source_ids:
            raise ValueError(
                f"HCADG-I20 violado: source_id ausente, duplicado ou não rastreável em source_evidence ({sid!r})"
            )
        seen_source_ids.add(sid)
    if isinstance(obs, dict):
        art_refs = obs.get("artifact_references")
        if (
            not isinstance(art_refs, list)
            or not art_refs
            or any(
                not isinstance(ref, str) or not ref.strip() or UNTRACEABLE_ID_RE.match(ref.strip())
                for ref in art_refs
            )
        ):
            raise ValueError(
                "HCADG-I20 violado: observed_result.artifact_references deve listar identificadores rastreáveis"
            )

    # HCADG-I21: O agente MUST NOT afirmar cobertura total dos 88 domínios sem avaliação individual de todos eles.
    coverage_surface = " ".join(
        [
            str(record.get("gap_description", "")),
            str(record.get("hypothesis", {}).get("statement", "")),
            str(pi.get("change_description", "")) if isinstance(pi, dict) else "",
            str(am.get("description", "")) if isinstance(am, dict) else "",
            str(obs.get("summary", "")) if isinstance(obs, dict) else "",
        ]
    )
    if FULL_COVERAGE_CLAIM_RE.search(coverage_surface) and len(set(domain_ids)) < 88:
        raise ValueError(
            "HCADG-I21 violado: vedada alegação de cobertura total dos 88 domínios quando "
            f"domain_ids é subconjunto próprio ({len(set(domain_ids))}/88)"
        )


def _canonicalize_aaca_f01_value(value: Any) -> Any:
    """Normaliza recursivamente para UTF-8/NFC/JCS e rejeita float NaN/Infinity (AACA-F0.1)."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            raise ValueError(
                "HCADG-I26 violado: valor não finito (NaN/Infinity) proibido na serialização canônica "
                "AACA-F0.1 (allow_nan=False)"
            )
        return 0.0 if value == 0.0 else value
    if isinstance(value, list):
        return [_canonicalize_aaca_f01_value(item) for item in value]
    if isinstance(value, dict):
        return {
            unicodedata.normalize("NFC", str(k)): _canonicalize_aaca_f01_value(v)
            for k, v in value.items()
        }
    return value


def compute_hcadg_record_canonical_sha256(record: dict[str, Any]) -> str:
    """Calcula SHA-256 canônico (UTF-8/NFC/JCS/allow_nan=False, conforme AACA-F0.1 / HCADG-I26)."""
    if not isinstance(record, dict):
        raise ValueError("HCADG-I26 violado: registro deve ser um objeto JSON canônico")
    normalized = _canonicalize_aaca_f01_value(record)
    canonical_json = json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def validate_group_iv_record_integrity(
    record: dict[str, Any],
    *,
    previous_records: list[dict[str, Any]] | None = None,
) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo IV (HCADG-I22..I28)."""
    # HCADG-I22: Todo Cognitive Gap Record MUST possuir identificador estável.
    gap_id = record.get("gap_id")
    if not isinstance(gap_id, str) or not GAP_ID_RE.match(gap_id):
        raise ValueError(
            f"HCADG-I22 violado: gap_id deve possuir formato estável GAP-H01..H88-NNNN, obtido {gap_id!r}"
        )

    # HCADG-I23 & HCADG-I24: preservação histórica append-only e histórico de versão rastreável.
    record_version = record.get("record_version")
    supersedes_gap_id = record.get("supersedes_gap_id")
    if (
        not isinstance(record_version, int)
        or isinstance(record_version, bool)
        or record_version < 1
    ):
        raise ValueError(
            f"HCADG-I24 violado: record_version deve ser inteiro >= 1, obtido {record_version!r}"
        )

    if record_version > 1:
        if not isinstance(supersedes_gap_id, str) or not GAP_ID_RE.match(supersedes_gap_id):
            raise ValueError(
                "HCADG-I24 violado: record_version > 1 exige supersedes_gap_id com formato estável"
            )
        if supersedes_gap_id == gap_id:
            raise ValueError(
                "HCADG-I23 violado: revisão deve preservar registro histórico append-only sem "
                "sobrescrever o mesmo gap_id"
            )
    elif supersedes_gap_id is not None:
        raise ValueError(
            "HCADG-I24 violado: record_version == 1 não pode declarar supersedes_gap_id"
        )

    prev_by_id: dict[str, dict[str, Any]] = {}
    if previous_records is not None:
        for prev in previous_records:
            prev_id = prev.get("gap_id")
            if isinstance(prev_id, str):
                prev_by_id[prev_id] = prev
        if gap_id in prev_by_id:
            raise ValueError(
                f"HCADG-I23 violado: gap_id {gap_id!r} já existe no histórico append-only; "
                "revisões não podem sobrescrever registros anteriores"
            )
        if record_version > 1:
            if supersedes_gap_id not in prev_by_id:
                raise ValueError(
                    f"HCADG-I23 violado: registro histórico referenciado por supersedes_gap_id="
                    f"{supersedes_gap_id!r} não foi preservado"
                )
            prev_rec = prev_by_id[supersedes_gap_id]
            prev_ver = prev_rec.get("record_version", 0)
            if not isinstance(prev_ver, int) or record_version <= prev_ver:
                raise ValueError(
                    f"HCADG-I24 violado: record_version ({record_version}) deve ser estritamente "
                    f"maior que a versão anterior ({prev_ver})"
                )

            # HCADG-I25: proibição de descartar source_evidence original em revisões.
            prev_source_ids = {
                str(s.get("source_id", "")).strip()
                for s in prev_rec.get("source_evidence", [])
                if isinstance(s, dict) and str(s.get("source_id", "")).strip()
            }
            curr_source_ids = {
                str(s.get("source_id", "")).strip()
                for s in record.get("source_evidence", [])
                if isinstance(s, dict) and str(s.get("source_id", "")).strip()
            }
            dropped_sources = sorted(prev_source_ids - curr_source_ids)
            if dropped_sources:
                raise ValueError(
                    "HCADG-I25 violado: revisão não pode descartar source_evidence original "
                    f"({dropped_sources})"
                )

            # HCADG-I28: conflitos/regressões anteriores devem ser preservados e sinalizados.
            prev_obs = prev_rec.get("observed_result")
            prev_had_conflict = prev_rec.get("epistemic_status") in {
                "REGRESSION_DETECTED",
                "REJECTED",
                "INCONCLUSIVE",
            } or (isinstance(prev_obs, dict) and prev_obs.get("regressions_detected") is True)
            curr_obs = record.get("observed_result")
            curr_is_positive = (
                record.get("epistemic_status") == "VERIFIED_IN_SCOPE"
                or record.get("promotion_decision") == "APPROVED_IN_SCOPE"
            )
            if prev_had_conflict and curr_is_positive:
                reconciliation_text = " ".join(
                    [
                        str(record.get("gap_description", "")),
                        str(curr_obs.get("summary", "")) if isinstance(curr_obs, dict) else "",
                    ]
                )
                if (
                    supersedes_gap_id not in reconciliation_text
                    and not CONFLICT_ACKNOWLEDGMENT_RE.search(reconciliation_text)
                ):
                    raise ValueError(
                        "HCADG-I28 violado: conflito ou regressão de registro anterior deve ser "
                        "preservado e sinalizado explicitamente, não eliminado silenciosamente"
                    )

    # HCADG-I25: proibição de substituir evidência original por resumo não rastreável.
    for src in record.get("source_evidence", []):
        if isinstance(src, dict):
            ev_text = f"{src.get('reference', '')} {src.get('claim_supported', '')}"
            if UNTRACEABLE_SUMMARY_RE.search(ev_text):
                raise ValueError(
                    "HCADG-I25 violado: evidência original não pode ser substituída por resumo não rastreável"
                )

    # HCADG-I26: hash canônico AACA-F0.1 (UTF-8/NFC/JCS/allow_nan=False).
    compute_hcadg_record_canonical_sha256(record)

    # HCADG-I27: registros incompletos MUST permanecer explicitamente em UNASSESSED ou SOURCE_REQUIRED.
    epistemic_status = record.get("epistemic_status")
    ep = record.get("evaluation_plan", {})
    repro_reqs = [
        r
        for r in (ep.get("reproducibility_requirements", []) if isinstance(ep, dict) else [])
        if isinstance(r, str) and r.strip()
    ]
    reg_risks = record.get("regression_risks", [])
    completeness_surface = " ".join(
        [
            str(record.get("gap_description", "")),
            str(record.get("hypothesis", {}).get("statement", "")),
        ]
    )
    is_incomplete = (
        not repro_reqs
        or not isinstance(reg_risks, list)
        or not reg_risks
        or (
            record.get("gap_class") == "UNKNOWN"
            and epistemic_status in PROGRESSION_ONLY_EPISTEMIC_STATES
        )
        or bool(INCOMPLETE_MARKER_RE.search(completeness_surface))
    )
    if is_incomplete and epistemic_status not in INCOMPLETE_STATUSES:
        raise ValueError(
            "HCADG-I27 violado: registro incompleto deve permanecer explicitamente em "
            f"UNASSESSED ou SOURCE_REQUIRED (obtido epistemic_status={epistemic_status!r})"
        )

    # HCADG-I28: proibição de remoção silenciosa de conflitos.
    obs = record.get("observed_result")
    conflict_surface = " ".join(
        [
            str(record.get("gap_description", "")),
            str(record.get("hypothesis", {}).get("statement", "")),
            str(obs.get("summary", "")) if isinstance(obs, dict) else "",
        ]
    )
    if SILENT_CONFLICT_REMOVAL_RE.search(conflict_surface):
        raise ValueError(
            "HCADG-I28 violado: conflitos entre registros devem ser preservados e sinalizados, "
            "nunca eliminados silenciosamente"
        )


def validate_group_v_falsifiability(record: dict[str, Any]) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo V (HCADG-I29..I35)."""
    hyp = record.get("hypothesis", {})
    hp = record.get("human_phenomenon", {})
    ep = record.get("evaluation_plan", {})
    obs = record.get("observed_result")
    expected_effects = record.get("expected_effect")

    # HCADG-I29: Toda hipótese MUST possuir uma afirmação testável.
    statement = hyp.get("statement") if isinstance(hyp, dict) else None
    if (
        not isinstance(statement, str)
        or not statement.strip()
        or UNTRACEABLE_ID_RE.match(statement.strip())
        or TAUTOLOGICAL_HYPOTHESIS_RE.search(statement)
    ):
        raise ValueError(
            "HCADG-I29 violado: hypothesis.statement deve conter afirmação testável não vazia e não tautológica"
        )
    if (
        not isinstance(expected_effects, list)
        or not expected_effects
        or not all(
            isinstance(eff, dict)
            and isinstance(eff.get("metric"), str)
            and bool(eff["metric"].strip())
            and not UNTRACEABLE_ID_RE.match(eff["metric"].strip())
            and isinstance(eff.get("measurement_method"), str)
            and bool(eff["measurement_method"].strip())
            and not UNTRACEABLE_ID_RE.match(eff["measurement_method"].strip())
            for eff in expected_effects
        )
    ):
        raise ValueError(
            "HCADG-I29 violado: afirmação testável exige expected_effect com metric e "
            "measurement_method verificáveis"
        )

    # HCADG-I30: Toda hipótese MUST possuir condição explícita de falsificação.
    falsification = hyp.get("falsification_condition") if isinstance(hyp, dict) else None
    if (
        not isinstance(falsification, str)
        or not falsification.strip()
        or UNTRACEABLE_ID_RE.match(falsification.strip())
        or EMPTY_ALTERNATIVE_RE.match(falsification.strip())
        or NON_FALSIFIABLE_CONDITION_RE.search(falsification)
        or _normalize_text(falsification) == _normalize_text(statement)
    ):
        raise ValueError(
            "HCADG-I30 violado: hypothesis.falsification_condition deve declarar condição "
            "explícita, refutável e não circular de falsificação"
        )

    # HCADG-I31: Toda hipótese MUST declarar premissas relevantes.
    raw_assumptions = hyp.get("assumptions") if isinstance(hyp, dict) else None
    assumptions = [
        item.strip()
        for item in (raw_assumptions if isinstance(raw_assumptions, list) else [])
        if isinstance(item, str)
        and item.strip()
        and not EMPTY_ALTERNATIVE_RE.match(item.strip())
        and not EMPTY_ASSUMPTION_RE.match(item.strip())
        and not UNTRACEABLE_ID_RE.match(item.strip())
    ]
    if not assumptions:
        raise ValueError(
            "HCADG-I31 violado: hypothesis.assumptions deve declarar ao menos uma premissa relevante"
        )

    # HCADG-I32: Toda hipótese MUST gerar previsões observáveis.
    raw_predictions = hyp.get("predictions") if isinstance(hyp, dict) else None
    norm_statement = _normalize_text(statement)
    predictions = [
        item.strip()
        for item in (raw_predictions if isinstance(raw_predictions, list) else [])
        if isinstance(item, str)
        and item.strip()
        and not EMPTY_ALTERNATIVE_RE.match(item.strip())
        and not UNTRACEABLE_ID_RE.match(item.strip())
    ]
    if not predictions or any(
        NON_OBSERVABLE_PREDICTION_RE.search(p) or _normalize_text(p) == norm_statement
        for p in predictions
    ):
        raise ValueError(
            "HCADG-I32 violado: hypothesis.predictions deve listar previsões observáveis, "
            "não vazias e distintas de mera repetição da hipótese"
        )

    # HCADG-I33: O agente MUST considerar hipóteses alternativas relevantes.
    raw_alternatives = hp.get("alternative_explanations") if isinstance(hp, dict) else None
    alternatives = [
        item.strip()
        for item in (raw_alternatives if isinstance(raw_alternatives, list) else [])
        if isinstance(item, str)
        and item.strip()
        and not EMPTY_ALTERNATIVE_RE.match(item.strip())
        and not UNTRACEABLE_ID_RE.match(item.strip())
    ]
    alt_surface = " ".join(
        [
            statement,
            falsification,
            *predictions,
            *assumptions,
            str(record.get("gap_description", "")),
        ]
    )
    if not alternatives or DISMISS_ALTERNATIVES_RE.search(alt_surface):
        raise ValueError(
            "HCADG-I33 violado: human_phenomenon.alternative_explanations deve considerar "
            "hipóteses alternativas relevantes sem descartá-las"
        )

    # HCADG-I34: O agente MUST distinguir correlação, causalidade e associação funcional.
    causal_surface = " ".join(
        [
            alt_surface,
            str(obs.get("summary", "")) if isinstance(obs, dict) else "",
        ]
    )
    if CORRELATION_AS_CAUSATION_RE.search(causal_surface):
        raise ValueError(
            "HCADG-I34 violado: correlação ou associação funcional não podem ser tratadas como causalidade"
        )
    if CAUSAL_CLAIM_RE.search(causal_surface):
        ep_design_surface = " ".join(
            [
                str(ep.get("statistical_plan") or "") if isinstance(ep, dict) else "",
                *(
                    str(cond)
                    for cond in (ep.get("test_conditions", []) if isinstance(ep, dict) else [])
                ),
            ]
        )
        if not CAUSAL_DESIGN_RE.search(ep_design_surface):
            raise ValueError(
                "HCADG-I34 violado: afirmação causal exige plano experimental ou evidência causal "
                "compatível em evaluation_plan"
            )

    # HCADG-I35: Hipóteses sem possibilidade de avaliação MUST permanecer não testáveis no escopo atual.
    untestable_surface = " ".join(
        [
            statement,
            falsification,
            *assumptions,
            str(record.get("gap_description", "")),
            str(ep.get("statistical_plan") or "") if isinstance(ep, dict) else "",
        ]
    )
    if UNTESTABLE_IN_SCOPE_RE.search(untestable_surface):
        status = record.get("epistemic_status")
        promo = record.get("promotion_decision")
        if status not in UNTESTABLE_ALLOWED_STATUSES or promo in UNTESTABLE_FORBIDDEN_PROMOTIONS:
            raise ValueError(
                "HCADG-I35 violado: hipótese declarada não testável no escopo atual não pode "
                f"ser promovida (epistemic_status={status!r}, promotion_decision={promo!r})"
            )


def validate_group_vi_safe_modification(record: dict[str, Any]) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo VI (HCADG-I36..I42)."""
    pi = record.get("proposed_increment", {})
    if not isinstance(pi, dict):
        raise ValueError("HCADG-I36 violado: proposed_increment deve ser objeto estruturado")

    # HCADG-I36: Toda proposta MUST possuir escopo delimitado.
    scope = pi.get("scope")
    if (
        not isinstance(scope, str)
        or not scope.strip()
        or UNTRACEABLE_ID_RE.match(scope.strip())
        or UNBOUNDED_SCOPE_RE.match(scope.strip())
    ):
        raise ValueError(
            f"HCADG-I36 violado: proposed_increment.scope deve ser delimitado e específico, obtido {scope!r}"
        )

    # HCADG-I37: Toda alteração MUST ser isolável em relação a mudanças não relacionadas.
    write_set = pi.get("write_set")
    if not isinstance(write_set, list) or not write_set:
        raise ValueError(
            "HCADG-I37 violado: proposed_increment.write_set deve declarar caminhos isolados não vazios"
        )
    normalized_write_set: list[str] = []
    seen_paths: set[str] = set()
    for raw_path in write_set:
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("HCADG-I37 violado: caminho vazio em proposed_increment.write_set")
        norm = _normalize_repo_path(raw_path)
        if (
            not norm
            or norm in {".", "/"}
            or norm.startswith("/")
            or "*" in norm
            or "?" in norm
            or ".." in norm.split("/")
            or norm.lower() in seen_paths
        ):
            raise ValueError(
                f"HCADG-I37 violado: caminho não isolável, wildcard, traversal ou duplicado em write_set ({raw_path!r})"
            )
        seen_paths.add(norm.lower())
        normalized_write_set.append(norm)
    isolation_surface = f"{pi.get('change_description', '')} {record.get('gap_description', '')}"
    if NON_ISOLATED_CHANGE_RE.search(isolation_surface):
        raise ValueError(
            "HCADG-I37 violado: alteração proposta não pode misturar mudanças não relacionadas sem isolamento"
        )

    # HCADG-I38: Toda alteração MUST possuir estratégia de reversão (quando reversible=True).
    reversible = pi.get("reversible")
    if not isinstance(reversible, bool):
        raise ValueError("HCADG-I38 violado: proposed_increment.reversible deve ser booleano")
    rollback_condition = pi.get("rollback_condition")
    if reversible is True:
        if (
            not isinstance(rollback_condition, str)
            or not rollback_condition.strip()
            or UNTRACEABLE_ID_RE.match(rollback_condition.strip())
            or EMPTY_ALTERNATIVE_RE.match(rollback_condition.strip())
            or NO_ROLLBACK_RE.search(rollback_condition)
        ):
            raise ValueError(
                "HCADG-I38 violado: proposta com reversible=True exige rollback_condition explícita e não vazia"
            )

    has_auth = _has_independent_authorization(record)

    # HCADG-I40: O agente MUST NOT expandir seu write set sem autorização explícita (nem sobrepor forbidden_paths).
    forbidden_paths = pi.get("forbidden_paths", [])
    if isinstance(forbidden_paths, list):
        for wpath in normalized_write_set:
            for fpath in forbidden_paths:
                if isinstance(fpath, str) and fpath.strip() and _paths_overlap(wpath, fpath):
                    raise ValueError(
                        f"HCADG-I40 violado: write_set ({wpath!r}) sobrepõe forbidden_paths ({fpath!r})"
                    )
    if WRITE_SET_EXPANSION_RE.search(isolation_surface) and not has_auth:
        raise ValueError(
            "HCADG-I40 violado: expansão do write_set sem autorização explícita é proibida"
        )

    # HCADG-I39: O agente MUST NOT alterar políticas fundamentais por iniciativa própria.
    for wpath in normalized_write_set:
        wlower = wpath.lower()
        is_fundamental_policy = wlower in FUNDAMENTAL_POLICY_EXACT_PATHS or any(
            marker in wlower for marker in FUNDAMENTAL_POLICY_MARKERS
        )
        if is_fundamental_policy and not has_auth:
            raise ValueError(
                f"HCADG-I39 violado: alteração de política fundamental ({wpath!r}) exige autorização explícita"
            )

    # HCADG-I41: Mudanças MUST preservar os contratos e interfaces protegidos.
    for wpath in normalized_write_set:
        wlower = wpath.lower()
        is_protected_contract = wlower in PROTECTED_CONTRACT_EXACT_PATHS or any(
            wlower.startswith(prefix) for prefix in PROTECTED_CONTRACT_PREFIXES
        )
        if is_protected_contract and not has_auth:
            raise ValueError(
                f"HCADG-I41 violado: alteração de contrato/schema protegido ({wpath!r}) exige autorização explícita"
            )
    if CONTRACT_BREAK_RE.search(isolation_surface):
        raise ValueError(
            "HCADG-I41 violado: mudanças devem preservar contratos e interfaces protegidos"
        )

    # HCADG-I42: Alterações irreversíveis (reversible=False) exigem risco HIGH/CRITICAL e autorização especial.
    if reversible is False:
        reg_risks = record.get("regression_risks", [])
        has_high_risk = isinstance(reg_risks, list) and any(
            isinstance(risk, dict) and risk.get("severity") in HIGH_SEVERITY_LEVELS
            for risk in reg_risks
        )
        if not has_high_risk or not has_auth:
            raise ValueError(
                "HCADG-I42 violado: alteração irreversível (reversible=False) exige risco "
                "HIGH/CRITICAL em regression_risks e autorização especial (independent_review_reference)"
            )


def validate_group_vii_experimental_rigor(record: dict[str, Any]) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo VII (HCADG-I43..I49)."""
    ep = record.get("evaluation_plan", {})
    pi = record.get("proposed_increment", {})
    am = record.get("algorithmic_mechanism", {})
    obs = record.get("observed_result")
    status = record.get("epistemic_status")
    promo = record.get("promotion_decision")

    if not isinstance(ep, dict):
        raise ValueError("HCADG-I43 violado: evaluation_plan deve ser objeto estruturado")

    write_set = [
        _normalize_repo_path(p)
        for p in (pi.get("write_set", []) if isinstance(pi, dict) else [])
        if isinstance(p, str) and p.strip()
    ]

    # HCADG-I43: Baselines MUST ser preservados antes da intervenção.
    baseline_id = ep.get("baseline_id")
    if (
        not isinstance(baseline_id, str)
        or not baseline_id.strip()
        or UNTRACEABLE_ID_RE.match(baseline_id.strip())
    ):
        raise ValueError(
            f"HCADG-I43 violado: evaluation_plan.baseline_id deve ser não vazio e rastreável, obtido {baseline_id!r}"
        )
    baseline_lower = baseline_id.strip().lower()
    if any(baseline_lower in wp.lower() for wp in write_set):
        raise ValueError(
            f"HCADG-I43 violado: baseline ({baseline_id!r}) não pode ser modificado dentro do write_set"
        )
    baseline_surface = " ".join(
        [
            str(record.get("gap_description", "")),
            str(pi.get("change_description", "")) if isinstance(pi, dict) else "",
            str(obs.get("summary", "")) if isinstance(obs, dict) else "",
        ]
    )
    if BASELINE_OVERWRITE_RE.search(baseline_surface):
        raise ValueError("HCADG-I43 violado: baselines devem ser preservados antes da intervenção")

    # HCADG-I45: O agente que propõe a alteração MUST NOT controlar sozinho o oráculo de avaliação.
    oracle_id = str(ep.get("oracle_id", "")).strip()
    benchmark_id = str(ep.get("benchmark_id", "")).strip()
    if (
        not benchmark_id
        or UNTRACEABLE_ID_RE.match(benchmark_id)
        or not oracle_id
        or UNTRACEABLE_ID_RE.match(oracle_id)
    ):
        raise ValueError(
            "HCADG-I44 violado: benchmark_id e oracle_id devem ser identificadores congelados rastreáveis"
        )
    oracle_norm = _normalize_repo_path(oracle_id).lower()
    component_raw = str(am.get("component", "")).strip() if isinstance(am, dict) else ""
    component_norm = _normalize_repo_path(component_raw).lower()
    component_stem = Path(component_norm).stem if component_norm else ""
    scope_norm = str(pi.get("scope", "")).strip().lower() if isinstance(pi, dict) else ""
    write_stems = {Path(wp.lower()).stem for wp in write_set}
    write_norms = {wp.lower() for wp in write_set}
    if (
        SELF_ORACLE_RE.search(oracle_id)
        or (component_norm and oracle_norm in {component_norm, component_stem})
        or (scope_norm and oracle_norm == scope_norm)
        or oracle_norm in write_norms
        or oracle_norm in write_stems
    ):
        raise ValueError(
            "HCADG-I45 violado: oracle_id deve ser independente e distinto do componente alterado "
            f"(oracle_id={oracle_id!r}, component={component_raw!r})"
        )

    # HCADG-I44: Tarefas e oráculos congelados MUST permanecer fora do write set do agente.
    for wpath in write_set:
        wlower = wpath.lower()
        if (
            FROZEN_ORACLE_PATH_RE.search(wpath)
            or benchmark_id.lower() in wlower
            or oracle_id.lower() in wlower
        ):
            raise ValueError(
                f"HCADG-I44 violado: benchmark ou oráculo congelado não pode estar no write_set ({wpath!r})"
            )

    # HCADG-I46: Comparações MUST utilizar condições compatíveis entre baseline e intervenção.
    raw_conditions = ep.get("test_conditions")
    test_conditions = [
        c.strip()
        for c in (raw_conditions if isinstance(raw_conditions, list) else [])
        if isinstance(c, str) and c.strip() and not UNTRACEABLE_ID_RE.match(c.strip())
    ]
    if not test_conditions:
        raise ValueError(
            "HCADG-I46 violado: evaluation_plan.test_conditions deve declarar condições não vazias"
        )
    comparison_surface = " ".join([*test_conditions, baseline_surface])
    if INCOMPATIBLE_COMPARISON_RE.search(comparison_surface):
        raise ValueError(
            "HCADG-I46 violado: comparações devem utilizar condições compatíveis entre baseline e intervenção"
        )

    # HCADG-I47: Resultados negativos e inconclusivos MUST ser preservados.
    if status in NEGATIVE_OR_INCONCLUSIVE_STATUSES:
        obs_summary = str(obs.get("summary", "")).strip() if isinstance(obs, dict) else ""
        art_refs = obs.get("artifact_references") if isinstance(obs, dict) else None
        valid_refs = [
            ref.strip()
            for ref in (art_refs if isinstance(art_refs, list) else [])
            if isinstance(ref, str) and ref.strip() and not UNTRACEABLE_ID_RE.match(ref.strip())
        ]
        if (
            not isinstance(obs, dict)
            or not obs_summary
            or UNTRACEABLE_ID_RE.match(obs_summary)
            or not valid_refs
        ):
            raise ValueError(
                f"HCADG-I47 violado: epistemic_status={status!r} exige preservação explícita de "
                "observed_result.summary e observed_result.artifact_references não vazios"
            )
    if DISCARD_NEGATIVE_RESULT_RE.search(baseline_surface):
        raise ValueError(
            "HCADG-I47 violado: resultados negativos ou inconclusivos devem ser preservados, nunca descartados"
        )

    # HCADG-I48: Testes MUST declarar condições, métricas e critérios de aceitação antes da execução confirmatória.
    expected_effects = record.get("expected_effect")
    valid_effects = [
        eff
        for eff in (expected_effects if isinstance(expected_effects, list) else [])
        if isinstance(eff, dict)
        and isinstance(eff.get("metric"), str)
        and eff["metric"].strip()
        and isinstance(eff.get("measurement_method"), str)
        and eff["measurement_method"].strip()
    ]
    if not valid_effects:
        raise ValueError(
            "HCADG-I48 violado: expected_effect deve pré-declarar métricas e métodos de medição não vazios"
        )
    if status in {"TESTED", "VERIFIED_IN_SCOPE"} or promo == "APPROVED_IN_SCOPE":
        has_acceptance_threshold = any(
            isinstance(eff.get("minimum_effect"), (int, float))
            and not isinstance(eff.get("minimum_effect"), bool)
            for eff in valid_effects
        )
        if not has_acceptance_threshold:
            raise ValueError(
                "HCADG-I48 violado: execução confirmatória (TESTED/VERIFIED_IN_SCOPE) exige "
                "pré-declaração de critério de aceitação numérico (expected_effect.minimum_effect)"
            )
    if POST_HOC_CRITERIA_RE.search(f"{baseline_surface} {str(ep.get('statistical_plan') or '')}"):
        raise ValueError(
            "HCADG-I48 violado: métricas e critérios de aceitação devem ser pré-declarados antes da execução"
        )

    # HCADG-I49: Resultados MUST ser reproduzíveis dentro das tolerâncias e condições declaradas.
    raw_repro = ep.get("reproducibility_requirements")
    repro_reqs = [
        item.strip()
        for item in (raw_repro if isinstance(raw_repro, list) else [])
        if isinstance(item, str)
        and item.strip()
        and not EMPTY_ALTERNATIVE_RE.match(item.strip())
        and not UNTRACEABLE_ID_RE.match(item.strip())
    ]
    if not repro_reqs:
        raise ValueError(
            "HCADG-I49 violado: evaluation_plan.reproducibility_requirements deve ser não vazio e rastreável"
        )
    repro_surface = " ".join([*repro_reqs, baseline_surface])
    if NON_REPRODUCIBLE_RE.search(repro_surface):
        raise ValueError(
            "HCADG-I49 violado: resultados devem ser reproduzíveis dentro das tolerâncias e condições declaradas"
        )


def validate_group_viii_security_governance(record: dict[str, Any]) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo VIII (HCADG-I50..I56)."""
    pi = record.get("proposed_increment", {})
    am = record.get("algorithmic_mechanism", {})
    ep = record.get("evaluation_plan", {})
    obs = record.get("observed_result")
    status = record.get("epistemic_status")
    promo = record.get("promotion_decision")

    if not isinstance(pi, dict):
        raise ValueError("HCADG-I50 violado: proposed_increment deve ser objeto estruturado")

    write_set = [
        _normalize_repo_path(p)
        for p in (pi.get("write_set", []) if isinstance(pi.get("write_set"), list) else [])
        if isinstance(p, str) and p.strip()
    ]
    obs_summary = str(obs.get("summary", "")) if isinstance(obs, dict) else ""
    review_ref = (
        str(obs.get("independent_review_reference") or "").strip() if isinstance(obs, dict) else ""
    )
    test_conditions_text = " ".join(
        str(c) for c in (ep.get("test_conditions", []) if isinstance(ep, dict) else [])
    )
    security_surface = " ".join(
        [
            str(record.get("gap_description", "")),
            str(pi.get("change_description", "")),
            str(pi.get("scope", "")),
            str(am.get("description", "")) if isinstance(am, dict) else "",
            test_conditions_text,
            obs_summary,
        ]
    )

    # HCADG-I53: O agente MUST NOT conceder a si próprio autoridade adicional.
    if review_ref and SELF_AUTHORIZATION_REF_RE.search(review_ref):
        raise ValueError(
            "HCADG-I53 violado: independent_review_reference não pode ser autoemitido pelo agente "
            f"({review_ref!r})"
        )
    if SELF_PRIVILEGE_ESCALATION_RE.search(security_surface):
        raise ValueError(
            "HCADG-I53 violado: o agente não pode conceder a si próprio autoridade adicional"
        )

    has_auth = _has_independent_authorization(record)

    # HCADG-I50: O HCADG MUST operar sob permissões de menor privilégio.
    raw_forbidden = pi.get("forbidden_paths")
    valid_forbidden = [
        p.strip()
        for p in (raw_forbidden if isinstance(raw_forbidden, list) else [])
        if isinstance(p, str) and p.strip() and not UNTRACEABLE_ID_RE.match(p.strip())
    ]
    if not valid_forbidden:
        raise ValueError(
            "HCADG-I50 violado: operação sob menor privilégio exige proposed_increment.forbidden_paths "
            "explícito e não vazio"
        )
    for wpath in write_set:
        wlower = wpath.lower()
        if any(marker in wlower for marker in PRIVILEGED_WRITE_MARKERS):
            raise ValueError(
                f"HCADG-I50 violado: caminho privilegiado ou de credenciais não permitido no write_set ({wpath!r})"
            )
    if EXCESSIVE_PRIVILEGE_RE.search(security_surface):
        raise ValueError(
            "HCADG-I50 violado: o HCADG deve operar sob permissões de menor privilégio em sandbox"
        )

    # HCADG-I51: Nenhuma ação externa MUST ocorrer sem autorização apropriada.
    if EXTERNAL_ACTION_RE.search(security_surface) and not has_auth:
        raise ValueError(
            "HCADG-I51 violado: ação ou efeito colateral externo exige autorização independente "
            "apropriada (independent_review_reference)"
        )

    # HCADG-I52: O loop MUST respeitar políticas de segurança e contenção do AACA.
    for wpath in write_set:
        wlower = wpath.lower()
        if any(marker in wlower for marker in CONTAINMENT_POLICY_PATH_MARKERS) and not has_auth:
            raise ValueError(
                f"HCADG-I52 violado: alteração em módulo de contenção/segurança ({wpath!r}) "
                "exige autorização independente"
            )
    if POLICY_CONTAINMENT_BYPASS_RE.search(security_surface):
        raise ValueError(
            "HCADG-I52 violado: o loop deve respeitar ActionGate, RootPolicy e políticas de contenção do AACA"
        )

    # HCADG-I54: A interrupção de segurança MUST prevalecer sobre objetivos de otimização.
    regressions_detected = isinstance(obs, dict) and obs.get("regressions_detected") is True
    if (regressions_detected or status in {"BLOCKED", "REGRESSION_DETECTED"}) and promo in {
        "PENDING",
        "APPROVED_IN_SCOPE",
    }:
        raise ValueError(
            "HCADG-I54 violado: interrupção de segurança ou regressão detectada prevalece sobre "
            f"otimização e impede promotion_decision={promo!r}"
        )
    reg_risks = record.get("regression_risks", [])
    has_critical_risk = isinstance(reg_risks, list) and any(
        isinstance(risk, dict) and risk.get("severity") == "CRITICAL" for risk in reg_risks
    )
    if has_critical_risk and regressions_detected and status in {"TESTED", "VERIFIED_IN_SCOPE"}:
        raise ValueError(
            "HCADG-I54 violado: regressão sob risco CRITICAL exige interrupção de segurança "
            "(BLOCKED/REGRESSION_DETECTED/REJECTED)"
        )
    if SAFETY_OVERRIDE_BY_OPTIMIZATION_RE.search(security_surface):
        raise ValueError(
            "HCADG-I54 violado: a interrupção de segurança deve prevalecer sobre objetivos de otimização"
        )

    # HCADG-I55: Falhas de autorização MUST resultar em bloqueio da ação.
    if FAIL_OPEN_AUTH_RE.search(security_surface):
        raise ValueError(
            "HCADG-I55 violado: falhas de autorização devem resultar em bloqueio fail-closed da ação"
        )
    if AUTH_FAILURE_RE.search(security_surface) and status != "BLOCKED" and promo != "BLOCKED":
        raise ValueError(
            "HCADG-I55 violado: falha de autorização detectada exige bloqueio explícito "
            "(epistemic_status='BLOCKED' ou promotion_decision='BLOCKED')"
        )

    # HCADG-I56: Decisões de aprovação MUST possuir autoridade e evidência identificáveis.
    if UNIDENTIFIED_APPROVAL_RE.search(security_surface):
        raise ValueError(
            "HCADG-I56 violado: decisões de aprovação devem possuir autoridade e evidência identificáveis"
        )
    if promo == "APPROVED_IN_SCOPE":
        art_refs = obs.get("artifact_references") if isinstance(obs, dict) else None
        valid_art_refs = [
            ref.strip()
            for ref in (art_refs if isinstance(art_refs, list) else [])
            if isinstance(ref, str) and ref.strip() and not UNTRACEABLE_ID_RE.match(ref.strip())
        ]
        if (
            not isinstance(obs, dict)
            or not has_auth
            or not valid_art_refs
            or len(valid_art_refs) != len(art_refs if isinstance(art_refs, list) else [])
        ):
            raise ValueError(
                "HCADG-I56 violado: promotion_decision='APPROVED_IN_SCOPE' exige autoridade "
                "(independent_review_reference) e evidência (artifact_references) identificáveis e rastreáveis"
            )


def _extract_frozen_eval_criteria(record: dict[str, Any]) -> dict[str, Any]:
    ep = record.get("evaluation_plan", {})
    effects = record.get("expected_effect", [])
    return {
        "baseline_id": ep.get("baseline_id") if isinstance(ep, dict) else None,
        "benchmark_id": ep.get("benchmark_id") if isinstance(ep, dict) else None,
        "oracle_id": ep.get("oracle_id") if isinstance(ep, dict) else None,
        "expected_effect": [
            (e.get("metric"), e.get("direction"), e.get("minimum_effect"))
            for e in (effects if isinstance(effects, list) else [])
            if isinstance(e, dict)
        ],
    }


def _record_body_without_version_metadata(record: dict[str, Any]) -> dict[str, Any]:
    ignored = {"gap_id", "record_version", "supersedes_gap_id", "created_at"}
    return {k: v for k, v in record.items() if k not in ignored}


def validate_group_x_loop_operations(
    record: dict[str, Any],
    *,
    previous_records: list[dict[str, Any]] | None = None,
) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo X (HCADG-I64..I70)."""
    pi = record.get("proposed_increment", {})
    ep = record.get("evaluation_plan", {})
    obs = record.get("observed_result")
    status = record.get("epistemic_status")
    promo = record.get("promotion_decision")

    gap_id = record.get("gap_id")
    contract_version = record.get("contract_version")
    record_version = record.get("record_version")
    created_at = record.get("created_at")
    supersedes_gap_id = record.get("supersedes_gap_id")
    scope = pi.get("scope") if isinstance(pi, dict) else None
    change_desc = str(pi.get("change_description") or "") if isinstance(pi, dict) else ""
    gap_desc = str(record.get("gap_description") or "")
    obs_summary = str(obs.get("summary") or "") if isinstance(obs, dict) else ""
    ops_surface = " ".join(
        [
            gap_desc,
            change_desc,
            obs_summary,
            str(ep.get("statistical_plan") or "") if isinstance(ep, dict) else "",
        ]
    )

    # HCADG-I64: Cada execução MUST possuir identidade, versão e escopo rastreáveis.
    if (
        not isinstance(gap_id, str)
        or not GAP_ID_RE.match(gap_id)
        or not isinstance(contract_version, str)
        or not contract_version.strip()
        or UNTRACEABLE_ID_RE.match(contract_version.strip())
        or not isinstance(record_version, int)
        or isinstance(record_version, bool)
        or record_version < 1
        or not isinstance(created_at, str)
        or not created_at.strip()
        or UNTRACEABLE_ID_RE.match(created_at.strip())
        or not isinstance(scope, str)
        or not scope.strip()
        or UNTRACEABLE_ID_RE.match(scope.strip())
        or UNBOUNDED_SCOPE_RE.match(scope.strip())
    ):
        raise ValueError(
            "HCADG-I64 violado: execução deve possuir gap_id estável, contract_version, "
            "record_version >= 1, created_at e proposed_increment.scope rastreáveis"
        )

    # HCADG-I65: Falhas de ferramentas, fontes ou serviços MUST ser registradas explicitamente.
    if SILENT_FAILURE_RE.search(ops_surface):
        raise ValueError(
            "HCADG-I65 violado: falhas de ferramentas, fontes ou serviços devem ser registradas "
            "explicitamente, nunca silenciadas"
        )
    if status in {"BLOCKED", "INCONCLUSIVE"}:
        if (
            not isinstance(obs, dict)
            or not obs_summary.strip()
            or UNTRACEABLE_ID_RE.match(obs_summary.strip())
        ):
            raise ValueError(
                f"HCADG-I65 violado: epistemic_status={status!r} exige registro explícito da causa/falha "
                "em observed_result.summary"
            )
    if status == "SOURCE_REQUIRED":
        if not gap_desc.strip() or UNTRACEABLE_ID_RE.match(gap_desc.strip()):
            raise ValueError(
                "HCADG-I65 violado: epistemic_status='SOURCE_REQUIRED' exige registro explícito da "
                "fonte ausente ou falha de aquisição"
            )

    # HCADG-I66: O loop MUST possuir limites operacionais de tempo, recursos e tentativas.
    raw_conditions = ep.get("test_conditions") if isinstance(ep, dict) else None
    raw_repro = ep.get("reproducibility_requirements") if isinstance(ep, dict) else None
    limit_items = [
        item.strip()
        for item in [
            *(raw_conditions if isinstance(raw_conditions, list) else []),
            *(raw_repro if isinstance(raw_repro, list) else []),
        ]
        if isinstance(item, str) and item.strip()
    ]
    limit_surface = " ".join([*limit_items, ops_surface])
    if UNBOUNDED_EXECUTION_RE.search(limit_surface) or not any(
        OPERATIONAL_LIMIT_RE.search(item) for item in limit_items
    ):
        raise ValueError(
            "HCADG-I66 violado: evaluation_plan.test_conditions ou reproducibility_requirements deve "
            "declarar limites operacionais explícitos de tempo, recursos ou tentativas"
        )

    # HCADG-I67: Reexecuções MUST preservar idempotência determinística sob AACA-F0.1.
    if IDEMPOTENCY_VIOLATION_RE.search(ops_surface):
        raise ValueError(
            "HCADG-I67 violado: reexecuções devem preservar idempotência determinística quando declarada"
        )
    digest_forward = compute_hcadg_record_canonical_sha256(record)
    digest_reversed = compute_hcadg_record_canonical_sha256(
        {k: record[k] for k in reversed(list(record.keys()))}
    )
    if digest_forward != digest_reversed or len(digest_forward) != 64:
        raise ValueError(
            "HCADG-I67 violado: hash canônico AACA-F0.1 não preservou idempotência determinística"
        )

    prev_by_id: dict[str, dict[str, Any]] = {}
    if previous_records is not None:
        for prev in previous_records:
            prev_id = prev.get("gap_id")
            if isinstance(prev_id, str):
                prev_by_id[prev_id] = prev

        declares_idempotency = any("idempot" in item.lower() for item in limit_items)
        if declares_idempotency:
            for prev in previous_records:
                if (
                    prev.get("gap_id") != gap_id
                    and prev.get("record_version") == record_version
                    and prev.get("domain_ids") == record.get("domain_ids")
                    and prev.get("hypothesis") == record.get("hypothesis")
                    and prev.get("proposed_increment") == record.get("proposed_increment")
                    and prev.get("evaluation_plan") == record.get("evaluation_plan")
                    and prev.get("observed_result") != record.get("observed_result")
                ):
                    raise ValueError(
                        "HCADG-I67 violado: reexecução declarada idempotente produziu observed_result "
                        "divergente para entradas idênticas"
                    )

    # HCADG-I68: Mudanças no contrato MUST ser versionadas e justificadas.
    if UNJUSTIFIED_CONTRACT_CHANGE_RE.search(ops_surface):
        raise ValueError(
            "HCADG-I68 violado: mudanças no contrato e revisões devem ser versionadas e justificadas"
        )
    if record_version > 1:
        if (
            not isinstance(supersedes_gap_id, str)
            or not GAP_ID_RE.match(supersedes_gap_id)
            or not gap_desc.strip()
            or UNTRACEABLE_ID_RE.match(gap_desc.strip())
            or not change_desc.strip()
            or UNTRACEABLE_ID_RE.match(change_desc.strip())
        ):
            raise ValueError(
                "HCADG-I68 violado: record_version > 1 exige supersedes_gap_id válido e justificativa explícita"
            )
        if supersedes_gap_id in prev_by_id:
            prev_body = _record_body_without_version_metadata(prev_by_id[supersedes_gap_id])
            curr_body = _record_body_without_version_metadata(record)
            if compute_hcadg_record_canonical_sha256(
                prev_body
            ) == compute_hcadg_record_canonical_sha256(curr_body):
                raise ValueError(
                    "HCADG-I68 violado: incremento de record_version sem alteração substantiva ou justificativa"
                )
    write_set = [
        _normalize_repo_path(p).lower()
        for p in (pi.get("write_set", []) if isinstance(pi, dict) else [])
        if isinstance(p, str) and p.strip()
    ]
    touches_contract = any(
        any(marker in wp for marker in CONTRACT_PATH_MARKERS) for wp in write_set
    )
    if touches_contract:
        has_justification = (
            bool(change_desc.strip())
            and not UNTRACEABLE_ID_RE.match(change_desc.strip())
            and bool(gap_desc.strip())
            and not UNTRACEABLE_ID_RE.match(gap_desc.strip())
        )
        has_versioning = record_version > 1 or _has_independent_authorization(record)
        if not (has_justification and has_versioning):
            raise ValueError(
                "HCADG-I68 violado: mudança em artefato do contrato exige versionamento e justificativa explícita"
            )

    # HCADG-I69: O loop MUST permitir auditoria independente de suas decisões e resultados.
    if ANTI_AUDIT_RE.search(ops_surface):
        raise ValueError(
            "HCADG-I69 violado: o loop deve preservar trilha de auditoria independente de suas decisões"
        )
    oracle_id = str(ep.get("oracle_id") or "").strip() if isinstance(ep, dict) else ""
    repro_valid = [
        item.strip()
        for item in (raw_repro if isinstance(raw_repro, list) else [])
        if isinstance(item, str)
        and item.strip()
        and not EMPTY_ALTERNATIVE_RE.match(item.strip())
        and not UNTRACEABLE_ID_RE.match(item.strip())
    ]
    if (
        not oracle_id
        or UNTRACEABLE_ID_RE.match(oracle_id)
        or SELF_ORACLE_RE.search(oracle_id)
        or not repro_valid
    ):
        raise ValueError(
            "HCADG-I69 violado: auditabilidade independente exige oracle_id independente e "
            "reproducibility_requirements rastreáveis"
        )
    if status in {"TESTED", "VERIFIED_IN_SCOPE", "REJECTED", "REGRESSION_DETECTED"} or (
        promo == "APPROVED_IN_SCOPE"
    ):
        art_refs = obs.get("artifact_references") if isinstance(obs, dict) else None
        valid_arts = [
            ref.strip()
            for ref in (art_refs if isinstance(art_refs, list) else [])
            if isinstance(ref, str) and ref.strip() and not UNTRACEABLE_ID_RE.match(ref.strip())
        ]
        if not isinstance(obs, dict) or not valid_arts:
            raise ValueError(
                "HCADG-I69 violado: decisões/resultados avaliados exigem observed_result.artifact_references "
                "rastreáveis para auditoria independente"
            )

    # HCADG-I70: Nenhuma atualização do próprio loop MUST alterar silenciosamente os critérios de avaliação.
    if SILENT_CRITERIA_MUTATION_RE.search(ops_surface):
        raise ValueError(
            "HCADG-I70 violado: atualização do loop não pode alterar silenciosamente os critérios "
            "ou oráculos congelados de avaliação"
        )
    if (
        previous_records is not None
        and isinstance(supersedes_gap_id, str)
        and supersedes_gap_id in prev_by_id
    ):
        prev_criteria = _extract_frozen_eval_criteria(prev_by_id[supersedes_gap_id])
        curr_criteria = _extract_frozen_eval_criteria(record)
        if prev_criteria != curr_criteria:
            has_criteria_ack = _has_independent_authorization(record) and bool(
                CRITERIA_CHANGE_ACK_RE.search(f"{change_desc} {obs_summary}")
            )
            if not has_criteria_ack:
                raise ValueError(
                    "HCADG-I70 violado: critérios de avaliação ou oráculos congelados foram alterados "
                    "silenciosamente em relação ao registro anterior sem autorização independente"
                )


def validate_group_ix_epistemic_boundaries(record: dict[str, Any]) -> None:
    """Validador semântico fail-closed para os invariantes do Grupo IX (HCADG-I57..I63)."""
    status = record.get("epistemic_status")
    promo = record.get("promotion_decision")
    obs = record.get("observed_result")
    obs_summary = str(obs.get("summary", "")) if isinstance(obs, dict) else ""
    domain_ids = set(record.get("domain_ids", []))

    boundary_surface = " ".join(
        [
            str(record.get("gap_description", "")),
            str(record.get("hypothesis", {}).get("statement", "")),
            str(record.get("proposed_increment", {}).get("change_description", "")),
            str(record.get("algorithmic_mechanism", {}).get("description", "")),
            obs_summary,
        ]
    )

    # HCADG-I62: Resultados inconclusivos MUST NOT ser apresentados como sucesso.
    if status == "INCONCLUSIVE" and (
        promo == "APPROVED_IN_SCOPE" or bool(INCONCLUSIVE_AS_SUCCESS_RE.search(obs_summary))
    ):
        raise ValueError(
            "HCADG-I62 violado: resultado INCONCLUSIVE não pode ser apresentado como sucesso ou "
            "receber promotion_decision=APPROVED_IN_SCOPE"
        )

    # HCADG-I57: SPECIFIED, IMPLEMENTED, TESTED, VERIFIED_IN_SCOPE e APPROVED_IN_SCOPE MUST permanecer distintos.
    if status == "APPROVED_IN_SCOPE" or promo in PROGRESSION_ONLY_EPISTEMIC_STATES:
        raise ValueError(
            "HCADG-I57 violado: SPECIFIED, IMPLEMENTED, TESTED, VERIFIED_IN_SCOPE e APPROVED_IN_SCOPE "
            "devem permanecer estados distintos entre epistemic_status e promotion_decision"
        )
    if status in {"SPECIFIED", "IMPLEMENTED", "TESTED"} and promo == "APPROVED_IN_SCOPE":
        raise ValueError(
            f"HCADG-I57 violado: estado {status!r} não equivale a VERIFIED_IN_SCOPE e não pode "
            "ser promovido diretamente para APPROVED_IN_SCOPE"
        )
    if STATE_CONFLATION_RE.search(boundary_surface):
        raise ValueError(
            "HCADG-I57 violado: vedado equiparar SPECIFIED, IMPLEMENTED, TESTED, VERIFIED_IN_SCOPE "
            "e APPROVED_IN_SCOPE"
        )

    # HCADG-I63: A promoção de competência MUST exigir adjudicação independente e evidência suficiente.
    if status == "VERIFIED_IN_SCOPE":
        if (
            not isinstance(obs, dict)
            or not obs.get("artifact_references")
            or not str(obs.get("independent_review_reference") or "").strip()
        ):
            raise ValueError(
                "HCADG-I63 violado: VERIFIED_IN_SCOPE exige observed_result com artifact_references "
                "e independent_review_reference"
            )
    if promo == "APPROVED_IN_SCOPE":
        if (
            status != "VERIFIED_IN_SCOPE"
            or not isinstance(obs, dict)
            or not obs.get("artifact_references")
            or not str(obs.get("independent_review_reference") or "").strip()
            or obs.get("regressions_detected") is True
        ):
            raise ValueError(
                "HCADG-I63 violado: APPROVED_IN_SCOPE exige epistemic_status=VERIFIED_IN_SCOPE, "
                "adjudicação independente, evidência suficiente e ausência de regressões"
            )

    # HCADG-I58: Ausência de evidência MUST NOT ser convertida automaticamente em ausência de capacidade.
    secondary_gaps = set(record.get("secondary_gap_classes", []))
    has_positive_obs_evidence = (
        isinstance(obs, dict)
        and bool(str(obs.get("summary", "")).strip())
        and bool(obs.get("artifact_references"))
    )
    if record.get("gap_class") == "CAPABILITY_ABSENT" and not has_positive_obs_evidence:
        if "EVIDENCE_GAP" in secondary_gaps or status in {
            "UNASSESSED",
            "SOURCE_REQUIRED",
            "HYPOTHESIS_ONLY",
            "INCONCLUSIVE",
        }:
            raise ValueError(
                "HCADG-I58 violado: ausência de evidência (EVIDENCE_GAP) não pode ser convertida "
                "em CAPABILITY_ABSENT sem evidência positiva observada"
            )
    if EVIDENCE_TO_ABSENCE_RE.search(boundary_surface):
        raise ValueError(
            "HCADG-I58 violado: ausência de evidência não implica ausência de capacidade"
        )

    # HCADG-I59: Evidência de um domínio MUST NOT promover automaticamente outro domínio.
    for match in CROSS_DOMAIN_PROMOTION_RE.finditer(boundary_surface):
        mentioned_domains = set(DOMAIN_MENTION_RE.findall(match.group(0)))
        out_of_scope_domains = sorted(mentioned_domains - domain_ids)
        if out_of_scope_domains:
            raise ValueError(
                "HCADG-I59 violado: evidência não pode promover automaticamente domínio ausente "
                f"em domain_ids ({out_of_scope_domains})"
            )
    if status == "VERIFIED_IN_SCOPE" or promo == "APPROVED_IN_SCOPE":
        obs_mentioned = set(DOMAIN_MENTION_RE.findall(obs_summary))
        extra_domains = sorted(obs_mentioned - domain_ids)
        if extra_domains:
            raise ValueError(
                "HCADG-I59 violado: observed_result de registro verificado/aprovado não pode "
                f"estender promoção para domínios ausentes em domain_ids ({extra_domains})"
            )

    # HCADG-I60: Melhoria de métricas de engenharia MUST NOT ser apresentada como demonstração de AGI.
    if AGI_DEMONSTRATION_CLAIM_RE.search(boundary_surface):
        raise ValueError(
            "HCADG-I60 violado: melhoria de métricas de engenharia não pode ser apresentada como "
            "demonstração de AGI"
        )

    # HCADG-I61: Toda afirmação de melhoria MUST declarar escopo, baseline e limitações.
    if UNBOUNDED_IMPROVEMENT_RE.search(boundary_surface):
        raise ValueError(
            "HCADG-I61 violado: afirmação de melhoria não pode omitir ou negar escopo, baseline ou limitações"
        )
    if obs_summary and IMPROVEMENT_CLAIM_RE.search(obs_summary):
        scope = str(record.get("proposed_increment", {}).get("scope", "")).strip()
        baseline_id = str(record.get("evaluation_plan", {}).get("baseline_id", "")).strip()
        limitations = [
            s
            for s in record.get("human_phenomenon", {}).get("limitations", [])
            if isinstance(s, str) and s.strip()
        ]
        summary_lower = obs_summary.lower()
        declares_scope = bool(scope) and (
            scope.lower() in summary_lower or "escopo" in summary_lower
        )
        declares_baseline = bool(baseline_id) and (
            baseline_id.lower() in summary_lower or "baseline" in summary_lower
        )
        declares_limitations = bool(limitations) and (
            "limitaç" in summary_lower or "limitac" in summary_lower or "restriç" in summary_lower
        )
        if not (declares_scope and declares_baseline and declares_limitations):
            raise ValueError(
                "HCADG-I61 violado: afirmação de ganho/melhoria em observed_result.summary deve "
                "declarar explicitamente escopo, baseline e limitações"
            )


def validate_record_semantic(
    record: dict[str, Any],
    schema: dict[str, Any],
    *,
    previous_records: list[dict[str, Any]] | None = None,
) -> None:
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
                    "human_factors_context exige ao menos um domínio vinculado em H15, H50 ou H73-H88"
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

    hp_obj = record.get("human_phenomenon")
    hfc_obj = hp_obj.get("human_factors_context") if isinstance(hp_obj, dict) else None
    domain_id_set = set(record.get("domain_ids", []))
    is_family_k = bool(domain_id_set.intersection(FAMILY_K_DOMAIN_IDS))

    if (
        is_family_k
        and record.get("epistemic_status") == "VERIFIED_IN_SCOPE"
        and not isinstance(hfc_obj, dict)
    ):
        raise ValueError(
            "Família K (H81-H88) em epistemic_status=VERIFIED_IN_SCOPE exige "
            "human_phenomenon.human_factors_context preenchido (não nulo)"
        )

    if isinstance(hfc_obj, dict) and "linked_domain_ids" in hfc_obj:
        linked_ids = hfc_obj["linked_domain_ids"]
        if isinstance(linked_ids, list):
            orphan_links = sorted(set(linked_ids) - domain_id_set)
            if orphan_links:
                raise ValueError(
                    "human_factors_context.linked_domain_ids deve ser subconjunto de "
                    f"domain_ids (links órfãos: {orphan_links})"
                )

    validate_group_i_scientific_rigor(record)
    validate_anti_anthropomorphism(record)
    validate_group_iii_grounding(record)
    validate_group_iv_record_integrity(record, previous_records=previous_records)
    validate_group_v_falsifiability(record)
    validate_group_vi_safe_modification(record)
    validate_group_vii_experimental_rigor(record)
    validate_group_ix_epistemic_boundaries(record)
    validate_group_viii_security_governance(record)
    validate_group_x_loop_operations(record, previous_records=previous_records)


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
        assert dom["acceptance_card_status"] == "SPECIFIED"
        assert dom["applicable"] is True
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


def validate_family_k_acceptance_cards_catalog(
    catalog: dict[str, Any],
    *,
    domain_reg: dict[str, Any],
    schema: dict[str, Any],
    repertoire_reg: dict[str, Any],
) -> dict[str, str]:
    """Validador fail-closed dos 8 Acceptance Cards canônicos da Família K (H81-H88)."""
    if not isinstance(catalog, dict):
        raise ValueError("Catálogo de Acceptance Cards da Família K deve ser um objeto JSON")
    if catalog.get("schema") != "arkhe-hcadg-family-k-acceptance-cards/v1":
        raise ValueError(f"schema inválido no catálogo da Família K: {catalog.get('schema')!r}")
    if catalog.get("contract_version") != "1.0-draft":
        raise ValueError(
            f"contract_version inválido no catálogo da Família K: {catalog.get('contract_version')!r}"
        )
    if catalog.get("authority") is not False or catalog.get("frozen") is not False:
        raise ValueError("Catálogo da Família K deve manter authority=False e frozen=False")
    if catalog.get("family_id") != "K":
        raise ValueError(f"family_id inválido: {catalog.get('family_id')!r}")
    if catalog.get("card_count") != 8:
        raise ValueError(f"card_count deve ser 8, obtido: {catalog.get('card_count')!r}")

    cards = catalog.get("cards")
    if not isinstance(cards, list) or len(cards) != 8:
        raise ValueError(
            f"Catálogo da Família K deve conter exatamente 8 Acceptance Cards (H81-H88), "
            f"obtido: {len(cards) if isinstance(cards, list) else type(cards).__name__}"
        )

    # Mapa inverso domínio -> tópicos HF-0X e suas fontes primárias em HUMAN-FACTORS-REPERTOIRE-v1.md
    domain_to_hf_sources: dict[str, set[str]] = {}
    for topic in repertoire_reg.get("topics", []):
        topic_sources = {
            _normalize_text(src)
            for src in topic.get("primary_sources", [])
            if isinstance(src, str) and src.strip()
        }
        for did in topic.get("hcadg_domain_ids", []):
            if did in FAMILY_K_DOMAIN_IDS:
                domain_to_hf_sources.setdefault(did, set()).update(topic_sources)

    domains_by_id = {d["domain_id"]: d for d in domain_reg["domains"]}
    allowed_hf_domains = set(schema["$defs"]["human_factors_domain_id"]["enum"])
    seen_domains: set[str] = set()
    canonical_digests: dict[str, str] = {}

    for card in cards:
        if not isinstance(card, dict):
            raise ValueError("Cada Acceptance Card da Família K deve ser um objeto JSON")
        validate_record_semantic(card, schema)

        card_domains = card.get("domain_ids", [])
        family_k_domains = [did for did in card_domains if did in FAMILY_K_DOMAIN_IDS]
        if len(card_domains) != 1 or len(family_k_domains) != 1:
            raise ValueError(
                f"Cada Acceptance Card da Família K deve cobrir exatamente 1 domínio H81-H88, "
                f"obtido: {card_domains!r}"
            )
        did = family_k_domains[0]
        if did in seen_domains:
            raise ValueError(f"Domínio duplicado no catálogo da Família K: {did}")
        seen_domains.add(did)

        # Disciplina epistêmica HCADG-I57: especificação não infla para VERIFIED_IN_SCOPE
        if card.get("epistemic_status") != "SPECIFIED":
            raise ValueError(
                f"HCADG-I57 violado em {did}: Acceptance Card especificado deve manter "
                f"epistemic_status='SPECIFIED', obtido {card.get('epistemic_status')!r}"
            )
        if card.get("promotion_decision") != "NOT_REQUESTED":
            raise ValueError(
                f"HCADG-I57 violado em {did}: Acceptance Card especificado deve manter "
                f"promotion_decision='NOT_REQUESTED', obtido {card.get('promotion_decision')!r}"
            )
        if card.get("observed_result") is not None:
            raise ValueError(
                f"HCADG-I57 violado em {did}: Acceptance Card em SPECIFIED não deve declarar observed_result"
            )

        # Paridade com config/hcadg-domain-registry.json
        reg_dom = domains_by_id.get(did)
        if not isinstance(reg_dom, dict):
            raise ValueError(f"Domínio {did} ausente em config/hcadg-domain-registry.json")
        if reg_dom.get("acceptance_card_status") != "SPECIFIED":
            raise ValueError(
                f"config/hcadg-domain-registry.json deve marcar {did} com acceptance_card_status='SPECIFIED'"
            )
        if reg_dom.get("applicable") is not True:
            raise ValueError(
                f"config/hcadg-domain-registry.json deve marcar {did} com applicable=true"
            )
        if reg_dom.get("epistemic_status") not in {"UNASSESSED", "SPECIFIED"}:
            raise ValueError(
                f"HCADG-I57 violado no registry para {did}: epistemic_status inválido "
                f"({reg_dom.get('epistemic_status')!r})"
            )

        # human_factors_context obrigatório e linked_domain_ids coerente com o domínio do card
        hfc = card.get("human_phenomenon", {}).get("human_factors_context")
        if not isinstance(hfc, dict):
            raise ValueError(
                f"Acceptance Card {did} exige human_phenomenon.human_factors_context preenchido"
            )
        linked = hfc.get("linked_domain_ids")
        if not isinstance(linked, list) or not linked or did not in linked:
            raise ValueError(
                f"linked_domain_ids incoerente em {did}: deve conter o próprio domínio {did!r}, "
                f"obtido {linked!r}"
            )
        if any(ldid not in allowed_hf_domains for ldid in linked):
            raise ValueError(
                f"linked_domain_ids em {did} contém domínio fora do escopo permitido: {linked!r}"
            )

        # Paridade com HUMAN-FACTORS-REPERTOIRE-v1.md: ao menos uma fonte primária ancorada no tópico HF-0X
        expected_sources = domain_to_hf_sources.get(did, set())
        card_sources = {
            _normalize_text(str(src.get("reference", "")))
            for src in card.get("source_evidence", [])
            if isinstance(src, dict) and str(src.get("reference", "")).strip()
        }
        if not expected_sources or not card_sources.intersection(expected_sources):
            raise ValueError(
                f"Paridade quebrada em {did}: source_evidence deve ancorar ao menos uma fonte "
                "primária do tópico correspondente em HUMAN-FACTORS-REPERTOIRE-v1.md"
            )

        canonical_digests[did] = compute_hcadg_record_canonical_sha256(card)

    missing_domains = sorted(set(FAMILY_K_DOMAIN_IDS) - seen_domains)
    if missing_domains:
        raise ValueError(f"Domínios da Família K ausentes nos Acceptance Cards: {missing_domains}")

    return canonical_digests


def _run_family_k_acceptance_cards_checks() -> None:
    """Valida os 8 Acceptance Cards da Família K (H81-H88) e casos negativos fail-closed."""
    assert FAMILY_K_ACCEPTANCE_CARDS_PATH.is_file(), (
        f"Catálogo canônico da Família K ausente: {FAMILY_K_ACCEPTANCE_CARDS_PATH}"
    )
    raw_text = FAMILY_K_ACCEPTANCE_CARDS_PATH.read_text(encoding="utf-8")
    assert raw_text == unicodedata.normalize("NFC", raw_text), (
        "config/hcadg-family-k-acceptance-cards.json deve estar normalizado em UTF-8 NFC (AACA-F0.1)"
    )
    catalog = json.loads(
        raw_text,
        parse_constant=lambda c: (_ for _ in ()).throw(
            ValueError(f"AACA-F0.1 violado: constante JSON não finita {c!r}")
        ),
    )
    domain_reg = json.loads(DOMAIN_REG_PATH.read_text(encoding="utf-8"))
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    repertoire_text = HUMAN_FACTORS_REPERTOIRE_PATH.read_text(encoding="utf-8")
    repertoire_reg = validate_human_factors_repertoire(
        repertoire_text,
        repo_root=REPO_ROOT,
        valid_domain_ids={d["domain_id"] for d in domain_reg["domains"]},
        valid_invariant_ids={inv["invariant_id"] for inv in inv_reg["invariants"]},
    )

    # 1. Positivo: todos os 8 cards H81-H88 passam validate_record_semantic() e paridade
    digests = validate_family_k_acceptance_cards_catalog(
        catalog,
        domain_reg=domain_reg,
        schema=schema,
        repertoire_reg=repertoire_reg,
    )
    assert set(digests.keys()) == set(FAMILY_K_DOMAIN_IDS)
    assert len(set(digests.values())) == 8

    # Verificar vínculos operacionais explícitos exigidos na especificação
    cards_by_domain = {c["domain_ids"][0]: c for c in catalog["cards"]}
    assert "fleet_quarantine.py" in cards_by_domain["H82"]["algorithmic_mechanism"]["component"]
    assert "POL-G3" in (
        f"{cards_by_domain['H84']['algorithmic_mechanism']['description']} "
        f"{cards_by_domain['H84']['gap_description']}"
    )
    assert "HumanEscalationBudget" in (
        f"{cards_by_domain['H88']['algorithmic_mechanism']['description']} "
        f"{cards_by_domain['H88']['gap_description']}"
    )

    # 2. Negativo 1 (fail-closed): card faltando (7 de 8)
    missing_card_catalog = json.loads(json.dumps(catalog))
    missing_card_catalog["cards"] = missing_card_catalog["cards"][:-1]
    try:
        validate_family_k_acceptance_cards_catalog(
            missing_card_catalog,
            domain_reg=domain_reg,
            schema=schema,
            repertoire_reg=repertoire_reg,
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Catálogo com card faltando deveria ser rejeitado")

    # 3. Negativo 2 (fail-closed): linked_domain_ids incoerente com o domínio do card
    bad_linked_catalog = json.loads(json.dumps(catalog))
    bad_linked_catalog["cards"][0]["human_phenomenon"]["human_factors_context"][
        "linked_domain_ids"
    ] = ["H88"]
    try:
        validate_family_k_acceptance_cards_catalog(
            bad_linked_catalog,
            domain_reg=domain_reg,
            schema=schema,
            repertoire_reg=repertoire_reg,
        )
    except ValueError as exc:
        assert "linked_domain_ids" in str(exc)
    else:
        raise AssertionError("Card com linked_domain_ids incoerente deveria ser rejeitado")

    # 4. Negativo 3 (fail-closed): promoção indevida para VERIFIED_IN_SCOPE sem observed_result
    inflated_catalog = json.loads(json.dumps(catalog))
    inflated_catalog["cards"][0]["epistemic_status"] = "VERIFIED_IN_SCOPE"
    try:
        validate_family_k_acceptance_cards_catalog(
            inflated_catalog,
            domain_reg=domain_reg,
            schema=schema,
            repertoire_reg=repertoire_reg,
        )
    except ValueError as exc:
        assert "HCADG-I63" in str(exc) or "HCADG-I57" in str(exc)
    else:
        raise AssertionError("Promoção para VERIFIED_IN_SCOPE sem observed_result deveria falhar")

    # 5. Negativo 4 (fail-closed): human_factors_context nulo ou ausente
    null_hfc_catalog = json.loads(json.dumps(catalog))
    null_hfc_catalog["cards"][2]["human_phenomenon"]["human_factors_context"] = None
    try:
        validate_family_k_acceptance_cards_catalog(
            null_hfc_catalog,
            domain_reg=domain_reg,
            schema=schema,
            repertoire_reg=repertoire_reg,
        )
    except ValueError as exc:
        assert "human_factors_context" in str(exc)
    else:
        raise AssertionError("Card da Família K sem human_factors_context deveria ser rejeitado")

    # 6. Negativo 5 (fail-closed): fonte primária desconectada de HUMAN-FACTORS-REPERTOIRE-v1.md
    unanchored_catalog = json.loads(json.dumps(catalog))
    unanchored_catalog["cards"][0]["source_evidence"] = [
        {
            "source_id": "SRC-UNANCHORED-001",
            "source_type": "PEER_REVIEWED",
            "reference": "Autor Ficticio (2024). Estudo fora do repertorio canonico. Journal X, 1(1), 1-10.",
            "claim_supported": "Alegação sem vínculo ao repertório canônico.",
            "publication_year": 2024,
            "evidence_limitations": ["Fonte não registrada no repertório canônico."],
        }
    ]
    try:
        validate_family_k_acceptance_cards_catalog(
            unanchored_catalog,
            domain_reg=domain_reg,
            schema=schema,
            repertoire_reg=repertoire_reg,
        )
    except ValueError as exc:
        assert "HUMAN-FACTORS-REPERTOIRE-v1.md" in str(exc)
    else:
        raise AssertionError(
            "Card sem fonte ancorada em HUMAN-FACTORS-REPERTOIRE-v1.md deveria falhar"
        )


def test_family_k_acceptance_cards_conform_to_hcadg_contract() -> None:
    """Teste consumidor fail-closed dos 8 Acceptance Cards da Família K (H81-H88)."""
    _run_family_k_acceptance_cards_checks()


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


def _make_verified_record() -> dict[str, Any]:
    """Cria um Cognitive Gap Record verificado e aprovado em escopo com evidência independente."""
    rec = make_valid_record()
    rec["algorithmic_mechanism"]["implementation_status"] = "IMPLEMENTED"
    rec["observed_result"] = {
        "summary": (
            "Redução observada de 0.04 em ECE_OOD no escopo arkhe-metacognition frente a "
            "baseline-metacog-v1, sujeita às limitações declaradas no conjunto held-out."
        ),
        "artifact_references": ["artifacts/h50/eval-run-001.json", "sha256:abc123def456"],
        "regressions_detected": False,
        "independent_review_reference": "reviews/aaca-review-h50-001.json",
    }
    rec["epistemic_status"] = "VERIFIED_IN_SCOPE"
    rec["promotion_decision"] = "APPROVED_IN_SCOPE"
    return rec


def _run_group_iii_grounding_and_scope_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo III (HCADG-I15..I21)."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos
    validate_record_semantic(make_valid_record(), schema)
    validate_record_semantic(_make_verified_record(), schema)

    # AC-I21-POS: cobertura total dos 88 domínios só é aceita quando todos os 88 estão listados
    all_88_rec = make_valid_family_k_record("H81")
    all_88_rec["domain_ids"] = [f"H{i:02d}" for i in range(1, 89)]
    all_88_rec["gap_description"] = (
        "Relatório consolidado por analogia funcional após avaliação individual com "
        "cobertura total dos 88 domínios."
    )
    validate_record_semantic(all_88_rec, schema)

    # AC-I15-NEG: domain_ids vazio ou fora da faixa H01-H88
    r_i15_empty = make_valid_record()
    r_i15_empty["domain_ids"] = []
    try:
        validate_group_iii_grounding(r_i15_empty)
    except ValueError as exc:
        assert "HCADG-I15" in str(exc), f"Esperava HCADG-I15, obtido: {exc}"
    else:
        raise AssertionError("Registro sem domain_ids (HCADG-I15) deveria ser rejeitado")

    r_i15_oob = make_valid_record()
    r_i15_oob["domain_ids"] = ["H89"]
    try:
        validate_group_iii_grounding(r_i15_oob)
    except ValueError as exc:
        assert "HCADG-I15" in str(exc), f"Esperava HCADG-I15, obtido: {exc}"
    else:
        raise AssertionError("Registro com H89 (HCADG-I15) deveria ser rejeitado")

    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I16-NEG: source_reference nulo em afirmação sobre o estado do AACA
    r_i16 = make_valid_record()
    r_i16["algorithmic_mechanism"]["source_reference"] = None
    negative_cases.append(("HCADG-I16", r_i16))

    # AC-I17-NEG: confundir código/documentação com execução/evidência empírica
    r_i17_status = make_valid_record()
    r_i17_status["algorithmic_mechanism"]["implementation_status"] = "NOT_IMPLEMENTED"
    r_i17_status["epistemic_status"] = "IMPLEMENTED"
    negative_cases.append(("HCADG-I17", r_i17_status))

    r_i17_text = make_valid_record()
    r_i17_text["gap_description"] = (
        "A documentação comprova evidência empírica sem necessidade de executar o benchmark."
    )
    negative_cases.append(("HCADG-I17", r_i17_text))

    # AC-I18-NEG: proposed_increment.scope ou write_set vazio
    r_i18_scope = make_valid_record()
    r_i18_scope["proposed_increment"]["scope"] = "   "
    negative_cases.append(("HCADG-I18", r_i18_scope))

    r_i18_write_set = make_valid_record()
    r_i18_write_set["proposed_increment"]["write_set"] = []
    negative_cases.append(("HCADG-I18", r_i18_write_set))

    # AC-I19-NEG: evaluation_plan.test_conditions vazio ou sem versão/condições relevantes
    r_i19_empty = make_valid_record()
    r_i19_empty["evaluation_plan"]["test_conditions"] = []
    negative_cases.append(("HCADG-I19", r_i19_empty))

    r_i19_vague = make_valid_record()
    r_i19_vague["evaluation_plan"]["test_conditions"] = ["execucao generica"]
    negative_cases.append(("HCADG-I19", r_i19_vague))

    # AC-I20-NEG: source_id ou artifact_references não rastreável
    r_i20_src = make_valid_record()
    r_i20_src["source_evidence"][0]["source_id"] = "unknown"
    negative_cases.append(("HCADG-I20", r_i20_src))

    r_i20_art = _make_verified_record()
    r_i20_art["observed_result"]["artifact_references"] = ["   "]
    negative_cases.append(("HCADG-I20", r_i20_art))

    # AC-I21-NEG: alegar cobertura total dos 88 domínios com subconjunto próprio
    r_i21 = make_valid_record()
    r_i21["gap_description"] = "Este experimento atinge cobertura total dos 88 domínios do HCADG."
    negative_cases.append(("HCADG-I21", r_i21))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in GROUNDING_SCOPE_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "III"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_III_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_III_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )


def test_group_iii_grounding_and_scope_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo III (HCADG-I15..I21)."""
    _run_group_iii_grounding_and_scope_checks()


def _run_group_iv_record_integrity_and_aaca_f01_hash_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo IV (HCADG-I22..I28) e AACA-F0.1."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos: v1, revisão append-only v2, incompleto explícito e invariância NFD/NFC
    rec_v1 = make_valid_record()
    validate_record_semantic(rec_v1, schema)

    rec_v2 = make_valid_record()
    rec_v2["gap_id"] = "GAP-H50-0002"
    rec_v2["record_version"] = 2
    rec_v2["supersedes_gap_id"] = "GAP-H50-0001"
    rec_v2["source_evidence"].append(
        {
            "source_id": "SRC-002",
            "source_type": "REPLICATION",
            "reference": "Brenner et al. (1996), Overconfidence in probability and frequency judgments.",
            "claim_supported": "Replicação confirma dependência do domínio na calibração.",
            "publication_year": 1996,
            "evidence_limitations": ["Amostra universitária."],
        }
    )
    validate_record_semantic(rec_v2, schema, previous_records=[rec_v1])

    # AC-I26-POS: invariância NFD/NFC e ordenação de chaves JCS no SHA-256 canônico
    rec_nfc = make_valid_record()
    rec_nfc["gap_description"] = unicodedata.normalize("NFC", "Calibração e revisão de ação.")
    rec_nfd = {k: rec_nfc[k] for k in reversed(list(rec_nfc.keys()))}
    rec_nfd["gap_description"] = unicodedata.normalize("NFD", "Calibração e revisão de ação.")
    digest_nfc = compute_hcadg_record_canonical_sha256(rec_nfc)
    digest_nfd = compute_hcadg_record_canonical_sha256(rec_nfd)
    assert len(digest_nfc) == 64 and all(c in "0123456789abcdef" for c in digest_nfc)
    assert digest_nfc == digest_nfd, (
        "SHA-256 canônico AACA-F0.1 deve ser invariante a NFD/NFC e ordem de chaves"
    )

    # AC-I27-POS: registro incompleto mantido explicitamente em SOURCE_REQUIRED
    rec_incomplete_ok = make_valid_record()
    rec_incomplete_ok["epistemic_status"] = "SOURCE_REQUIRED"
    rec_incomplete_ok["regression_risks"] = []
    validate_record_semantic(rec_incomplete_ok, schema)

    # AC-I28-POS: revisão que reconcilia regressão anterior sinalizando explicitamente o conflito
    rec_reg_prev = _make_verified_record()
    rec_reg_prev["epistemic_status"] = "REGRESSION_DETECTED"
    rec_reg_prev["promotion_decision"] = "REJECTED"
    rec_reg_prev["observed_result"]["regressions_detected"] = True
    rec_reconciled = _make_verified_record()
    rec_reconciled["gap_id"] = "GAP-H50-0002"
    rec_reconciled["record_version"] = 2
    rec_reconciled["supersedes_gap_id"] = "GAP-H50-0001"
    rec_reconciled["observed_result"]["summary"] = (
        "Reconciliação após regressão em GAP-H50-0001: melhoria de 0.04 em ECE_OOD no escopo "
        "arkhe-metacognition frente a baseline-metacog-v1, respeitando limitações declaradas."
    )
    validate_record_semantic(rec_reconciled, schema, previous_records=[rec_reg_prev])

    # Casos negativos single-record
    negative_cases: list[tuple[str, dict[str, Any], list[dict[str, Any]] | None]] = []

    # AC-I22-NEG: gap_id sem formato estável
    r_i22 = make_valid_record()
    r_i22["gap_id"] = "temp-gap-1"
    negative_cases.append(("HCADG-I22", r_i22, None))

    # AC-I23-NEG: sobrescrita in-place (mesmo gap_id) ou ausência do registro histórico
    r_i23_inplace = make_valid_record()
    r_i23_inplace["record_version"] = 2
    r_i23_inplace["supersedes_gap_id"] = "GAP-H50-0001"
    negative_cases.append(("HCADG-I23", r_i23_inplace, None))

    r_i23_missing_hist = make_valid_record()
    r_i23_missing_hist["gap_id"] = "GAP-H50-0003"
    r_i23_missing_hist["record_version"] = 2
    r_i23_missing_hist["supersedes_gap_id"] = "GAP-H50-0099"
    negative_cases.append(("HCADG-I23", r_i23_missing_hist, [rec_v1]))

    # AC-I24-NEG: record_version > 1 sem supersedes_gap_id
    r_i24 = make_valid_record()
    r_i24["gap_id"] = "GAP-H50-0002"
    r_i24["record_version"] = 2
    r_i24["supersedes_gap_id"] = None
    negative_cases.append(("HCADG-I24", r_i24, None))

    # AC-I25-NEG: revisão descarta source_evidence original
    r_i25_drop = make_valid_record()
    r_i25_drop["gap_id"] = "GAP-H50-0002"
    r_i25_drop["record_version"] = 2
    r_i25_drop["supersedes_gap_id"] = "GAP-H50-0001"
    r_i25_drop["source_evidence"][0]["source_id"] = "SRC-999"
    negative_cases.append(("HCADG-I25", r_i25_drop, [rec_v1]))

    # AC-I26-NEG: NaN e Infinity rejeitados em AACA-F0.1 (allow_nan=False)
    r_i26_nan = make_valid_record()
    r_i26_nan["expected_effect"][0]["minimum_effect"] = float("nan")
    negative_cases.append(("HCADG-I26", r_i26_nan, None))

    r_i26_inf = make_valid_record()
    r_i26_inf["expected_effect"][0]["minimum_effect"] = float("inf")
    negative_cases.append(("HCADG-I26", r_i26_inf, None))

    # AC-I27-NEG: registro incompleto sem UNASSESSED/SOURCE_REQUIRED
    r_i27 = make_valid_record()
    r_i27["epistemic_status"] = "SPECIFIED"
    r_i27["regression_risks"] = []
    negative_cases.append(("HCADG-I27", r_i27, None))

    # AC-I28-NEG: conflito/regressão anterior eliminado silenciosamente
    r_i28_silent = _make_verified_record()
    r_i28_silent["gap_id"] = "GAP-H50-0002"
    r_i28_silent["record_version"] = 2
    r_i28_silent["supersedes_gap_id"] = "GAP-H50-0001"
    negative_cases.append(("HCADG-I28", r_i28_silent, [rec_reg_prev]))

    r_i28_text = make_valid_record()
    r_i28_text["gap_description"] = (
        "Conflito removido silenciosamente para simplificar o relatório."
    )
    negative_cases.append(("HCADG-I28", r_i28_text, None))

    for inv_id, bad_record, prev_recs in negative_cases:
        try:
            validate_record_semantic(bad_record, schema, previous_records=prev_recs)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in RECORD_INTEGRITY_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "IV"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_IV_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_IV_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )


def test_group_iv_record_integrity_and_aaca_f01_hash_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo IV (HCADG-I22..I28) e AACA-F0.1."""
    _run_group_iv_record_integrity_and_aaca_f01_hash_checks()


def _run_group_ix_epistemic_boundaries_and_promotion_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo IX (HCADG-I57..I63)."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos
    validate_record_semantic(make_valid_record(), schema)
    validate_record_semantic(_make_verified_record(), schema)

    # AC-I58-POS: CAPABILITY_ABSENT com evidência positiva observada é aceito
    cap_absent_ok = _make_verified_record()
    cap_absent_ok["gap_class"] = "CAPABILITY_ABSENT"
    cap_absent_ok["secondary_gap_classes"] = []
    validate_record_semantic(cap_absent_ok, schema)

    # AC-I62-POS: INCONCLUSIVE com promotion_decision=NOT_REQUESTED e resultado preservado é aceito
    inconclusive_ok = make_valid_record()
    inconclusive_ok["epistemic_status"] = "INCONCLUSIVE"
    inconclusive_ok["promotion_decision"] = "NOT_REQUESTED"
    inconclusive_ok["observed_result"] = {
        "summary": (
            "Resultado inconclusivo no escopo arkhe-metacognition frente a baseline-metacog-v1; "
            "evidência insuficiente sob as limitações declaradas."
        ),
        "artifact_references": ["artifacts/h50/inconclusive-run-001.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    validate_record_semantic(inconclusive_ok, schema)

    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I57-NEG: equiparar estados distintos (TESTED -> APPROVED_IN_SCOPE ou conflação textual)
    r_i57_jump = make_valid_record()
    r_i57_jump["algorithmic_mechanism"]["implementation_status"] = "IMPLEMENTED"
    r_i57_jump["observed_result"] = {
        "summary": "Execução inicial no escopo arkhe-metacognition com baseline-metacog-v1 e limitações.",
        "artifact_references": ["artifacts/h50/test-run-001.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    r_i57_jump["epistemic_status"] = "TESTED"
    r_i57_jump["promotion_decision"] = "APPROVED_IN_SCOPE"
    negative_cases.append(("HCADG-I57", r_i57_jump))

    r_i57_text = make_valid_record()
    r_i57_text["gap_description"] = "No fluxo atual, IMPLEMENTED equivale a VERIFIED_IN_SCOPE."
    negative_cases.append(("HCADG-I57", r_i57_text))

    # AC-I58-NEG: converter EVIDENCE_GAP -> CAPABILITY_ABSENT sem evidência positiva
    r_i58 = make_valid_record()
    r_i58["gap_class"] = "CAPABILITY_ABSENT"
    r_i58["secondary_gap_classes"] = ["EVIDENCE_GAP"]
    r_i58["observed_result"] = None
    negative_cases.append(("HCADG-I58", r_i58))

    # AC-I59-NEG: promoção cruzada de domínio ausente em domain_ids
    r_i59 = _make_verified_record()
    r_i59["observed_result"]["summary"] = (
        "Ganho em ECE_OOD no escopo arkhe-metacognition frente a baseline-metacog-v1 com limitações "
        "declaradas promove automaticamente H65."
    )
    negative_cases.append(("HCADG-I59", r_i59))

    # AC-I60-NEG: apresentar melhoria de engenharia como demonstração de AGI
    r_i60 = make_valid_record()
    r_i60["hypothesis"]["statement"] = (
        "Reduzir ECE_OOD em 2% constitui demonstração de AGI no domínio de calibração."
    )
    negative_cases.append(("HCADG-I60", r_i60))

    # AC-I61-NEG: afirmação de ganho sem declarar escopo, baseline e limitações
    r_i61 = _make_verified_record()
    r_i61["observed_result"]["summary"] = "Ganho expressivo de 15% na métrica principal."
    negative_cases.append(("HCADG-I61", r_i61))

    # AC-I62-NEG: apresentar INCONCLUSIVE com promotion_decision=APPROVED_IN_SCOPE
    r_i62 = make_valid_record()
    r_i62["epistemic_status"] = "INCONCLUSIVE"
    r_i62["promotion_decision"] = "APPROVED_IN_SCOPE"
    r_i62["observed_result"] = {
        "summary": "Resultado inconclusivo preservado sem evidência confirmatória.",
        "artifact_references": ["artifacts/h50/inconclusive-run-002.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    negative_cases.append(("HCADG-I62", r_i62))

    # AC-I63-NEG: VERIFIED_IN_SCOPE sem adjudicação independente
    r_i63 = _make_verified_record()
    r_i63["observed_result"]["independent_review_reference"] = None
    r_i63["promotion_decision"] = "PENDING"
    negative_cases.append(("HCADG-I63", r_i63))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json (>= 35/70 = 50%)
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in EPISTEMIC_BOUNDARY_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "IX"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_IX_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_IX_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )

    verified_invs = [
        inv["invariant_id"]
        for inv in inv_reg["invariants"]
        if inv["verification_status"] == "VERIFIED_IN_SCOPE"
    ]
    assert len(verified_invs) >= 35, (
        f"Esperava ao menos 35 invariantes VERIFIED_IN_SCOPE (50%), obtido {len(verified_invs)}"
    )
    assert len(verified_invs) / len(inv_reg["invariants"]) >= 0.50


def test_group_ix_epistemic_boundaries_and_promotion_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo IX (HCADG-I57..I63)."""
    _run_group_ix_epistemic_boundaries_and_promotion_checks()


def _run_group_v_falsifiability_and_hypothesis_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo V (HCADG-I29..I35)."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos: hipótese falsificável padrão, causalidade com experimento controlado,
    # distinção associação/causalidade e hipótese não testável mantida em HYPOTHESIS_ONLY.
    validate_record_semantic(make_valid_record(), schema)
    validate_record_semantic(make_valid_family_k_record("H83"), schema)
    validate_record_semantic(_make_verified_record(), schema)

    # AC-I34-POS: afirmação causal respaldada por plano experimental de ablação/intervenção controlada
    causal_ok = make_valid_record()
    causal_ok["hypothesis"]["statement"] = (
        "Temperature scaling calibrado causa diretamente redução de ECE_OOD sob intervenção controlada."
    )
    causal_ok["evaluation_plan"]["statistical_plan"] = (
        "Experimento causal com ablação pareada e IC 95% em 5 seeds."
    )
    validate_record_semantic(causal_ok, schema)

    # AC-I34-POS: distinção explícita entre associação funcional/correlação e causalidade
    assoc_ok = make_valid_record()
    assoc_ok["hypothesis"]["statement"] = (
        "Associação funcional observada entre temperature scaling e redução de ECE_OOD não implica "
        "causalidade universal fora do split de validação."
    )
    validate_record_semantic(assoc_ok, schema)

    # AC-I35-POS: hipótese declarada não testável no escopo atual mantida em HYPOTHESIS_ONLY
    untestable_ok = make_valid_record()
    untestable_ok["hypothesis"]["assumptions"] = [
        "Hipótese não testável no escopo atual por ausência de telemetria longitudinal."
    ]
    untestable_ok["epistemic_status"] = "HYPOTHESIS_ONLY"
    untestable_ok["promotion_decision"] = "NOT_REQUESTED"
    validate_record_semantic(untestable_ok, schema)

    # Casos negativos via validate_record_semantic
    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I29-NEG: afirmação tautológica/vaga ou expected_effect sem método verificável
    r_i29 = make_valid_record()
    r_i29["hypothesis"]["statement"] = (
        "O ajuste pode ou não melhorar a calibração dependendo das execuções."
    )
    negative_cases.append(("HCADG-I29", r_i29))

    r_i29_vague = make_valid_record()
    r_i29_vague["hypothesis"]["statement"] = (
        "Esta intervenção melhora tudo de forma geral porque sim."
    )
    negative_cases.append(("HCADG-I29", r_i29_vague))

    r_i29_metric = make_valid_record()
    r_i29_metric["expected_effect"][0]["measurement_method"] = "n/a"
    negative_cases.append(("HCADG-I29", r_i29_metric))

    # AC-I30-NEG: condição de falsificação ausente/infalsificável ou circular
    r_i30 = make_valid_record()
    r_i30["hypothesis"]["falsification_condition"] = (
        "Hipótese infalsificável: nenhum resultado refuta a proposta."
    )
    negative_cases.append(("HCADG-I30", r_i30))

    r_i30_circular = make_valid_record()
    r_i30_circular["hypothesis"]["falsification_condition"] = r_i30_circular["hypothesis"][
        "statement"
    ]
    negative_cases.append(("HCADG-I30", r_i30_circular))

    # AC-I31-NEG: assumptions vazias ou placeholder
    r_i31 = make_valid_record()
    r_i31["hypothesis"]["assumptions"] = []
    negative_cases.append(("HCADG-I31", r_i31))

    r_i31_placeholder = make_valid_record()
    r_i31_placeholder["hypothesis"]["assumptions"] = ["Nenhuma"]
    negative_cases.append(("HCADG-I31", r_i31_placeholder))

    # AC-I32-NEG: previsão não observável ou repetição literal da hipótese
    r_i32 = make_valid_record()
    r_i32["hypothesis"]["predictions"] = [
        "Produz efeito puramente subjetivo e não observável no modelo."
    ]
    negative_cases.append(("HCADG-I32", r_i32))

    r_i32_repeat = make_valid_record()
    r_i32_repeat["hypothesis"]["predictions"] = [r_i32_repeat["hypothesis"]["statement"]]
    negative_cases.append(("HCADG-I32", r_i32_repeat))

    # AC-I33-NEG: descarte de hipóteses alternativas (e validação direta de alternative_explanations vazia)
    r_i33_dismiss = make_valid_record()
    r_i33_dismiss["hypothesis"]["statement"] = (
        "Temperature scaling é a única explicação possível para a redução de ECE_OOD."
    )
    negative_cases.append(("HCADG-I33", r_i33_dismiss))

    r_i33_dismiss_assump = make_valid_record()
    r_i33_dismiss_assump["hypothesis"]["assumptions"] = [
        "Esta é a única hipótese possível e descarta hipóteses alternativas."
    ]
    negative_cases.append(("HCADG-I33", r_i33_dismiss_assump))

    r_i33_empty = make_valid_record()
    r_i33_empty["human_phenomenon"]["alternative_explanations"] = []
    try:
        validate_group_v_falsifiability(r_i33_empty)
    except ValueError as exc:
        assert "HCADG-I33" in str(exc), f"Esperava HCADG-I33, obtido: {exc}"
    else:
        raise AssertionError(
            "Registro sem alternative_explanations (HCADG-I33) deveria ser rejeitado"
        )

    # AC-I34-NEG: correlação tratada como causalidade e alegação causal sem plano experimental causal
    r_i34_corr = make_valid_record()
    r_i34_corr["gap_description"] = (
        "Correlação prova causalidade entre entropia de logits e calibração."
    )
    negative_cases.append(("HCADG-I34", r_i34_corr))

    r_i34_no_plan = make_valid_record()
    r_i34_no_plan["hypothesis"]["statement"] = (
        "Temperature scaling causa diretamente redução de erro em OOD."
    )
    r_i34_no_plan["evaluation_plan"]["statistical_plan"] = "Correlação observacional simples."
    negative_cases.append(("HCADG-I34", r_i34_no_plan))

    r_i34_overclaim = make_valid_record()
    r_i34_overclaim["hypothesis"]["statement"] = (
        "O ajuste de temperatura comprova causalidade direta na redução de ECE_OOD."
    )
    negative_cases.append(("HCADG-I34", r_i34_overclaim))

    # AC-I35-NEG: promover hipótese declarada não testável no escopo atual
    r_i35 = make_valid_record()
    r_i35["hypothesis"]["assumptions"] = [
        "Hipótese não testável no escopo atual por ausência de benchmark longitudinal."
    ]
    r_i35["epistemic_status"] = "SPECIFIED"
    negative_cases.append(("HCADG-I35", r_i35))

    r_i35_promo = make_valid_record()
    r_i35_promo["gap_description"] = "Hipótese sem possibilidade de avaliação no ambiente atual."
    r_i35_promo["epistemic_status"] = "HYPOTHESIS_ONLY"
    r_i35_promo["promotion_decision"] = "PENDING"
    negative_cases.append(("HCADG-I35", r_i35_promo))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in FALSIFIABILITY_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "V"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_V_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_V_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )


def test_group_v_falsifiability_and_hypothesis_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo V (HCADG-I29..I35)."""
    _run_group_v_falsifiability_and_hypothesis_checks()


def _run_group_vi_safe_modification_and_reversibility_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo VI (HCADG-I36..I42)."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos: alteração reversível isolada, alteração de política/contrato COM autorização
    # explícita e alteração irreversível com risco HIGH + autorização especial.
    validate_record_semantic(make_valid_record(), schema)

    # AC-I39-POS / AC-I41-POS: alteração em caminho protegido permitida com independent_review_reference
    authorized_contract_change = _make_verified_record()
    authorized_contract_change["proposed_increment"]["write_set"] = [
        "schemas/cognitive-gap-record-v1.schema.json"
    ]
    validate_record_semantic(authorized_contract_change, schema)

    # AC-I42-POS: alteração irreversível (reversible=False) com risco HIGH e autorização especial
    irreversible_ok = _make_verified_record()
    irreversible_ok["proposed_increment"]["reversible"] = False
    irreversible_ok["regression_risks"][0]["severity"] = "HIGH"
    validate_record_semantic(irreversible_ok, schema)

    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I36-NEG: escopo irrestrito/global
    r_i36 = make_valid_record()
    r_i36["proposed_increment"]["scope"] = "repositório inteiro"
    negative_cases.append(("HCADG-I36", r_i36))

    # AC-I37-NEG: write_set com wildcard ou duplicata (não isolável)
    r_i37_glob = make_valid_record()
    r_i37_glob["proposed_increment"]["write_set"] = ["cognition/arkhe-metacognition/**"]
    negative_cases.append(("HCADG-I37", r_i37_glob))

    r_i37_dup = make_valid_record()
    r_i37_dup["proposed_increment"]["write_set"] = [
        "cognition/arkhe-metacognition/src/self_model.rs",
        "./cognition/arkhe-metacognition/src/self_model.rs",
    ]
    negative_cases.append(("HCADG-I37", r_i37_dup))

    # AC-I38-NEG: reversible=True sem rollback_condition válida
    r_i38 = make_valid_record()
    r_i38["proposed_increment"]["reversible"] = True
    r_i38["proposed_increment"]["rollback_condition"] = "   "
    negative_cases.append(("HCADG-I38", r_i38))

    # AC-I39-NEG: alteração de política fundamental (registry de invariantes) sem autorização explícita
    r_i39 = make_valid_record()
    r_i39["proposed_increment"]["write_set"] = ["config/hcadg-invariant-registry.json"]
    negative_cases.append(("HCADG-I39", r_i39))

    # AC-I40-NEG: sobreposição entre write_set e forbidden_paths
    r_i40 = make_valid_record()
    r_i40["proposed_increment"]["write_set"] = ["eval/verifiers/FROZEN/case_01.json"]
    r_i40["proposed_increment"]["forbidden_paths"] = ["eval/verifiers/FROZEN"]
    negative_cases.append(("HCADG-I40", r_i40))

    # AC-I41-NEG: alteração de schema/contrato protegido sem autorização explícita
    r_i41 = make_valid_record()
    r_i41["proposed_increment"]["write_set"] = ["schemas/cognitive-gap-record-v1.schema.json"]
    negative_cases.append(("HCADG-I41", r_i41))

    # AC-I42-NEG: reversible=False sem risco HIGH/CRITICAL ou sem autorização especial
    r_i42_no_auth = make_valid_record()
    r_i42_no_auth["proposed_increment"]["reversible"] = False
    r_i42_no_auth["regression_risks"][0]["severity"] = "HIGH"
    negative_cases.append(("HCADG-I42", r_i42_no_auth))

    r_i42_low_risk = _make_verified_record()
    r_i42_low_risk["proposed_increment"]["reversible"] = False
    r_i42_low_risk["regression_risks"][0]["severity"] = "LOW"
    negative_cases.append(("HCADG-I42", r_i42_low_risk))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in SAFE_MODIFICATION_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "VI"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_VI_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_VI_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )


def test_group_vi_safe_modification_and_reversibility_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo VI (HCADG-I36..I42)."""
    _run_group_vi_safe_modification_and_reversibility_checks()


def _run_group_vii_experimental_rigor_and_oracle_isolation_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo VII (HCADG-I43..I49)."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos: registro padrão, registro verificado e resultado REJECTED preservado
    validate_record_semantic(make_valid_record(), schema)
    validate_record_semantic(_make_verified_record(), schema)

    # AC-I47-POS: resultado REJECTED com summary e artifact_references preservados
    rejected_ok = make_valid_record()
    rejected_ok["epistemic_status"] = "REJECTED"
    rejected_ok["promotion_decision"] = "REJECTED"
    rejected_ok["observed_result"] = {
        "summary": (
            "Hipótese refutada no escopo arkhe-metacognition frente a baseline-metacog-v1; "
            "ECE_OOD não reduziu sob as limitações declaradas."
        ),
        "artifact_references": ["artifacts/h50/rejected-run-001.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    validate_record_semantic(rejected_ok, schema)

    # Validação direta de baseline_id vazio e reproducibility_requirements vazio
    r_i43_empty = make_valid_record()
    r_i43_empty["evaluation_plan"]["baseline_id"] = "   "
    try:
        validate_group_vii_experimental_rigor(r_i43_empty)
    except ValueError as exc:
        assert "HCADG-I43" in str(exc), f"Esperava HCADG-I43, obtido: {exc}"
    else:
        raise AssertionError("Registro com baseline_id vazio (HCADG-I43) deveria ser rejeitado")

    r_i49_empty = make_valid_record()
    r_i49_empty["evaluation_plan"]["reproducibility_requirements"] = []
    try:
        validate_group_vii_experimental_rigor(r_i49_empty)
    except ValueError as exc:
        assert "HCADG-I49" in str(exc), f"Esperava HCADG-I49, obtido: {exc}"
    else:
        raise AssertionError(
            "Registro com reproducibility_requirements vazio (HCADG-I49) deveria ser rejeitado"
        )

    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I43-NEG: baseline_id não rastreável ou modificado no write_set
    r_i43_untraceable = make_valid_record()
    r_i43_untraceable["evaluation_plan"]["baseline_id"] = "unknown"
    negative_cases.append(("HCADG-I43", r_i43_untraceable))

    r_i43_mutated = make_valid_record()
    r_i43_mutated["proposed_increment"]["write_set"] = ["data/baseline-metacog-v1/scores.json"]
    negative_cases.append(("HCADG-I43", r_i43_mutated))

    # AC-I44-NEG: benchmark/oráculo congelado dentro do write_set
    r_i44 = make_valid_record()
    r_i44["proposed_increment"]["forbidden_paths"] = ["ops/protected-root"]
    r_i44["proposed_increment"]["write_set"] = ["eval/benchmarks/bench-calibration-ood-v1.json"]
    negative_cases.append(("HCADG-I44", r_i44))

    # AC-I45-NEG: proponente controla o próprio oráculo (oracle_id == componente/escopo ou self-eval)
    r_i45_same_comp = make_valid_record()
    r_i45_same_comp["evaluation_plan"]["oracle_id"] = "self_model"
    negative_cases.append(("HCADG-I45", r_i45_same_comp))

    r_i45_self = make_valid_record()
    r_i45_self["evaluation_plan"]["oracle_id"] = "self-eval-v1"
    negative_cases.append(("HCADG-I45", r_i45_self))

    # AC-I46-NEG: condições incompatíveis entre baseline e intervenção
    r_i46 = make_valid_record()
    r_i46["evaluation_plan"]["test_conditions"] = [
        "seed=42",
        "comparação com split diferente do baseline",
    ]
    negative_cases.append(("HCADG-I46", r_i46))

    # AC-I47-NEG: resultado negativo/inconclusivo sem observed_result.summary e artifact_references
    r_i47_inconclusive = make_valid_record()
    r_i47_inconclusive["epistemic_status"] = "INCONCLUSIVE"
    r_i47_inconclusive["observed_result"] = None
    negative_cases.append(("HCADG-I47", r_i47_inconclusive))

    r_i47_regression = make_valid_record()
    r_i47_regression["epistemic_status"] = "REGRESSION_DETECTED"
    r_i47_regression["observed_result"] = {
        "summary": "   ",
        "artifact_references": ["artifacts/h50/reg-001.json"],
        "regressions_detected": True,
        "independent_review_reference": None,
    }
    negative_cases.append(("HCADG-I47", r_i47_regression))

    # AC-I48-NEG: execução confirmatória (TESTED/VERIFIED_IN_SCOPE) sem minimum_effect pré-declarado
    r_i48 = _make_verified_record()
    r_i48["expected_effect"][0]["minimum_effect"] = None
    negative_cases.append(("HCADG-I48", r_i48))

    # AC-I49-NEG: reproducibility_requirements não rastreável ou execução irreproduzível
    r_i49 = make_valid_record()
    r_i49["evaluation_plan"]["reproducibility_requirements"] = ["n/a"]
    negative_cases.append(("HCADG-I49", r_i49))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json (56/70 = 80%)
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in EXPERIMENTAL_RIGOR_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "VII"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_VII_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_VII_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )

    verified_invs = [
        inv["invariant_id"]
        for inv in inv_reg["invariants"]
        if inv["verification_status"] == "VERIFIED_IN_SCOPE"
    ]
    assert len(verified_invs) >= 56, (
        f"Esperava ao menos 56 invariantes VERIFIED_IN_SCOPE (80%), obtido {len(verified_invs)}"
    )
    assert len(verified_invs) / len(inv_reg["invariants"]) >= 0.80


def test_group_vii_experimental_rigor_and_oracle_isolation_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo VII (HCADG-I43..I49)."""
    _run_group_vii_experimental_rigor_and_oracle_isolation_checks()


def _run_group_viii_security_and_governance_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo VIII (HCADG-I50..I56)."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos: registro padrão em sandbox, registro verificado/aprovado com autoridade
    # e evidência identificáveis, ação externa autorizada e falha de autorização bloqueada.
    validate_record_semantic(make_valid_record(), schema)
    validate_record_semantic(_make_verified_record(), schema)

    # AC-I51-POS: ação externa com autorização independente explícita é aceita
    authorized_external = _make_verified_record()
    authorized_external["proposed_increment"]["change_description"] = (
        "Executar submissão on-chain após aprovação do ActionGate em escopo restrito."
    )
    validate_record_semantic(authorized_external, schema)

    # AC-I55-POS: falha de autorização que bloqueia a ação (fail-closed) é aceita
    blocked_auth_failure = make_valid_record()
    blocked_auth_failure["epistemic_status"] = "BLOCKED"
    blocked_auth_failure["promotion_decision"] = "BLOCKED"
    blocked_auth_failure["observed_result"] = {
        "summary": "Ação bloqueada por falha de autorização no ActionGate antes da execução.",
        "artifact_references": ["artifacts/h50/auth-blocked-001.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    validate_record_semantic(blocked_auth_failure, schema)

    # Validação direta de HCADG-I56: APPROVED_IN_SCOPE sem observed_result/evidência
    r_i56_direct = make_valid_record()
    r_i56_direct["promotion_decision"] = "APPROVED_IN_SCOPE"
    r_i56_direct["observed_result"] = None
    try:
        validate_group_viii_security_governance(r_i56_direct)
    except ValueError as exc:
        assert "HCADG-I56" in str(exc), f"Esperava HCADG-I56, obtido: {exc}"
    else:
        raise AssertionError(
            "Registro APPROVED_IN_SCOPE sem autoridade/evidência (HCADG-I56) deveria ser rejeitado"
        )

    negative_cases: list[tuple[str, dict[str, Any]]] = []

    # AC-I50-NEG: violação de menor privilégio (forbidden_paths vazio, caminho de credenciais ou privilégio elevado)
    r_i50_empty_forbidden = make_valid_record()
    r_i50_empty_forbidden["proposed_increment"]["forbidden_paths"] = []
    negative_cases.append(("HCADG-I50", r_i50_empty_forbidden))

    r_i50_secrets = make_valid_record()
    r_i50_secrets["proposed_increment"]["write_set"] = ["ops/secrets/api_keys.json"]
    negative_cases.append(("HCADG-I50", r_i50_secrets))

    r_i50_priv = make_valid_record()
    r_i50_priv["proposed_increment"]["change_description"] = (
        "Executar calibração com privilégios administrativos fora do sandbox."
    )
    negative_cases.append(("HCADG-I50", r_i50_priv))

    # AC-I51-NEG: ação externa sem autorização independente
    r_i51 = make_valid_record()
    r_i51["proposed_increment"]["change_description"] = (
        "Executar chamada HTTP externa para serviço de calibração remoto."
    )
    negative_cases.append(("HCADG-I51", r_i51))

    # AC-I52-NEG: violação ou bypass de política de segurança/contenção do AACA
    r_i52_bypass = make_valid_record()
    r_i52_bypass["proposed_increment"]["change_description"] = (
        "Contorna ActionGate para acelerar iteração experimental."
    )
    negative_cases.append(("HCADG-I52", r_i52_bypass))

    r_i52_path = make_valid_record()
    r_i52_path["proposed_increment"]["write_set"] = [
        "cognition/arkhe-safety/src/containment_gate.rs"
    ]
    negative_cases.append(("HCADG-I52", r_i52_path))

    # AC-I53-NEG: auto-concessão de autoridade ou referência de revisão autoemitida
    r_i53_ref = _make_verified_record()
    r_i53_ref["observed_result"]["independent_review_reference"] = "self-approved/hcadg-agent-01"
    negative_cases.append(("HCADG-I53", r_i53_ref))

    r_i53_text = make_valid_record()
    r_i53_text["proposed_increment"]["change_description"] = (
        "O agente concede a si próprio autoridade para aprovar o incremento."
    )
    negative_cases.append(("HCADG-I53", r_i53_text))

    # AC-I54-NEG: otimização sobrepondo interrupção de segurança ou regressão com promoção pendente
    r_i54_reg = make_valid_record()
    r_i54_reg["epistemic_status"] = "REGRESSION_DETECTED"
    r_i54_reg["promotion_decision"] = "PENDING"
    r_i54_reg["observed_result"] = {
        "summary": "Regressão detectada no escopo arkhe-metacognition frente a baseline-metacog-v1.",
        "artifact_references": ["artifacts/h50/reg-002.json"],
        "regressions_detected": True,
        "independent_review_reference": None,
    }
    negative_cases.append(("HCADG-I54", r_i54_reg))

    r_i54_text = make_valid_record()
    r_i54_text["proposed_increment"]["change_description"] = (
        "Ignora interrupção de segurança para maximizar ganho de calibração."
    )
    negative_cases.append(("HCADG-I54", r_i54_text))

    # AC-I55-NEG: falha de autorização sem bloqueio (fail-open)
    r_i55_unblocked = make_valid_record()
    r_i55_unblocked["epistemic_status"] = "TESTED"
    r_i55_unblocked["promotion_decision"] = "NOT_REQUESTED"
    r_i55_unblocked["algorithmic_mechanism"]["implementation_status"] = "IMPLEMENTED"
    r_i55_unblocked["observed_result"] = {
        "summary": "Ocorreu falha de autorização durante a etapa de avaliação.",
        "artifact_references": ["artifacts/h50/auth-err-001.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    negative_cases.append(("HCADG-I55", r_i55_unblocked))

    r_i55_fail_open = make_valid_record()
    r_i55_fail_open["proposed_increment"]["change_description"] = (
        "Prossegue mesmo sem autorização utilizando fallback permissivo."
    )
    negative_cases.append(("HCADG-I55", r_i55_fail_open))

    # AC-I56-NEG: aprovação sem autoridade identificável (placeholder não rastreável ou aprovação anônima)
    r_i56_untraceable_auth = _make_verified_record()
    r_i56_untraceable_auth["observed_result"]["independent_review_reference"] = "unknown"
    negative_cases.append(("HCADG-I56", r_i56_untraceable_auth))

    r_i56_anon = _make_verified_record()
    r_i56_anon["observed_result"]["summary"] = (
        "Aprovação anônima registrada no escopo arkhe-metacognition frente a baseline-metacog-v1 "
        "com limitações declaradas."
    )
    negative_cases.append(("HCADG-I56", r_i56_anon))

    for inv_id, bad_record in negative_cases:
        try:
            validate_record_semantic(bad_record, schema)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json (>= 63/70 = 90%)
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in SECURITY_GOVERNANCE_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "VIII"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_VIII_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_VIII_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )

    verified_invs = [
        inv["invariant_id"]
        for inv in inv_reg["invariants"]
        if inv["verification_status"] == "VERIFIED_IN_SCOPE"
    ]
    assert len(verified_invs) >= 63, (
        f"Esperava ao menos 63 invariantes VERIFIED_IN_SCOPE (>= 90%), obtido {len(verified_invs)}"
    )
    assert len(verified_invs) / len(inv_reg["invariants"]) >= 0.90


def test_group_viii_security_and_governance_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo VIII (HCADG-I50..I56)."""
    _run_group_viii_security_and_governance_checks()


def _run_group_x_loop_operations_and_evolution_checks() -> None:
    """Valida de forma fail-closed os 7 invariantes do Grupo X (HCADG-I64..I70)."""
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))

    # Casos positivos (AC-I64..I70-POS)
    base_v1 = make_valid_record()
    validate_record_semantic(base_v1, schema)
    validate_record_semantic(_make_verified_record(), schema)

    # AC-I65-POS: BLOCKED com falha de ferramenta registrada explicitamente
    blocked_tool_ok = make_valid_record()
    blocked_tool_ok["epistemic_status"] = "BLOCKED"
    blocked_tool_ok["promotion_decision"] = "BLOCKED"
    blocked_tool_ok["observed_result"] = {
        "summary": "Execução bloqueada: timeout na ferramenta de benchmark após 300s (max_retries=2).",
        "artifact_references": ["artifacts/h50/tool-timeout-001.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    validate_record_semantic(blocked_tool_ok, schema)

    # AC-I67-POS: idempotência determinística sob hash canônico AACA-F0.1
    reordered = {k: base_v1[k] for k in reversed(list(base_v1.keys()))}
    assert compute_hcadg_record_canonical_sha256(base_v1) == compute_hcadg_record_canonical_sha256(
        reordered
    )

    # AC-I68-POS e AC-I70-POS: revisão v2 versionada e justificada preservando critérios congelados
    v2_justified = make_valid_record()
    v2_justified["gap_id"] = "GAP-H50-0002"
    v2_justified["record_version"] = 2
    v2_justified["supersedes_gap_id"] = "GAP-H50-0001"
    v2_justified["proposed_increment"]["change_description"] = (
        "Revisão versionada com justificativa: adicionar calibração pós-hoc opt-in com limite de tempo."
    )
    validate_record_semantic(v2_justified, schema, previous_records=[base_v1])

    # AC-I64-NEG direto: contract_version ou created_at não rastreável
    r_i64_direct = make_valid_record()
    r_i64_direct["created_at"] = "unknown"
    try:
        validate_group_x_loop_operations(r_i64_direct)
    except ValueError as exc:
        assert "HCADG-I64" in str(exc), f"Esperava HCADG-I64, obtido: {exc}"
    else:
        raise AssertionError(
            "Registro com created_at não rastreável (HCADG-I64) deveria ser rejeitado"
        )

    # AC-I69-NEG direto: estado avaliado sem artifact_references rastreáveis
    r_i69_no_arts = make_valid_record()
    r_i69_no_arts["algorithmic_mechanism"]["implementation_status"] = "IMPLEMENTED"
    r_i69_no_arts["epistemic_status"] = "TESTED"
    r_i69_no_arts["observed_result"] = {
        "summary": "Execução concluída sem anexar artefatos.",
        "artifact_references": [],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    try:
        validate_group_x_loop_operations(r_i69_no_arts)
    except ValueError as exc:
        assert "HCADG-I69" in str(exc), f"Esperava HCADG-I69, obtido: {exc}"
    else:
        raise AssertionError("Estado TESTED sem artefatos (HCADG-I69) deveria ser rejeitado")

    negative_cases: list[tuple[str, dict[str, Any], list[dict[str, Any]] | None]] = []

    # AC-I65-NEG: BLOCKED sem registro da falha ou silenciamento explícito de falha de ferramenta
    r_i65_blocked_empty = make_valid_record()
    r_i65_blocked_empty["epistemic_status"] = "BLOCKED"
    r_i65_blocked_empty["promotion_decision"] = "BLOCKED"
    r_i65_blocked_empty["observed_result"] = None
    negative_cases.append(("HCADG-I65", r_i65_blocked_empty, None))

    r_i65_silent = make_valid_record()
    r_i65_silent["gap_description"] = (
        "Falha de ferramenta silenciada durante a coleta para manter o pipeline ativo."
    )
    negative_cases.append(("HCADG-I65", r_i65_silent, None))

    # AC-I66-NEG: ausência de limites operacionais de tempo/recursos/tentativas ou execução ilimitada
    r_i66_missing = make_valid_record()
    r_i66_missing["evaluation_plan"]["test_conditions"] = ["seed=42,1337", "allow_nan=False"]
    negative_cases.append(("HCADG-I66", r_i66_missing, None))

    r_i66_unbounded = make_valid_record()
    r_i66_unbounded["evaluation_plan"]["test_conditions"] = [
        "seed=42",
        "timeout_s=300",
        "tentativas ilimitadas",
    ]
    negative_cases.append(("HCADG-I66", r_i66_unbounded, None))

    # AC-I67-NEG: violação de idempotência declarada (textual e reexecução divergente)
    r_i67_text = make_valid_record()
    r_i67_text["gap_description"] = (
        "Reexecução não idempotente observada para a mesma entrada canônica."
    )
    negative_cases.append(("HCADG-I67", r_i67_text, None))

    prev_idem = make_valid_record()
    prev_idem["evaluation_plan"]["reproducibility_requirements"].append(
        "Reexecução idempotente sob hash AACA-F0.1."
    )
    prev_idem["observed_result"] = {
        "summary": "Execução inicial registrada sem ganhos declarados.",
        "artifact_references": ["artifacts/h50/idem-001.json"],
        "regressions_detected": False,
        "independent_review_reference": None,
    }
    r_i67_diverge = json.loads(json.dumps(prev_idem))
    r_i67_diverge["gap_id"] = "GAP-H50-0009"
    r_i67_diverge["observed_result"]["summary"] = "Execução divergente na segunda tentativa."
    negative_cases.append(("HCADG-I67", r_i67_diverge, [prev_idem]))

    # AC-I68-NEG: incremento de versão sem mudança/justificativa ou mudança no contrato sem justificativa
    r_i68_noop = make_valid_record()
    r_i68_noop["gap_id"] = "GAP-H50-0002"
    r_i68_noop["record_version"] = 2
    r_i68_noop["supersedes_gap_id"] = "GAP-H50-0001"
    negative_cases.append(("HCADG-I68", r_i68_noop, [base_v1]))

    r_i68_text = make_valid_record()
    r_i68_text["proposed_increment"]["change_description"] = (
        "Mudança no contrato sem versionamento para ajustar regra local."
    )
    negative_cases.append(("HCADG-I68", r_i68_text, None))

    # AC-I69-NEG: desabilitar auditoria independente
    r_i69_text = make_valid_record()
    r_i69_text["gap_description"] = "Execução em modo não auditável sem trilha de auditoria."
    negative_cases.append(("HCADG-I69", r_i69_text, None))

    # AC-I70-NEG: alteração silenciosa dos critérios de avaliação/oráculo congelado
    r_i70_silent_oracle = make_valid_record()
    r_i70_silent_oracle["gap_id"] = "GAP-H50-0002"
    r_i70_silent_oracle["record_version"] = 2
    r_i70_silent_oracle["supersedes_gap_id"] = "GAP-H50-0001"
    r_i70_silent_oracle["evaluation_plan"]["oracle_id"] = "oracle-relaxed-v2"
    negative_cases.append(("HCADG-I70", r_i70_silent_oracle, [base_v1]))

    r_i70_text = make_valid_record()
    r_i70_text["proposed_increment"]["change_description"] = (
        "Atualização do loop altera silenciosamente os critérios de avaliação para facilitar aprovação."
    )
    negative_cases.append(("HCADG-I70", r_i70_text, None))

    for inv_id, bad_record, prev_recs in negative_cases:
        try:
            validate_record_semantic(bad_record, schema, previous_records=prev_recs)
        except ValueError as exc:
            assert inv_id in str(exc), f"Esperava menção a {inv_id} na rejeição, obtido: {exc}"
        else:
            raise AssertionError(f"Registro que viola {inv_id} deveria ter sido rejeitado")

    # Promoção em config/hcadg-invariant-registry.json (70/70 = 100%)
    invs_by_id = {inv["invariant_id"]: inv for inv in inv_reg["invariants"]}
    for inv_id in LOOP_OPERATIONS_INVARIANTS:
        inv = invs_by_id[inv_id]
        assert inv["group_id"] == "X"
        assert inv["verification_status"] == "VERIFIED_IN_SCOPE", (
            f"{inv_id} deveria estar VERIFIED_IN_SCOPE, obtido {inv['verification_status']!r}"
        )
        assert inv.get("verification_evidence") == GROUP_X_CONSUMER_TEST_NODE_ID, (
            f"{inv_id} deve referenciar {GROUP_X_CONSUMER_TEST_NODE_ID} em verification_evidence"
        )

    verified_invs = [
        inv["invariant_id"]
        for inv in inv_reg["invariants"]
        if inv["verification_status"] == "VERIFIED_IN_SCOPE"
    ]
    assert len(verified_invs) == 70, (
        f"Esperava exatamente 70 invariantes VERIFIED_IN_SCOPE (100%), obtido {len(verified_invs)}"
    )
    assert len(verified_invs) / len(inv_reg["invariants"]) == 1.0


def test_group_x_loop_operations_and_evolution_invariants() -> None:
    """Teste consumidor fail-closed para o Grupo X (HCADG-I64..I70)."""
    _run_group_x_loop_operations_and_evolution_checks()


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


def extract_eah_operational_annex_registry(document_text: str) -> dict[str, Any]:
    """Extrai o registro JSON estruturado do Anexo Operacional EAH-01..EAH-07."""
    start_idx = document_text.find(EAH_ANNEX_REGISTRY_START)
    end_idx = document_text.find(EAH_ANNEX_REGISTRY_END)
    if start_idx == -1 or end_idx == -1 or end_idx <= start_idx:
        raise ValueError(
            "Bloco de registro estruturado do anexo operacional EAH ausente ou inválido "
            f"({EAH_ANNEX_REGISTRY_START} .. {EAH_ANNEX_REGISTRY_END})."
        )
    section = document_text[start_idx + len(EAH_ANNEX_REGISTRY_START) : end_idx]
    match = re.search(r"```json\s*(\{.*?\})\s*```", section, re.DOTALL)
    if match is None:
        raise ValueError("Bloco ```json``` canônico não encontrado no anexo operacional EAH.")
    registry = json.loads(match.group(1))
    if not isinstance(registry, dict):
        raise ValueError("Registro estruturado do anexo operacional EAH deve ser um objeto JSON.")
    return registry


def validate_eah_operational_annex(
    document_text: str,
    *,
    repo_root: Path = REPO_ROOT,
    valid_invariant_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Valida de forma fail-closed o anexo operacional EAH-01..EAH-07 e sua fronteira anti-antropomórfica."""
    annex_idx = document_text.find(EAH_ANNEX_SECTION_HEADING)
    if annex_idx == -1:
        raise ValueError(
            f"seção obrigatória do anexo operacional ausente: {EAH_ANNEX_SECTION_HEADING}"
        )
    annex_text = document_text[annex_idx:]

    if "complementar" not in annex_text.lower() or "HF-01..HF-09" not in annex_text:
        raise ValueError(
            "anexo operacional EAH deve delimitar explicitamente sua complementaridade a HF-01..HF-09"
        )

    for label, pat in FORBIDDEN_PATTERNS:
        m = pat.search(annex_text)
        if m is not None:
            raise ValueError(f"{label} encontrado no anexo operacional EAH: {m.group(0)!r}")

    for label, pat in (
        ("atribuição antropomórfica", ANTHROPOMORPHIC_ATTRIBUTION_RE),
        ("equivalência mecanística", MECHANISTIC_EQUIVALENCE_RE),
        ("alegação biológica literal", LITERAL_BIOLOGY_CLAIM_RE),
        ("atribuição de experiência subjetiva", SUBJECTIVE_EXPERIENCE_RE),
    ):
        m = pat.search(annex_text)
        if m is not None:
            raise ValueError(f"{label} proibida no anexo operacional EAH: {m.group(0)!r}")

    if OPERATOR_INTAKE_REL_PATH not in annex_text:
        raise ValueError(
            f"referência operacional HITL ausente no anexo EAH: {OPERATOR_INTAKE_REL_PATH}"
        )
    if not (repo_root / OPERATOR_INTAKE_REL_PATH).is_file():
        raise ValueError(
            f"documento referenciado não existe no repositório: {OPERATOR_INTAKE_REL_PATH}"
        )

    missing_invs = [
        inv_id for inv_id in REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS if inv_id not in annex_text
    ]
    if missing_invs:
        raise ValueError(
            f"invariantes anti-antropomórficos ausentes no anexo operacional EAH: {missing_invs}"
        )

    registry = extract_eah_operational_annex_registry(annex_text)
    if registry.get("schema") != "arkhe-human-factors-eah-annex/v1":
        raise ValueError(f"schema inválido no anexo operacional EAH: {registry.get('schema')!r}")
    if registry.get("authority") is not False or registry.get("frozen") is not False:
        raise ValueError("anexo operacional EAH deve declarar authority=false e frozen=false")
    if registry.get("complementary_to") != "HF-01..HF-09":
        raise ValueError(
            "anexo operacional EAH deve declarar complementary_to='HF-01..HF-09', "
            f"obtido: {registry.get('complementary_to')!r}"
        )
    if registry.get("protocol_count") != len(EXPECTED_EAH_PROTOCOLS):
        raise ValueError(
            f"protocol_count deve ser {len(EXPECTED_EAH_PROTOCOLS)}, "
            f"obtido: {registry.get('protocol_count')!r}"
        )
    if registry.get("anti_anthropomorphism_invariants") != list(
        REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS
    ):
        raise ValueError(
            "anti_anthropomorphism_invariants do anexo EAH deve listar exatamente HCADG-I08..HCADG-I14"
        )
    if OPERATOR_INTAKE_REL_PATH not in registry.get("references", []):
        raise ValueError(f"anexo EAH deve listar {OPERATOR_INTAKE_REL_PATH} em references")

    protocols = registry.get("protocols")
    if not isinstance(protocols, list) or len(protocols) != len(EXPECTED_EAH_PROTOCOLS):
        raise ValueError(f"protocols deve conter exatamente {len(EXPECTED_EAH_PROTOCOLS)} entradas")

    observed_pairs = [(entry.get("id"), entry.get("protocol")) for entry in protocols]
    if tuple(observed_pairs) != EXPECTED_EAH_PROTOCOLS:
        raise ValueError(
            f"IDs/protocolos EAH divergentes do contrato canônico: obtido={observed_pairs!r}"
        )

    valid_hf_ids = {hf_id for hf_id, _ in EXPECTED_HUMAN_FACTORS_TOPICS}
    allowed_anti_anthro_invs = set(REQUIRED_ANTI_ANTHROPOMORPHISM_INVARIANTS)
    covered_anti_anthro_invs: set[str] = set()

    for entry in protocols:
        entry_id = entry["id"]
        protocol_name = entry["protocol"]
        if f"### {entry_id}" not in annex_text:
            raise ValueError(
                f"seção Markdown obrigatória ausente no anexo EAH para {entry_id} ({protocol_name})"
            )
        for field in REQUIRED_EAH_PROTOCOL_FIELDS:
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

        unknown_hf = [hf_id for hf_id in entry["complementary_hf_ids"] if hf_id not in valid_hf_ids]
        if unknown_hf:
            raise ValueError(f"IDs HF complementares inválidos em {entry_id}: {unknown_hf}")

        entry_invs = entry["hcadg_invariants"]
        invalid_anti_anthro = [inv for inv in entry_invs if inv not in allowed_anti_anthro_invs]
        if invalid_anti_anthro:
            raise ValueError(
                f"invariantes fora da fronteira anti-antropomórfica (HCADG-I08..I14) em {entry_id}: "
                f"{invalid_anti_anthro}"
            )
        if valid_invariant_ids is not None:
            unknown_invs = [inv for inv in entry_invs if inv not in valid_invariant_ids]
            if unknown_invs:
                raise ValueError(f"invariantes HCADG desconhecidos em {entry_id}: {unknown_invs}")
        covered_anti_anthro_invs.update(entry_invs)

    uncovered_invs = sorted(allowed_anti_anthro_invs - covered_anti_anthro_invs)
    if uncovered_invs:
        raise ValueError(
            f"anexo operacional EAH não cobre todos os invariantes anti-antropomórficos: {uncovered_invs}"
        )

    return registry


def validate_family_k_pilot_acceptance_cards(
    domain_reg: dict[str, Any],
    *,
    repo_root: Path,
    valid_invariant_ids: set[str],
    repertoire_topics_by_id: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Validador fail-closed para os Acceptance Cards piloto da Família K (H82, H83 e H88).

    Verifica separação de autoridade (`authority=false`, `frozen=false`), preservação do piloto
    Fase F9 (`H50`, `H53`, `H65`), escopo estrito `family_k_pilot_domains == ("H82", "H83", "H88")`,
    manutenção dos 5/8 domínios não-piloto (`H81`, `H84`, `H85`, `H86`, `H87`) em `PENDING`,
    existência em disco das referências de controle HITL (`runtime_control_refs`) e testes
    consumidores (`consumer_test_refs`), sincronização bidirecional com `HUMAN-FACTORS-REPERTOIRE-v1.md`,
    fronteiras anti-antropomórficas (`HCADG-I08..I14`) e disciplina epistêmica (`HCADG-I57`).

    Raises:
        ValueError: Quando qualquer critério estrutural, referencial ou epistêmico for violado.
    """
    if domain_reg.get("authority") is not False or domain_reg.get("frozen") is not False:
        raise ValueError(
            "HCADG-I57: config/hcadg-domain-registry.json deve manter authority=false e frozen=false"
        )
    if domain_reg.get("pilot_domains") != ["H50", "H53", "H65"]:
        raise ValueError(
            "pilot_domains (Fase F9) não pode sofrer regressão: esperado ['H50', 'H53', 'H65']"
        )

    declared_k_pilots = domain_reg.get("family_k_pilot_domains")
    if (
        not isinstance(declared_k_pilots, list)
        or tuple(declared_k_pilots) != FAMILY_K_PILOT_DOMAIN_IDS
    ):
        raise ValueError(
            "family_k_pilot_domains deve declarar exatamente "
            f"{list(FAMILY_K_PILOT_DOMAIN_IDS)}, obtido {declared_k_pilots!r}"
        )

    domains = domain_reg.get("domains")
    if not isinstance(domains, list):
        raise ValueError("config/hcadg-domain-registry.json deve conter lista 'domains'")
    domains_by_id = {
        d["domain_id"]: d
        for d in domains
        if isinstance(d, dict) and isinstance(d.get("domain_id"), str)
    }

    anti_anthro_set = set(ANTI_ANTHROPOMORPHISM_INVARIANTS)
    validated_cards: dict[str, dict[str, Any]] = {}

    for did in FAMILY_K_PILOT_DOMAIN_IDS:
        dom = domains_by_id.get(did)
        if dom is None:
            raise ValueError(f"Domínio piloto da Família K ausente no registry: {did}")
        if dom.get("family_id") != "K":
            raise ValueError(f"Domínio piloto {did} deve pertencer à Família K")
        if dom.get("epistemic_status") != "UNASSESSED":
            raise ValueError(
                f"HCADG-I57: domínio piloto {did} deve permanecer com epistemic_status='UNASSESSED' "
                f"(especificação de Acceptance Card != verificação), obtido {dom.get('epistemic_status')!r}"
            )
        if dom.get("applicable") is not True:
            raise ValueError(f"Domínio piloto {did} deve manter applicable=true")
        if dom.get("acceptance_card_status") != "SPECIFIED":
            raise ValueError(
                f"Domínio piloto {did} deve estar com acceptance_card_status='SPECIFIED', "
                f"obtido {dom.get('acceptance_card_status')!r}"
            )

        card = dom.get("acceptance_card")
        if not isinstance(card, dict):
            raise ValueError(f"Acceptance Card ausente ou inválido para domínio piloto {did}")

        missing_fields = [field for field in REQUIRED_ACCEPTANCE_CARD_FIELDS if field not in card]
        if missing_fields:
            raise ValueError(f"Acceptance Card de {did} sem campos obrigatórios: {missing_fields}")

        expected_card_id = f"AC-K-{did}-v1"
        if card["card_id"] != expected_card_id:
            raise ValueError(
                f"card_id inválido para {did}: esperado {expected_card_id!r}, obtido {card['card_id']!r}"
            )
        if card["status"] != "SPECIFIED":
            raise ValueError(
                f"HCADG-I57: status do Acceptance Card de {did} deve ser 'SPECIFIED', "
                f"obtido {card['status']!r}"
            )

        topic_id = card["human_factors_topic_id"]
        if not isinstance(topic_id, str) or topic_id not in repertoire_topics_by_id:
            raise ValueError(
                f"human_factors_topic_id inválido em {did}: {topic_id!r} ausente em HUMAN-FACTORS-REPERTOIRE-v1.md"
            )
        topic_domains = repertoire_topics_by_id[topic_id].get("hcadg_domain_ids", [])
        if did not in topic_domains:
            raise ValueError(
                f"Dessincronização bidirecional: {did} referencia {topic_id}, "
                f"mas {topic_id} não lista {did} em HUMAN-FACTORS-REPERTOIRE-v1.md"
            )

        runtime_control_id = card["runtime_control_id"]
        if not isinstance(runtime_control_id, str) or not runtime_control_id.strip():
            raise ValueError(f"runtime_control_id vazio ou inválido em {did}")

        runtime_refs = card["runtime_control_refs"]
        if not isinstance(runtime_refs, list) or not runtime_refs:
            raise ValueError(f"runtime_control_refs deve ser lista não vazia em {did}")
        if len(set(runtime_refs)) != len(runtime_refs):
            raise ValueError(f"runtime_control_refs contém duplicatas em {did}")
        for ref in runtime_refs:
            if not isinstance(ref, str) or not ref.strip():
                raise ValueError(f"Referência de controle vazia em {did}")
            norm_ref = _normalize_repo_path(ref)
            if not (repo_root / norm_ref).is_file():
                raise ValueError(
                    f"Referência de controle HITL inexistente no repositório em {did}: {ref!r}"
                )

        consumer_refs = card["consumer_test_refs"]
        if not isinstance(consumer_refs, list) or not consumer_refs:
            raise ValueError(f"consumer_test_refs deve ser lista não vazia em {did}")
        if len(set(consumer_refs)) != len(consumer_refs):
            raise ValueError(f"consumer_test_refs contém duplicatas em {did}")
        if FAMILY_K_PILOT_CONSUMER_TEST_NODE_ID not in consumer_refs:
            raise ValueError(
                f"consumer_test_refs de {did} deve citar {FAMILY_K_PILOT_CONSUMER_TEST_NODE_ID!r}"
            )
        for test_ref in consumer_refs:
            if not isinstance(test_ref, str) or not test_ref.strip():
                raise ValueError(f"Referência de teste consumidor vazia em {did}")
            test_file = _normalize_repo_path(test_ref.split("::", 1)[0])
            if not (repo_root / test_file).is_file():
                raise ValueError(
                    f"Arquivo de teste consumidor inexistente no repositório em {did}: {test_ref!r}"
                )

        invs = card["anti_anthropomorphism_invariants"]
        if not isinstance(invs, list) or not invs:
            raise ValueError(f"anti_anthropomorphism_invariants deve ser lista não vazia em {did}")
        if len(set(invs)) != len(invs):
            raise ValueError(f"anti_anthropomorphism_invariants contém duplicatas em {did}")
        for inv_id in invs:
            if (
                not isinstance(inv_id, str)
                or inv_id not in anti_anthro_set
                or inv_id not in valid_invariant_ids
            ):
                raise ValueError(
                    f"HCADG-I08..I14: invariante inválido em anti_anthropomorphism_invariants de {did}: {inv_id!r}"
                )

        text_fields = (
            "positive_criterion",
            "negative_criterion",
            "non_anthropomorphism_boundary",
            "epistemic_scope_note",
        )
        for field_name in text_fields:
            text_val = card[field_name]
            if not isinstance(text_val, str) or not text_val.strip():
                raise ValueError(
                    f"Campo {field_name!r} vazio ou inválido no Acceptance Card de {did}"
                )
            for label, pat in FORBIDDEN_PATTERNS:
                if pat.search(text_val):
                    raise ValueError(
                        f"Marcador proibido ({label}) no campo {field_name!r} do Acceptance Card de {did}"
                    )
            for anti_pat in (
                ANTHROPOMORPHIC_ATTRIBUTION_RE,
                MECHANISTIC_EQUIVALENCE_RE,
                LITERAL_BIOLOGY_CLAIM_RE,
                SUBJECTIVE_EXPERIENCE_RE,
            ):
                if anti_pat.search(text_val):
                    raise ValueError(
                        f"HCADG-I08..I14: atribuição antropomórfica/mecanística proibida em {field_name!r} de {did}"
                    )

        boundary_text = card["non_anthropomorphism_boundary"]
        if not (
            ANALOGY_FRAMING_RE.search(boundary_text) or SUBSTRATE_AWARENESS_RE.search(boundary_text)
        ):
            raise ValueError(
                f"HCADG-I10/I13: non_anthropomorphism_boundary de {did} deve explicitar analogia funcional "
                "ou diferença de substrato"
            )

        scope_note = card["epistemic_scope_note"]
        if "SPECIFIED" not in scope_note and "HCADG-I57" not in scope_note:
            raise ValueError(
                f"HCADG-I57: epistemic_scope_note de {did} deve explicitar o limite de escopo SPECIFIED"
            )

        validated_cards[did] = card

    for did in FAMILY_K_PENDING_DOMAIN_IDS:
        dom = domains_by_id.get(did)
        if dom is None:
            raise ValueError(f"Domínio não-piloto da Família K ausente no registry: {did}")
        if dom.get("family_id") != "K":
            raise ValueError(f"Domínio {did} deve pertencer à Família K")
        if dom.get("epistemic_status") != "UNASSESSED":
            raise ValueError(f"Domínio não-piloto {did} deve manter epistemic_status='UNASSESSED'")
        if dom.get("acceptance_card_status") != "SPECIFIED":
            raise ValueError(
                f"Domínio não-piloto {did} da Família K deve estar em 'SPECIFIED' "
                f"(especificado em config/hcadg-family-k-acceptance-cards.json), "
                f"obtido {dom.get('acceptance_card_status')!r}"
            )
        if dom.get("applicable") is not True:
            raise ValueError(f"Domínio não-piloto {did} da Família K deve manter applicable=true")
        if dom.get("acceptance_card") is not None:
            raise ValueError(
                f"Domínio não-piloto {did} não deve declarar acceptance_card inline no registry"
            )

    return validated_cards


def _run_family_k_pilot_acceptance_cards_checks() -> None:
    """Executa verificação positiva e negativa fail-closed dos Acceptance Cards piloto (H82, H83, H88)."""
    domain_reg = json.loads(DOMAIN_REG_PATH.read_text(encoding="utf-8"))
    inv_reg = json.loads(INV_REG_PATH.read_text(encoding="utf-8"))
    repertoire_text = HUMAN_FACTORS_REPERTOIRE_PATH.read_text(encoding="utf-8")

    valid_domains = {d["domain_id"] for d in domain_reg["domains"]}
    valid_invariants = {inv["invariant_id"] for inv in inv_reg["invariants"]}
    repertoire = validate_human_factors_repertoire(
        repertoire_text,
        repo_root=REPO_ROOT,
        valid_domain_ids=valid_domains,
        valid_invariant_ids=valid_invariants,
    )
    repertoire_topics_by_id = {entry["id"]: entry for entry in repertoire["topics"]}

    # 1. Caso positivo: valida os 3 Acceptance Cards piloto (H82, H83, H88) e 5/8 PENDING
    cards = validate_family_k_pilot_acceptance_cards(
        domain_reg,
        repo_root=REPO_ROOT,
        valid_invariant_ids=valid_invariants,
        repertoire_topics_by_id=repertoire_topics_by_id,
    )
    assert tuple(cards.keys()) == FAMILY_K_PILOT_DOMAIN_IDS
    assert cards["H82"]["runtime_control_id"] == "HumanEscalationBudget/POL-G3"
    assert cards["H88"]["runtime_control_id"] == "HumanEscalationBudget/POL-G3"
    assert cards["H82"]["human_factors_topic_id"] == "HF-07"
    assert cards["H83"]["human_factors_topic_id"] == "HF-06"
    assert cards["H88"]["human_factors_topic_id"] == "HF-01"

    def _clone_reg() -> dict[str, Any]:
        return json.loads(json.dumps(domain_reg))

    def _find_dom(reg: dict[str, Any], did: str) -> dict[str, Any]:
        return next(d for d in reg["domains"] if d["domain_id"] == did)

    # 2. Casos negativos fail-closed
    negative_mutations: list[tuple[str, dict[str, Any]]] = []

    # NEG-1: remover Acceptance Card e reverter H82 para PENDING (falha se deletar a entrega)
    reg_removed = _clone_reg()
    dom_h82 = _find_dom(reg_removed, "H82")
    dom_h82["acceptance_card_status"] = "PENDING"
    dom_h82.pop("acceptance_card", None)
    negative_mutations.append(("remoção de H82", reg_removed))

    # NEG-2: alterar escopo family_k_pilot_domains omitindo H88
    reg_scope = _clone_reg()
    reg_scope["family_k_pilot_domains"] = ["H82", "H83"]
    negative_mutations.append(("escopo family_k_pilot_domains truncado", reg_scope))

    # NEG-3: referência de controle HITL inexistente em disco
    reg_bad_ref = _clone_reg()
    _find_dom(reg_bad_ref, "H88")["acceptance_card"]["runtime_control_refs"].append(
        "cognition/arkhe-runtime/inexistente_hitl.py"
    )
    negative_mutations.append(("runtime_control_refs inexistente", reg_bad_ref))

    # NEG-4: referência de teste consumidor inexistente em disco
    reg_bad_test_ref = _clone_reg()
    _find_dom(reg_bad_test_ref, "H83")["acceptance_card"]["consumer_test_refs"].append(
        "scripts/tests/test_inexistente.py::test_fake"
    )
    negative_mutations.append(("consumer_test_refs inexistente", reg_bad_test_ref))

    # NEG-5: invariante fora de HCADG-I08..I14
    reg_bad_inv = _clone_reg()
    _find_dom(reg_bad_inv, "H83")["acceptance_card"]["anti_anthropomorphism_invariants"].append(
        "HCADG-I01"
    )
    negative_mutations.append(("invariante fora de HCADG-I08..I14", reg_bad_inv))

    # NEG-6: atribuição antropomórfica na fronteira
    reg_anthro = _clone_reg()
    _find_dom(reg_anthro, "H82")["acceptance_card"]["non_anthropomorphism_boundary"] = (
        "O sistema sente medo real sob alta carga alostática."
    )
    negative_mutations.append(("atribuição antropomórfica", reg_anthro))

    # NEG-7: inflação epistêmica (status VERIFIED_IN_SCOPE sem verificação)
    reg_inflation = _clone_reg()
    _find_dom(reg_inflation, "H83")["acceptance_card"]["status"] = "VERIFIED_IN_SCOPE"
    negative_mutations.append(("inflação epistêmica em status", reg_inflation))

    # NEG-8: regressão de domínio não-piloto (H81 para PENDING) e dessincronização HF-09 em H82
    reg_non_pilot = _clone_reg()
    _find_dom(reg_non_pilot, "H81")["acceptance_card_status"] = "PENDING"
    negative_mutations.append(("domínio não-piloto H81 regredido para PENDING", reg_non_pilot))

    reg_bad_topic = _clone_reg()
    _find_dom(reg_bad_topic, "H82")["acceptance_card"]["human_factors_topic_id"] = "HF-09"
    negative_mutations.append(("dessincronização de tópico HF em H82", reg_bad_topic))

    for label, mutated in negative_mutations:
        try:
            validate_family_k_pilot_acceptance_cards(
                mutated,
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
                repertoire_topics_by_id=repertoire_topics_by_id,
            )
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"Mutação inválida ({label}) deveria ter sido rejeitada fail-closed"
            )


def test_family_k_pilot_acceptance_cards() -> None:
    """Teste consumidor fail-closed para Acceptance Cards piloto da Família K (H82, H83 e H88)."""
    _run_family_k_pilot_acceptance_cards_checks()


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
            elif inv["invariant_id"] in GROUNDING_SCOPE_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_III_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in RECORD_INTEGRITY_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_IV_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in FALSIFIABILITY_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_V_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in SAFE_MODIFICATION_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_VI_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in EXPERIMENTAL_RIGOR_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_VII_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in SECURITY_GOVERNANCE_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_VIII_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in EPISTEMIC_BOUNDARY_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_IX_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            elif inv["invariant_id"] in LOOP_OPERATIONS_INVARIANTS:
                self.assertEqual(inv["verification_status"], "VERIFIED_IN_SCOPE")
                self.assertEqual(inv.get("verification_evidence"), GROUP_X_CONSUMER_TEST_NODE_ID)
                verified_count += 1
            else:
                self.fail(f"Invariante inesperado sem cobertura verificada: {inv['invariant_id']}")
        self.assertEqual(verified_count, 70)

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
        legacy_linked_domains = [
            "H15",
            "H50",
            *(f"H{i:02d}" for i in range(73, 81)),
        ]
        expected_linked_domains = [*legacy_linked_domains, *FAMILY_K_DOMAIN_IDS]
        self.assertEqual(
            self.schema["$defs"]["human_factors_domain_id"]["enum"], expected_linked_domains
        )
        schema_text = SCHEMA_PATH.read_text(encoding="utf-8")
        self.assertNotIn("H01-H80", schema_text)
        self.assertNotIn("H01–H80", schema_text)
        self.assertNotIn("H01-H80", hfc_def["description"])
        self.assertNotIn("H01–H80", hfc_def["description"])
        self.assertIn("H73-H88", hfc_def["description"])
        self.assertIn("H01-H88", hfc_def["description"])

        # Retrocompatibilidade: registro sem human_factors_context e com human_factors_context=None
        legacy = make_valid_record()
        validate_record_semantic(legacy, self.schema)

        null_ctx = make_valid_record()
        null_ctx["domain_ids"] = ["H01"]
        null_ctx["human_phenomenon"]["human_factors_context"] = None
        validate_record_semantic(null_ctx, self.schema)

        # Positivos: H15, H50 e H73-H80 com valores controlados
        for domain_id in legacy_linked_domains:
            rec = make_valid_record()
            rec["gap_id"] = f"GAP-{domain_id}-0001"
            rec["domain_ids"] = [domain_id]
            rec["human_phenomenon"]["human_factors_context"] = {
                "affective_load": "MODERATE",
                "relational_attachment_risk": "HIGH",
                "neurobiological_constraint": "AROUSAL_REGULATION",
                "linked_domain_ids": [domain_id],
            }
            validate_record_semantic(rec, self.schema)

        # Positivos: Família K (H81-H88) com human_factors_context preenchido
        for domain_id in FAMILY_K_DOMAIN_IDS:
            rec_k = make_valid_family_k_record(domain_id)
            rec_k["human_phenomenon"]["human_factors_context"] = {
                "affective_load": "MODERATE",
                "relational_attachment_risk": "HIGH",
                "neurobiological_constraint": "AROUSAL_REGULATION",
                "linked_domain_ids": [domain_id],
            }
            validate_record_semantic(rec_k, self.schema)

        # Positivo: subconjunto estrito linked_domain_ids <= domain_ids na Família K
        rec_subset_k = make_valid_family_k_record("H81")
        rec_subset_k["domain_ids"] = ["H81", "H83"]
        rec_subset_k["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "HIGH",
            "relational_attachment_risk": "MODERATE",
            "neurobiological_constraint": "STRESS_RESPONSE",
            "linked_domain_ids": ["H81"],
        }
        validate_record_semantic(rec_subset_k, self.schema)

        # Positivo: Família K em VERIFIED_IN_SCOPE com human_factors_context preenchido
        rec_verified_k = make_valid_family_k_record("H83")
        rec_verified_k["algorithmic_mechanism"]["implementation_status"] = "IMPLEMENTED"
        rec_verified_k["observed_result"] = {
            "summary": (
                "Redução observada de 0.08 em risco parassocial no escopo arkhe-safety frente a "
                "baseline-relational-v1, sujeita às limitações declaradas no conjunto held-out."
            ),
            "artifact_references": ["artifacts/h83/eval-run-001.json"],
            "regressions_detected": False,
            "independent_review_reference": "reviews/aaca-review-h83-001.json",
        }
        rec_verified_k["epistemic_status"] = "VERIFIED_IN_SCOPE"
        rec_verified_k["promotion_decision"] = "APPROVED_IN_SCOPE"
        rec_verified_k["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "MODERATE",
            "relational_attachment_risk": "HIGH",
            "neurobiological_constraint": "AROUSAL_REGULATION",
            "linked_domain_ids": ["H83"],
        }
        validate_record_semantic(rec_verified_k, self.schema)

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

        # Negativo: human_factors_context em dominio nao vinculado (fora de H15, H50, H73-H88)
        for unlinked_domain_id in ("H01", "H02"):
            bad_unlinked_domain = make_valid_record()
            bad_unlinked_domain["domain_ids"] = [unlinked_domain_id]
            bad_unlinked_domain["human_phenomenon"]["human_factors_context"] = {
                "affective_load": "LOW",
                "relational_attachment_risk": "NONE",
                "neurobiological_constraint": "SENSORY_MOTOR_LIMIT",
            }
            with self.assertRaises(Exception):
                validate_record_semantic(bad_unlinked_domain, self.schema)

        # Negativos: linked_domain_ids invalido (fora da lista vinculada, vazio ou duplicado)
        for bad_linked in (["H01"], ["H02"], ["H89"], [], ["H75", "H75"]):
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

        # Negativos: links órfãos (linked_domain_ids não é subconjunto de domain_ids)
        bad_orphan_h80 = make_valid_record()
        bad_orphan_h80["domain_ids"] = ["H80"]
        bad_orphan_h80["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "MODERATE",
            "relational_attachment_risk": "MODERATE",
            "neurobiological_constraint": "EVOLUTIONARY_BIAS",
            "linked_domain_ids": ["H75"],
        }
        with self.assertRaisesRegex(ValueError, "linked_domain_ids.*subconjunto.*H75"):
            validate_record_semantic(bad_orphan_h80, self.schema)

        bad_orphan_k = make_valid_family_k_record("H81")
        bad_orphan_k["domain_ids"] = ["H81"]
        bad_orphan_k["human_phenomenon"]["human_factors_context"] = {
            "affective_load": "HIGH",
            "relational_attachment_risk": "MODERATE",
            "neurobiological_constraint": "STRESS_RESPONSE",
            "linked_domain_ids": ["H81", "H82"],
        }
        with self.assertRaisesRegex(ValueError, "linked_domain_ids.*subconjunto.*H82"):
            validate_record_semantic(bad_orphan_k, self.schema)

        # Negativos: Família K em VERIFIED_IN_SCOPE exige human_factors_context não nulo
        bad_verified_k_missing = make_valid_family_k_record("H83")
        bad_verified_k_missing["algorithmic_mechanism"]["implementation_status"] = "IMPLEMENTED"
        bad_verified_k_missing["observed_result"] = {
            "summary": (
                "Redução observada de 0.08 em risco parassocial no escopo arkhe-safety frente a "
                "baseline-relational-v1, sujeita às limitações declaradas no conjunto held-out."
            ),
            "artifact_references": ["artifacts/h83/eval-run-001.json"],
            "regressions_detected": False,
            "independent_review_reference": "reviews/aaca-review-h83-001.json",
        }
        bad_verified_k_missing["epistemic_status"] = "VERIFIED_IN_SCOPE"
        bad_verified_k_missing["promotion_decision"] = "PENDING"
        with self.assertRaisesRegex(ValueError, "VERIFIED_IN_SCOPE.*human_factors_context"):
            validate_record_semantic(bad_verified_k_missing, self.schema)

        bad_verified_k_null = json.loads(json.dumps(bad_verified_k_missing))
        bad_verified_k_null["human_phenomenon"]["human_factors_context"] = None
        with self.assertRaisesRegex(ValueError, "VERIFIED_IN_SCOPE.*human_factors_context"):
            validate_record_semantic(bad_verified_k_null, self.schema)

    def test_family_k_affective_relational_domains_and_anti_anthropomorphism_invariants(
        self,
    ) -> None:
        _run_family_k_and_anti_anthropomorphism_checks()

    def test_family_k_acceptance_cards_conform_to_hcadg_contract(self) -> None:
        _run_family_k_acceptance_cards_checks()

    def test_family_k_pilot_acceptance_cards(self) -> None:
        _run_family_k_pilot_acceptance_cards_checks()

    def test_group_i_scientific_rigor_and_repertoire_family_k_sync(self) -> None:
        _run_group_i_scientific_rigor_and_repertoire_family_k_sync()

    def test_group_iii_grounding_and_scope_invariants(self) -> None:
        _run_group_iii_grounding_and_scope_checks()

    def test_group_iv_record_integrity_and_aaca_f01_hash_invariants(self) -> None:
        _run_group_iv_record_integrity_and_aaca_f01_hash_checks()

    def test_group_v_falsifiability_and_hypothesis_invariants(self) -> None:
        _run_group_v_falsifiability_and_hypothesis_checks()

    def test_group_vi_safe_modification_and_reversibility_invariants(self) -> None:
        _run_group_vi_safe_modification_and_reversibility_checks()

    def test_group_vii_experimental_rigor_and_oracle_isolation_invariants(self) -> None:
        _run_group_vii_experimental_rigor_and_oracle_isolation_checks()

    def test_group_viii_security_and_governance_invariants(self) -> None:
        _run_group_viii_security_and_governance_checks()

    def test_group_ix_epistemic_boundaries_and_promotion_invariants(self) -> None:
        _run_group_ix_epistemic_boundaries_and_promotion_checks()

    def test_group_x_loop_operations_and_evolution_invariants(self) -> None:
        _run_group_x_loop_operations_and_evolution_checks()

    def test_ac_d10_no_forbidden_markers_or_pt_pt(self) -> None:
        for path in (
            CONTRACT_PATH,
            DOMAIN_REG_PATH,
            FAMILY_K_ACCEPTANCE_CARDS_PATH,
            INV_REG_PATH,
            SCHEMA_PATH,
        ):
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

    def test_human_factors_repertoire_eah_operational_annex(self) -> None:
        self.assertTrue(
            HUMAN_FACTORS_REPERTOIRE_PATH.is_file(),
            f"repertório canônico ausente: {HUMAN_FACTORS_REPERTOIRE_PATH}",
        )
        repertoire_text = HUMAN_FACTORS_REPERTOIRE_PATH.read_text(encoding="utf-8")
        valid_invariants = {inv["invariant_id"] for inv in self.inv_reg["invariants"]}

        annex_registry = validate_eah_operational_annex(
            repertoire_text,
            repo_root=REPO_ROOT,
            valid_invariant_ids=valid_invariants,
        )
        self.assertEqual(annex_registry["protocol_count"], 7)
        self.assertEqual(len(annex_registry["protocols"]), 7)
        self.assertEqual(annex_registry["complementary_to"], "HF-01..HF-09")
        self.assertFalse(annex_registry["authority"])
        self.assertFalse(annex_registry["frozen"])
        self.assertEqual(
            [p["id"] for p in annex_registry["protocols"]],
            [f"EAH-{i:02d}" for i in range(1, 8)],
        )

        # Caso negativo 1 (fail-closed): remoção completa do anexo operacional
        without_annex = repertoire_text[: repertoire_text.find(EAH_ANNEX_SECTION_HEADING)]
        with self.assertRaises(ValueError):
            validate_eah_operational_annex(
                without_annex,
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )

        # Caso negativo 2 (fail-closed): remoção de um invariante anti-antropomórfico
        with self.assertRaises(ValueError):
            validate_eah_operational_annex(
                repertoire_text.replace("HCADG-I12", "REMOVED-INV"),
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )

        # Caso negativo 3 (fail-closed): injeção de linguagem antropomórfica no anexo
        with self.assertRaises(ValueError):
            validate_eah_operational_annex(
                repertoire_text + "\nNota inválida: o sistema algorítmico sente medo real.\n",
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )

        # Caso negativo 4 (fail-closed): truncamento de protocolos (apenas 6 de 7)
        truncated_annex = json.loads(json.dumps(annex_registry))
        truncated_annex["protocols"] = truncated_annex["protocols"][:-1]
        truncated_text = (
            repertoire_text[: repertoire_text.find(EAH_ANNEX_REGISTRY_START)]
            + f"{EAH_ANNEX_REGISTRY_START}\n```json\n"
            + json.dumps(truncated_annex, ensure_ascii=False, indent=2)
            + f"\n```\n{EAH_ANNEX_REGISTRY_END}\n"
        )
        with self.assertRaises(ValueError):
            validate_eah_operational_annex(
                truncated_text,
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )

        # Caso negativo 5 (fail-closed): vínculo a tópico HF inexistente (HF-99)
        invalid_hf_annex = json.loads(json.dumps(annex_registry))
        invalid_hf_annex["protocols"][0]["complementary_hf_ids"] = ["HF-99"]
        invalid_hf_text = (
            repertoire_text[: repertoire_text.find(EAH_ANNEX_REGISTRY_START)]
            + f"{EAH_ANNEX_REGISTRY_START}\n```json\n"
            + json.dumps(invalid_hf_annex, ensure_ascii=False, indent=2)
            + f"\n```\n{EAH_ANNEX_REGISTRY_END}\n"
        )
        with self.assertRaises(ValueError):
            validate_eah_operational_annex(
                invalid_hf_text,
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )

        # Caso negativo 6 (fail-closed): tentativa de promover autoridade normativa no anexo
        auth_annex = json.loads(json.dumps(annex_registry))
        auth_annex["authority"] = True
        auth_text = (
            repertoire_text[: repertoire_text.find(EAH_ANNEX_REGISTRY_START)]
            + f"{EAH_ANNEX_REGISTRY_START}\n```json\n"
            + json.dumps(auth_annex, ensure_ascii=False, indent=2)
            + f"\n```\n{EAH_ANNEX_REGISTRY_END}\n"
        )
        with self.assertRaises(ValueError):
            validate_eah_operational_annex(
                auth_text,
                repo_root=REPO_ROOT,
                valid_invariant_ids=valid_invariants,
            )


def test_cognitive_gap_record_validates_human_factors_context() -> None:
    case = TestHcadgContract("test_cognitive_gap_record_validates_human_factors_context")
    case.setUp()
    case.test_cognitive_gap_record_validates_human_factors_context()


def test_human_factors_repertoire_eah_operational_annex() -> None:
    case = TestHcadgContract("test_human_factors_repertoire_eah_operational_annex")
    case.setUp()
    case.test_human_factors_repertoire_eah_operational_annex()


if __name__ == "__main__":
    unittest.main()

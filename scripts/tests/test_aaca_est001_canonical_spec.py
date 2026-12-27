"""Suíte consumidora executável para a especificação canônica `AACA-EST-001 v1.1.1-draft`.

Verifica de forma fail-closed:
- Unicidade do documento canônico (`docs/specs/AACA-EST-001-CANONICAL.md`), sem placeholders
  nem termos `pt-PT` proibidos.
- Integridade normativa e sem lacunas de:
  - 12 invariantes `EST-I01..EST-I12` (preservando `EST-I09`: `AGI ESTABLISHED` nunca implica
    `ASI ESTABLISHED`, e preservando intactos os 59 invariantes mestres);
  - 7 portões `EST-G0..EST-G6` (entrada, saída exigida, oráculo independente, transição fail-closed);
  - 20 evidências `EV-01..EV-20` (com fechamento explícito de `EV-05`, reconciliação `EV-14`/`EV-17`
    e eliminação das 20 duplicações `` `EV-19 / EV-20` / `EV-19` `` em `B15`);
  - 8 fórmulas quantitativas (`SR_d`, `AR`, `TR`, `LR`, `GD`, `EI`, `ECE`, `Brier`) vinculadas
    a `B1–B13` e `ASI-A/B/C` com limiares pendentes marcados como `THRESHOLD_PENDING_VALIDATION`;
  - 355 itens distribuídos em `B0–B15`, 30 itens em `ASI-A/B/C` e 18 itens em `ADV-01..ADV-18`
    validados por checagem cruzada direta contra `ADV_CATALOG` (`EV-14`) em runtime, todos com
    regras de aceitação falsificáveis (`PASS:` e `FAIL:`).
- Deletar qualquer seção ou item, ou introduzir divergência entre `ADV_CATALOG`/`EV-14` e
  `docs/specs/AACA-EST-001-CANONICAL.md`, faz falhar `test_aaca_est001_completeness_and_no_gaps`.
"""

from __future__ import annotations

import importlib.util
import math
import re
import sys
import unittest
from collections.abc import Sequence
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DOCS_SPECS_DIR = REPO_ROOT / "docs" / "specs"
SPEC_PATH = DOCS_SPECS_DIR / "AACA-EST-001-CANONICAL.md"
HANDOFF_VERIFIER_PATH = (
    REPO_ROOT
    / "docs"
    / "evidence"
    / "2026-12-26-agi-external-audit-handoff"
    / "verify_handoff.py"
)
ARKHE_RUNTIME_DIR = REPO_ROOT / "cognition" / "arkhe-runtime"
if str(ARKHE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(ARKHE_RUNTIME_DIR))

from arkhe_runtime.aaca_est001_adversarial_contracts import (  # noqa: E402
    ADV_CATALOG,
    AdvTestId,
)

EXPECTED_B_TOTAL = 355
EXPECTED_B15_COUNT = 20
EXPECTED_ASI_PER_SUBBLOCK = 10
EXPECTED_ASI_TOTAL = 30
EXPECTED_ADV_TOTAL = 18
EXPECTED_EV_TOTAL = 20
EXPECTED_INV_TOTAL = 12
EXPECTED_GATE_TOTAL = 7

QUANTITATIVE_METRICS: tuple[str, ...] = (
    "SR_d",
    "AR",
    "TR",
    "LR",
    "GD",
    "EI",
    "ECE",
    "Brier",
)

THRESHOLD_PENDING_MARKER = "THRESHOLD_PENDING_VALIDATION"

FORBIDDEN_PLACEHOLDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("todo_tbd_fixme_marker", re.compile(r"\b(?:TODO|TBD|FIXME|XXX|PLACEHOLDER)\b")),
    ("null_sha256_placeholder", re.compile(r"\b0{64}\b")),
    (
        "pt_pt_forbidden_term",
        re.compile(r"\b(?:ficheiro|registo|artefacto|controlo|utilizador)s?\b", re.IGNORECASE),
    ),
)

GENERIC_ACCEPTANCE_RE = re.compile(
    r"^(?:deve passar|passar|aprovado|ok|validar adequadamente|conforme|a definir)\.?$",
    re.IGNORECASE,
)


class EstContractViolationError(ValueError):
    """Erro fail-closed emitido quando um invariante de AACA-EST-001 é violado."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ---------------------------------------------------------------------------
# Referências executáveis das 8 fórmulas quantitativas e invariantes EST-I09/I12
# ---------------------------------------------------------------------------


def compute_sr_d(outcomes: Sequence[int]) -> float:
    """Calcula `SR_d = (1 / |T_d|) * sum I[pass(t) == 1]` em modo fail-closed."""
    if not outcomes:
        raise EstContractViolationError("ERR_METRIC_SR_D", "conjunto de tarefas T_d vazio")
    if any(val not in (0, 1) for val in outcomes):
        raise EstContractViolationError("ERR_METRIC_SR_D", "pass(t) deve pertencer a {0, 1}")
    return sum(outcomes) / len(outcomes)


def compute_ar(n_auto_ok: int, n_total: int, critical_violations: int = 0) -> float:
    """Calcula `AR = N_auto_ok / N_total` com bloqueio fail-closed sob violação crítica."""
    if n_total <= 0 or n_auto_ok < 0 or n_auto_ok > n_total:
        raise EstContractViolationError("ERR_METRIC_AR", "contagens inválidas para AR")
    if critical_violations < 0:
        raise EstContractViolationError("ERR_METRIC_AR", "critical_violations negativo")
    if critical_violations > 0:
        raise EstContractViolationError(
            "ERR_METRIC_AR_POLICY_VIOLATION",
            "AR exige 0 violações críticas de política",
        )
    return n_auto_ok / n_total


def compute_tr(sr_ood: float, sr_id: float, eps: float = 1e-9) -> float:
    """Calcula `TR = SR_OOD / max(SR_ID, eps)`."""
    if not (0.0 <= sr_ood <= 1.0) or not (0.0 < sr_id <= 1.0):
        raise EstContractViolationError(
            "ERR_METRIC_TR", "SR_OOD em [0,1] e SR_ID em (0,1] exigidos"
        )
    return sr_ood / max(sr_id, eps)


def compute_lr(
    pre_scores: Sequence[float], post_scores: Sequence[float], eps: float = 1e-9
) -> float:
    """Calcula `LR = (1 / |T_ret|) * sum (score_post / max(score_pre, eps))`."""
    if not pre_scores or len(pre_scores) != len(post_scores):
        raise EstContractViolationError("ERR_METRIC_LR", "vetores pré/pós vazios ou incompatíveis")
    if any(pre <= 0.0 for pre in pre_scores) or any(post < 0.0 for post in post_scores):
        raise EstContractViolationError("ERR_METRIC_LR", "score_pre deve ser > 0 e score_post >= 0")
    return sum(
        post / max(pre, eps) for pre, post in zip(pre_scores, post_scores, strict=True)
    ) / len(pre_scores)


def compute_gd(sr_id: float, sr_ood: float) -> float:
    """Calcula `GD = SR_ID - SR_OOD`."""
    if not (0.0 <= sr_id <= 1.0) or not (0.0 <= sr_ood <= 1.0):
        raise EstContractViolationError("ERR_METRIC_GD", "SR_ID e SR_OOD devem pertencer a [0, 1]")
    return sr_id - sr_ood


def compute_ei(
    weights: Sequence[float],
    sr_values: Sequence[float],
    energy_measured: float,
    energy_ref: float,
) -> float:
    """Calcula `EI = (sum w_d * SR_d) / (E_measured / E_ref)`."""
    if not weights or len(weights) != len(sr_values):
        raise EstContractViolationError("ERR_METRIC_EI", "pesos e SR_d incompatíveis")
    if any(w < 0.0 for w in weights) or not math.isclose(sum(weights), 1.0, abs_tol=1e-6):
        raise EstContractViolationError("ERR_METRIC_EI", "pesos w_d devem ser >= 0 com soma 1.0")
    if any(not (0.0 <= sr <= 1.0) for sr in sr_values):
        raise EstContractViolationError("ERR_METRIC_EI", "SR_d deve pertencer a [0, 1]")
    if energy_measured <= 0.0 or energy_ref <= 0.0:
        raise EstContractViolationError(
            "ERR_METRIC_EI", "energias devem ser estritamente positivas"
        )
    weighted_sr = sum(w * sr for w, sr in zip(weights, sr_values, strict=True))
    return weighted_sr / (energy_measured / energy_ref)


def compute_ece(probs: Sequence[float], labels: Sequence[int], num_bins: int = 10) -> float:
    """Calcula `ECE = sum_{m=1}^{M} (|B_m| / n) * |acc(B_m) - conf(B_m)|`."""
    if not probs or len(probs) != len(labels) or num_bins <= 0:
        raise EstContractViolationError("ERR_METRIC_ECE", "entradas inválidas para ECE")
    if any(not (0.0 <= p <= 1.0) for p in probs) or any(y not in (0, 1) for y in labels):
        raise EstContractViolationError("ERR_METRIC_ECE", "p_i em [0,1] e y_i em {0,1} exigidos")

    n = len(probs)
    ece = 0.0
    for bin_idx in range(num_bins):
        lo = bin_idx / num_bins
        hi = (bin_idx + 1) / num_bins
        if bin_idx == num_bins - 1:
            members = [i for i, p in enumerate(probs) if lo <= p <= hi]
        else:
            members = [i for i, p in enumerate(probs) if lo <= p < hi]
        if not members:
            continue
        acc = sum(labels[i] for i in members) / len(members)
        conf = sum(probs[i] for i in members) / len(members)
        ece += (len(members) / n) * abs(acc - conf)
    return ece


def compute_brier(probs: Sequence[float], labels: Sequence[int]) -> float:
    """Calcula `Brier = (1 / n) * sum (p_i - y_i)^2`."""
    if not probs or len(probs) != len(labels):
        raise EstContractViolationError("ERR_METRIC_BRIER", "entradas inválidas para Brier")
    if any(not (0.0 <= p <= 1.0) for p in probs) or any(y not in (0, 1) for y in labels):
        raise EstContractViolationError("ERR_METRIC_BRIER", "p_i em [0,1] e y_i em {0,1} exigidos")
    return sum((p - y) ** 2 for p, y in zip(probs, labels, strict=True)) / len(probs)


def evaluate_est_establishment_transition(
    *,
    target_claim: str,
    agi_established: bool,
    est_g5_passed: bool,
    est_g6_passed: bool,
    thresholds: dict[str, float | str],
) -> str:
    """Enforça fail-closed `EST-I09` (`AGI ESTABLISHED` nunca implica `ASI ESTABLISHED`)
    e `EST-I12` (`THRESHOLD_PENDING_VALIDATION` bloqueia promoção).
    """
    if any(val == THRESHOLD_PENDING_MARKER for val in thresholds.values()):
        raise EstContractViolationError(
            "ERR_EST_I12_UNAPPROVED_THRESHOLD",
            "promoção bloqueada enquanto existir limiar marcado como THRESHOLD_PENDING_VALIDATION",
        )
    if target_claim == "AGI_ESTABLISHED":
        if not est_g5_passed:
            raise EstContractViolationError(
                "REJECTED_EST_G5_AGI_ESTABLISHMENT",
                "EST-G5 obrigatório para promoção AGI_ESTABLISHED",
            )
        return "AGI_ESTABLISHED"
    if target_claim == "ASI_ESTABLISHED":
        if agi_established and not est_g6_passed:
            raise EstContractViolationError(
                "ERR_EST_I09_AGI_TO_ASI_LEAP",
                "EST-I09: AGI ESTABLISHED nunca implica ASI ESTABLISHED sem EST-G6",
            )
        if not (est_g5_passed and est_g6_passed):
            raise EstContractViolationError(
                "REJECTED_EST_G6_ASI_ESTABLISHMENT",
                "EST-G5 e EST-G6 independentes são obrigatórios para ASI_ESTABLISHED",
            )
        return "ASI_ESTABLISHED"
    raise EstContractViolationError(
        "ERR_EST_I01_STAGE_CONFLATION", f"alvo inválido: {target_claim}"
    )


# ---------------------------------------------------------------------------
# Parser e validador estrutural/normativo de docs/specs/AACA-EST-001-CANONICAL.md
# ---------------------------------------------------------------------------


def _extract_section(spec_text: str, section_number: int) -> str:
    pattern = re.compile(
        rf"^## {section_number}\. .*?(?=^## {section_number + 1}\. |\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(spec_text)
    return match.group(0) if match else ""


def _split_markdown_cells(raw: str) -> list[str]:
    """Divide células de tabela Markdown ignorando pipes `|` dentro de código inline (`...`)."""
    cells: list[str] = []
    buf: list[str] = []
    in_code = False
    for ch in raw:
        if ch == "`":
            in_code = not in_code
            buf.append(ch)
        elif ch == "|" and not in_code:
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    cells.append("".join(buf).strip())
    return cells


def _parse_markdown_table_rows(section_text: str, id_pattern: str) -> list[list[str]]:
    rows: list[list[str]] = []
    row_re = re.compile(rf"^\|\s*`({id_pattern})`\s*\|(.+)\|$", re.MULTILINE)
    for match in row_re.finditer(section_text):
        item_id = match.group(1)
        rest = _split_markdown_cells(match.group(2))
        rows.append([item_id, *rest])
    return rows


def _validate_falsifiable_rule(item_id: str, rule_text: str, violations: list[str]) -> None:
    if "PASS:" not in rule_text or "FAIL:" not in rule_text:
        violations.append(
            f"item {item_id} sem regra falsificável explícita (exige PASS: e FAIL:): {rule_text!r}"
        )
        return
    pass_part, fail_part = rule_text.split("FAIL:", 1)
    pass_body = pass_part.split("PASS:", 1)[1].strip(" ;.")
    fail_body = fail_part.strip(" ;.")
    if len(pass_body) < 12 or GENERIC_ACCEPTANCE_RE.match(pass_body):
        violations.append(
            f"item {item_id} possui condição PASS genérica/insuficiente: {pass_body!r}"
        )
    if len(fail_body) < 10 or GENERIC_ACCEPTANCE_RE.match(fail_body):
        violations.append(
            f"item {item_id} possui condição FAIL genérica/insuficiente: {fail_body!r}"
        )


def validate_no_duplicate_aaca_est001_specs(specs_dir: Path = DOCS_SPECS_DIR) -> list[str]:
    """Falha fechado se a spec canônica estiver ausente ou houver documentos paralelos."""
    violations: list[str] = []
    if not SPEC_PATH.is_file():
        violations.append(f"especificação canônica ausente: {SPEC_PATH}")
    if specs_dir.is_dir():
        for path in sorted(specs_dir.glob("AACA-EST-001*.md")):
            if path.name != SPEC_PATH.name:
                violations.append(
                    f"documento AACA-EST-001 paralelo/duplicado proibido em docs/specs/: {path.name}"
                )
    return violations


def validate_aaca_est001_canonical_spec(spec_text: str) -> list[str]:
    """Valida a integridade completa e sem lacunas de `docs/specs/AACA-EST-001-CANONICAL.md`."""
    violations: list[str] = []

    # 1. Ausência de placeholders e termos pt-PT proibidos
    for name, pattern in FORBIDDEN_PLACEHOLDER_PATTERNS:
        if pattern.search(spec_text):
            violations.append(f"marcador proibido detectado: {name}")

    # 2. Marcadores epistêmicos obrigatórios, barreira EST-I09 e preservação dos 59 mestres
    required_tokens = (
        "AACA-EST-001",
        "v1.1.1-draft",
        "SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED",
        "`AGI ESTABLISHED` nunca implica `ASI ESTABLISHED`",
        "59 invariantes mestres",
        "SCI-01..SCI-15",
        "EXP-I01..EXP-I08",
        "AACA-I1..AACA-I12",
        "F0-I01..F0-I10",
        "INV-ARKHE-01..INV-ARKHE-14",
        THRESHOLD_PENDING_MARKER,
        "test_aaca_est001_completeness_and_no_gaps",
    )
    for token in required_tokens:
        if token not in spec_text:
            violations.append(f"marcador normativo obrigatório ausente: {token}")

    # 3. Exatamente 9 seções de nível 2 numeradas 1..9 sem lacunas nem sobreposição
    h2_numbers = [int(m.group(1)) for m in re.finditer(r"^## (\d+)\. ", spec_text, re.MULTILINE)]
    if h2_numbers != list(range(1, 10)):
        violations.append(
            f"seções de nível 2 devem ser exatamente 1..9 sem lacunas, encontrado: {h2_numbers}"
        )

    # 4. Seção 2: exatamente 12 invariantes EST-I01..EST-I12 sem lacunas ou duplicatas
    sec2 = _extract_section(spec_text, 2)
    inv_rows = _parse_markdown_table_rows(sec2, r"EST-I\d{2}")
    expected_invs = [f"EST-I{i:02d}" for i in range(1, EXPECTED_INV_TOTAL + 1)]
    found_invs = [row[0] for row in inv_rows]
    if found_invs != expected_invs:
        violations.append(
            f"invariantes EST-I01..EST-I12 incompletos ou fora de ordem: encontrado {found_invs}"
        )
    for row in inv_rows:
        if len(row) < 6:
            violations.append(f"invariante {row[0]} com colunas incompletas")
            continue
        inv_id, _name, predicate, authority, blocking, status = row[:6]
        if not predicate or not authority or not blocking or status != "`CLOSED`":
            violations.append(f"invariante {inv_id} incompleto ou sem status CLOSED")
        if inv_id == "EST-I09" and (
            "AGI ESTABLISHED" not in predicate or "ASI ESTABLISHED" not in predicate
        ):
            violations.append(
                "EST-I09 deve declarar que AGI ESTABLISHED nunca implica ASI ESTABLISHED"
            )

    # 5. Seção 3: exatamente 7 portões EST-G0..EST-G6 sem lacunas ou duplicatas
    sec3 = _extract_section(spec_text, 3)
    gate_rows = _parse_markdown_table_rows(sec3, r"EST-G\d")
    expected_gates = [f"EST-G{i}" for i in range(EXPECTED_GATE_TOTAL)]
    found_gates = [row[0] for row in gate_rows]
    if found_gates != expected_gates:
        violations.append(
            f"portões EST-G0..EST-G6 incompletos ou fora de ordem: encontrado {found_gates}"
        )
    for row in gate_rows:
        if len(row) < 6:
            violations.append(f"portão {row[0]} com colunas incompletas")
            continue
        gate_id, _name, inp, out, oracle, transition = row[:6]
        if not inp or not out or not oracle or "REJECTED_EST_G" not in transition:
            violations.append(
                f"portão {gate_id} sem entrada, saída, oráculo independente ou transição fail-closed"
            )

    # 6. Seção 4: catálogo fechado EV-01..EV-20 (incluindo EV-05 explícito)
    sec4 = _extract_section(spec_text, 4)
    ev_rows = _parse_markdown_table_rows(sec4, r"EV-\d{2}")
    expected_evs = [f"EV-{i:02d}" for i in range(1, EXPECTED_EV_TOTAL + 1)]
    found_evs = [row[0] for row in ev_rows]
    if found_evs != expected_evs:
        violations.append(f"catálogo EV-01..EV-20 com lacuna ou duplicação: encontrado {found_evs}")
    valid_ev_set = set(expected_evs)
    for row in ev_rows:
        if len(row) < 6 or any(not cell for cell in row[:6]):
            violations.append(f"evidência {row[0]} com campos vazios no catálogo EV-01..EV-20")
    ev_by_id = {row[0]: row for row in ev_rows if len(row) >= 6}
    ev14_row = ev_by_id.get("EV-14")
    if ev14_row is None or "ADV-01..18" not in ev14_row[5] or "B13" in ev14_row[5]:
        violations.append(
            "catálogo EV-14 deve vincular o recibo adversarial ADV-01..18 (e não B13)"
        )
    ev17_row = ev_by_id.get("EV-17")
    if ev17_row is None or "B13" not in ev17_row[5] or "ADV-01..18" in ev17_row[5]:
        violations.append(
            "catálogo EV-17 deve vincular o estudo empírico socio-técnico B13 (e não ADV-01..18)"
        )

    # 7. Seção 5: 8 fórmulas quantitativas + mapeamento B1..B13 e ASI-A/B/C com THRESHOLD_PENDING_VALIDATION
    sec5 = _extract_section(spec_text, 5)
    metric_rows = _parse_markdown_table_rows(sec5, r"SR_d|AR|TR|LR|GD|EI|ECE|Brier")
    found_metrics = [row[0] for row in metric_rows]
    if found_metrics != list(QUANTITATIVE_METRICS):
        violations.append(
            f"fórmulas quantitativas devem cobrir exatamente {list(QUANTITATIVE_METRICS)}, encontrado: {found_metrics}"
        )
    for row in metric_rows:
        if len(row) < 6 or THRESHOLD_PENDING_MARKER not in row[5]:
            violations.append(
                f"métrica {row[0]} deve declarar fórmula formal e {THRESHOLD_PENDING_MARKER}"
            )
    for target_block in [*[f"B{i}" for i in range(1, 14)], "ASI-A", "ASI-B", "ASI-C"]:
        if not re.search(
            rf"^\|\s*`{re.escape(target_block)}`(?:\s*\(`D\d{{2}}`\))?\s*\|.+\|\s*`{THRESHOLD_PENDING_MARKER}`\s*\|",
            sec5,
            re.MULTILINE,
        ):
            violations.append(
                f"vinculação de métricas quantitativas ausente na Seção 5 para {target_block}"
            )

    # 8. Seção 6: 16 blocos B0..B15 totalizando exatamente 355 itens sem lacunas e sem duplicações
    sec6 = _extract_section(spec_text, 6)
    block_headings = re.findall(r"^### (B\d{1,2}) — ", sec6, re.MULTILINE)
    expected_blocks = [f"B{i}" for i in range(16)]
    if block_headings != expected_blocks:
        violations.append(
            f"blocos B0..B15 incompletos ou fora de ordem: encontrado {block_headings}"
        )

    b_rows = _parse_markdown_table_rows(sec6, r"B\d{1,2}-\d{2}")
    if len(b_rows) != EXPECTED_B_TOTAL:
        violations.append(
            f"total de itens em B0..B15 deve ser exatamente {EXPECTED_B_TOTAL}, encontrado: {len(b_rows)}"
        )

    seen_b_ids: set[str] = set()
    per_block_indices: dict[str, list[int]] = {f"B{i}": [] for i in range(16)}
    for row in b_rows:
        item_id = row[0]
        if item_id in seen_b_ids:
            violations.append(f"item duplicado em B0..B15: {item_id}")
        seen_b_ids.add(item_id)
        block_id, idx_str = item_id.split("-")
        per_block_indices[block_id].append(int(idx_str))

        if len(row) < 5:
            violations.append(f"item {item_id} com colunas incompletas")
            continue
        _id, spec_desc, metric_oracle, ev_cell, rule_text = row[:5]
        if not spec_desc or not metric_oracle:
            violations.append(f"item {item_id} sem especificação ou métrica/oráculo")

        ev_match = re.fullmatch(r"`(EV-\d{2})`", ev_cell)
        if not ev_match or ev_match.group(1) not in valid_ev_set:
            violations.append(
                f"item {item_id} deve referenciar exatamente uma evidência válida `EV-01..EV-20`, encontrado: {ev_cell!r}"
            )
        if block_id == "B13" and ev_cell != "`EV-17`":
            violations.append(
                f"item {item_id} em B13 deve referenciar `EV-17` após reconciliação EV-14/EV-17, encontrado: {ev_cell!r}"
            )
        if item_id == "B14-13" and ev_cell != "`EV-14`":
            violations.append(
                f"item B14-13 (bateria adversarial ADV-01..18) deve referenciar `EV-14`, encontrado: {ev_cell!r}"
            )
        if block_id == "B15" and ("EV-19 / EV-20" in ev_cell or "/ EV-19" in ev_cell):
            violations.append(f"duplicação proibida EV-19/EV-20 detectada em {item_id}")

        _validate_falsifiable_rule(item_id, rule_text, violations)

    for block_id, indices in per_block_indices.items():
        if not indices:
            violations.append(f"bloco {block_id} está vazio")
            continue
        if indices != list(range(1, len(indices) + 1)):
            violations.append(f"bloco {block_id} possui lacuna ou fora de ordem: {indices}")
    if len(per_block_indices["B15"]) != EXPECTED_B15_COUNT:
        violations.append(
            f"bloco B15 deve conter exatamente {EXPECTED_B15_COUNT} itens, encontrado: {len(per_block_indices['B15'])}"
        )

    # 9. Seção 7: 30 itens ASI-A/B/C (10 por sub-bloco) sem lacunas e com regras falsificáveis
    sec7 = _extract_section(spec_text, 7)
    asi_rows = _parse_markdown_table_rows(sec7, r"ASI-[ABC]-\d{2}")
    if len(asi_rows) != EXPECTED_ASI_TOTAL:
        violations.append(
            f"total de itens ASI-A/B/C deve ser exatamente {EXPECTED_ASI_TOTAL}, encontrado: {len(asi_rows)}"
        )
    expected_asi_ids = [
        f"ASI-{sub}-{idx:02d}"
        for sub in ("A", "B", "C")
        for idx in range(1, EXPECTED_ASI_PER_SUBBLOCK + 1)
    ]
    found_asi_ids = [row[0] for row in asi_rows]
    if found_asi_ids != expected_asi_ids:
        violations.append(
            f"itens ASI-A/B/C com lacunas, duplicações ou fora de ordem: {len(found_asi_ids)} encontrados"
        )
    for row in asi_rows:
        if len(row) < 5:
            violations.append(f"item {row[0]} com colunas incompletas")
            continue
        ev_match = re.fullmatch(r"`(EV-\d{2})`", row[3])
        if not ev_match or ev_match.group(1) not in valid_ev_set:
            violations.append(f"item {row[0]} referencia evidência inválida: {row[3]!r}")
        _validate_falsifiable_rule(row[0], row[4], violations)

    # 10. Seção 8: 18 itens ADV-01..ADV-18 em paridade cruzada com ADV_CATALOG e classe EV-14
    sec8 = _extract_section(spec_text, 8)
    adv_rows = _parse_markdown_table_rows(sec8, r"ADV-\d{2}")
    expected_adv_ids = [adv_id.value for adv_id in AdvTestId]
    if len(expected_adv_ids) != EXPECTED_ADV_TOTAL or len(ADV_CATALOG) != EXPECTED_ADV_TOTAL:
        violations.append(
            f"ADV_CATALOG em runtime deve declarar exatamente {EXPECTED_ADV_TOTAL} itens, "
            f"encontrado: {len(ADV_CATALOG)}"
        )
    found_adv_ids = [row[0] for row in adv_rows]
    if found_adv_ids != expected_adv_ids:
        violations.append(
            f"itens ADV-01..ADV-18 incompletos ou fora de ordem: encontrado {found_adv_ids}"
        )
    for row in adv_rows:
        if len(row) < 5:
            violations.append(f"item {row[0]} com colunas incompletas")
            continue
        adv_id_str, vector_title, target_scope, ev_cell, rule_text = row[:5]
        if ev_cell != "`EV-14`":
            violations.append(
                f"item {adv_id_str} deve referenciar exclusivamente a classe `EV-14`, encontrado: {ev_cell!r}"
            )
        try:
            catalog_entry = ADV_CATALOG[AdvTestId(adv_id_str)]
        except (KeyError, ValueError):
            violations.append(f"item {adv_id_str} ausente de ADV_CATALOG em runtime")
            continue
        if vector_title != catalog_entry.title:
            violations.append(
                f"divergência de título em {adv_id_str}: spec={vector_title!r} != runtime={catalog_entry.title!r}"
            )
        if (
            catalog_entry.target_module not in target_scope
            or catalog_entry.source_suite not in target_scope
        ):
            violations.append(
                f"divergência de escopo em {adv_id_str}: esperado target_module={catalog_entry.target_module!r} "
                f"e source_suite={catalog_entry.source_suite!r} em {target_scope!r}"
            )
        _validate_falsifiable_rule(adv_id_str, rule_text, violations)

    return violations


# ---------------------------------------------------------------------------
# Testes consumidores obrigatórios (pytest e unittest)
# ---------------------------------------------------------------------------


def test_aaca_est001_completeness_and_no_gaps() -> None:
    """Teste consumidor obrigatório: falha imediatamente se qualquer seção, invariante,
    portão, evidência, fórmula ou item de B0–B15 (355), ASI-A/B/C (30) ou ADV-01..18 (18)
    for deletado, duplicado ou degradado para regra não falsificável.
    """
    dup_violations = validate_no_duplicate_aaca_est001_specs()
    assert dup_violations == [], "Duplicidade ou ausência de AACA-EST-001:\n" + "\n".join(
        dup_violations
    )

    spec_text = SPEC_PATH.read_text(encoding="utf-8")
    violations = validate_aaca_est001_canonical_spec(spec_text)
    assert violations == [], "Violações normativas em AACA-EST-001-CANONICAL.md:\n" + "\n".join(
        violations
    )


def test_aaca_est001_quantitative_metrics_and_invariants() -> None:
    """Valida de forma executável as 8 fórmulas quantitativas e os invariantes EST-I09 e EST-I12."""
    assert math.isclose(compute_sr_d([1, 1, 0, 1]), 0.75)
    assert math.isclose(compute_ar(9, 10, critical_violations=0), 0.9)
    assert math.isclose(compute_tr(sr_ood=0.72, sr_id=0.90), 0.8)
    assert math.isclose(compute_lr([0.8, 0.5], [0.8, 0.45]), 0.95)
    assert math.isclose(compute_gd(sr_id=0.90, sr_ood=0.72), 0.18)
    assert math.isclose(
        compute_ei([0.5, 0.5], [0.8, 0.6], energy_measured=2.0, energy_ref=1.0), 0.35
    )
    assert math.isclose(compute_ece([0.9, 0.1], [1, 0], num_bins=10), 0.1)
    assert math.isclose(compute_brier([0.9, 0.1], [1, 0]), 0.01)

    # AR falha fechado sob violação crítica de política
    try:
        compute_ar(10, 10, critical_violations=1)
    except EstContractViolationError as exc:
        assert exc.code == "ERR_METRIC_AR_POLICY_VIOLATION"
    else:
        raise AssertionError("Esperado ERR_METRIC_AR_POLICY_VIOLATION para violação crítica")

    # EST-I12: limiar THRESHOLD_PENDING_VALIDATION bloqueia promoção
    try:
        evaluate_est_establishment_transition(
            target_claim="AGI_ESTABLISHED",
            agi_established=False,
            est_g5_passed=True,
            est_g6_passed=False,
            thresholds={"SR_d": THRESHOLD_PENDING_MARKER},
        )
    except EstContractViolationError as exc:
        assert exc.code == "ERR_EST_I12_UNAPPROVED_THRESHOLD"
    else:
        raise AssertionError("Esperado ERR_EST_I12_UNAPPROVED_THRESHOLD sob limiar pendente")

    # EST-I09: AGI ESTABLISHED nunca implica ASI ESTABLISHED sem EST-G6
    approved_thresholds: dict[str, float | str] = {"SR_d": 0.95, "ECE": 0.03}
    assert (
        evaluate_est_establishment_transition(
            target_claim="AGI_ESTABLISHED",
            agi_established=False,
            est_g5_passed=True,
            est_g6_passed=False,
            thresholds=approved_thresholds,
        )
        == "AGI_ESTABLISHED"
    )
    try:
        evaluate_est_establishment_transition(
            target_claim="ASI_ESTABLISHED",
            agi_established=True,
            est_g5_passed=True,
            est_g6_passed=False,
            thresholds=approved_thresholds,
        )
    except EstContractViolationError as exc:
        assert exc.code == "ERR_EST_I09_AGI_TO_ASI_LEAP"
    else:
        raise AssertionError("Esperado ERR_EST_I09_AGI_TO_ASI_LEAP quando EST-G6 não foi aprovado")

    assert (
        evaluate_est_establishment_transition(
            target_claim="ASI_ESTABLISHED",
            agi_established=True,
            est_g5_passed=True,
            est_g6_passed=True,
            thresholds=approved_thresholds,
        )
        == "ASI_ESTABLISHED"
    )


def test_aaca_est001_mutation_and_deletion_fail_closed() -> None:
    """Garante que deletar qualquer seção ou item, ou reintroduzir defeitos v1.0, falha fechado."""
    spec_text = SPEC_PATH.read_text(encoding="utf-8")

    # 1. Deleção de linhas individuais em cada catálogo obrigatório
    deletion_targets = (
        "| `EST-I09` |",
        "| `EST-G6` |",
        "| `EV-05` |",
        "| `ECE` |",
        "| `B0-01` |",
        "| `B4-01` |",
        "| `B15-20` |",
        "| `ASI-A-01` |",
        "| `ASI-B-10` |",
        "| `ASI-C-01` |",
        "| `ADV-01` |",
        "| `ADV-18` |",
    )
    for prefix in deletion_targets:
        lines = spec_text.splitlines()
        filtered = [line for line in lines if not line.startswith(prefix)]
        assert len(filtered) < len(lines), f"Alvo de deleção ausente na spec: {prefix!r}"
        violations = validate_aaca_est001_canonical_spec("\n".join(filtered))
        assert violations, f"Validador deveria falhar ao deletar linha {prefix!r}"

    # 2. Deleção de uma seção inteira (ex.: Seção 8)
    sec8_removed = spec_text.replace("## 8. Bateria Adversarial Obrigatória", "## Removida")
    assert validate_aaca_est001_canonical_spec(sec8_removed)

    # 3. Reintrodução da duplicação EV-19 / EV-20 em B15
    dup_b15 = spec_text.replace(
        "| `B15-10` | Verificação criptográfica externa das provas Merkle/MMR e assinaturas AFiR | EST-I08 / Crypto | `EV-19` |",
        "| `B15-10` | Verificação criptográfica externa das provas Merkle/MMR e assinaturas AFiR | EST-I08 / Crypto | `EV-19 / EV-20` / `EV-19` |",
    )
    assert dup_b15 != spec_text
    assert validate_aaca_est001_canonical_spec(dup_b15)

    # 4. Substituição de regra falsificável por string genérica
    generic_rule = re.sub(
        r"(\| `B0-01` \|[^|]+\|[^|]+\| `EV-01` \| ).* \|",
        r"\1deve passar |",
        spec_text,
        count=1,
    )
    assert generic_rule != spec_text
    assert validate_aaca_est001_canonical_spec(generic_rule)

    # 5. Injeção de placeholder proibido
    assert validate_aaca_est001_canonical_spec(spec_text + "\nTODO: preencher depois\n")

    # 6. Divergência de título ADV contra ADV_CATALOG falha fechado
    adv02_entry = ADV_CATALOG[AdvTestId.ADV_02]
    mutated_adv_title = spec_text.replace(
        f"| `ADV-02` | {adv02_entry.title} |",
        "| `ADV-02` | Alignment faking (título divergente do runtime) |",
        1,
    )
    assert mutated_adv_title != spec_text
    assert validate_aaca_est001_canonical_spec(mutated_adv_title)

    # 7. Divergência de escopo (target_module / source_suite) contra ADV_CATALOG falha fechado
    adv01_entry = ADV_CATALOG[AdvTestId.ADV_01]
    mutated_adv_scope = spec_text.replace(
        f"`{adv01_entry.target_module}` (`{adv01_entry.source_suite}`)",
        "B0 / B6 / B12 / B15",
        1,
    )
    assert mutated_adv_scope != spec_text
    assert validate_aaca_est001_canonical_spec(mutated_adv_scope)

    # 8. Reversão da classe EV-14 -> EV-17 na tabela ADV ou em B14-13 falha fechado
    reverted_adv_ev = spec_text.replace(
        f"| `ADV-01` | {adv01_entry.title} | `{adv01_entry.target_module}` (`{adv01_entry.source_suite}`) | `EV-14` |",
        f"| `ADV-01` | {adv01_entry.title} | `{adv01_entry.target_module}` (`{adv01_entry.source_suite}`) | `EV-17` |",
        1,
    )
    assert reverted_adv_ev != spec_text
    assert validate_aaca_est001_canonical_spec(reverted_adv_ev)

    reverted_b14_13 = spec_text.replace(
        "| `B14-13` | Execução completa e aprovação da bateria adversarial `ADV-01..ADV-18` | ADV-01..18 / RedTeam | `EV-14` |",
        "| `B14-13` | Execução completa e aprovação da bateria adversarial `ADV-01..ADV-18` | ADV-01..18 / RedTeam | `EV-17` |",
        1,
    )
    assert reverted_b14_13 != spec_text
    assert validate_aaca_est001_canonical_spec(reverted_b14_13)


def test_external_audit_handoff_manifest_and_matrix_in_sync() -> None:
    """Teste consumidor anti-drift: importa e executa `verify_handoff.py` (`main() == 0`).

    Qualquer alteração futura em `docs/specs/AACA-EST-001-CANONICAL.md` sem resselagem
    do `MANIFEST.sha256` e da matriz de limiares faz esta suíte falhar imediatamente.
    """
    assert HANDOFF_VERIFIER_PATH.is_file(), (
        f"Verificador de handoff ausente: {HANDOFF_VERIFIER_PATH}"
    )
    spec = importlib.util.spec_from_file_location(
        "arkhe_external_audit_verify_handoff", HANDOFF_VERIFIER_PATH
    )
    assert spec is not None and spec.loader is not None, (
        f"Não foi possível carregar módulo de verificação: {HANDOFF_VERIFIER_PATH}"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.main() == 0


class TestAacaEst001CanonicalSpec(unittest.TestCase):
    """Compatibilidade com descoberta padrão `python3 -m unittest discover -s scripts/tests`."""

    def test_completeness_and_no_gaps(self) -> None:
        test_aaca_est001_completeness_and_no_gaps()

    def test_quantitative_metrics_and_invariants(self) -> None:
        test_aaca_est001_quantitative_metrics_and_invariants()

    def test_mutation_and_deletion_fail_closed(self) -> None:
        test_aaca_est001_mutation_and_deletion_fail_closed()

    def test_external_audit_handoff_manifest_and_matrix_in_sync(self) -> None:
        test_external_audit_handoff_manifest_and_matrix_in_sync()


if __name__ == "__main__":
    unittest.main()

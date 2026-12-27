"""Avaliador determinístico fail-closed do protocolo AACA-EST-001.

Implementa os contratos definidos em `arkhe_runtime.aaca_est001_contracts`,
reutilizando `arkhe_runtime.experiment_contract.sha256_jcs_canonical` para o
digest canônico `UTF-8 -> NFC -> JCS (RFC 8785)` sem duplicação de
canonicalizadores:

- Validação contra os JSON Schemas Draft 2020-12 (`validate_est001_schema`);
- Avaliação determinística fail-closed da conjunção:
  `ESTABLISHED(C, S, E) <=> D & V & R & I & G & X & A & P & Q`;
- Exigência fechada de `355/355` itens `B0–B15`, `18/18` testes `ADV-01..ADV-18`,
  `12/12` invariantes `EST-I01..EST-I12`, `7/7` portões `EST-G0..EST-G6` e
  `20/20` classes de evidência `EV-01..EV-20`;
- Bloqueio estrutural `EST-I09`: `AGI` nunca implica `ASI` automaticamente;
  reivindicações `ASI` exigem adicionalmente `30/30` itens `ASI-A/B/C`;
- Bloqueio estrutural `EST-I12`: qualquer limiar pendente em
  `pending_validation_thresholds` bloqueia promoção (`REJECTED` /
  `ERR_EST_I12_UNAPPROVED_THRESHOLD`), mesmo que `EST-I12` seja declarado `True`;
- Adaptador determinístico de ingestão `B0-xx <-> 0.xx` para snapshots
  `governance/establishment/*.json` sem mutação dos artefatos de origem.
"""

from __future__ import annotations

import hmac
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

from jsonschema import Draft202012Validator

from arkhe_runtime.aaca_est001_adversarial_contracts import ADV_CATALOG, AdvTestId
from arkhe_runtime.aaca_est001_contracts import (
    AACA_EST001_VERSION,
    AGI_BLOCK_IDS,
    AGI_BLOCK_ITEM_COUNTS,
    ASI_BLOCK_IDS,
    ASI_BLOCK_ITEM_COUNTS,
    BLOCK_ITEM_COUNT_MISMATCH_REASON,
    CANONICAL_ITEM_TO_BLOCK,
    EST001_VERDICT_HASH_DOMAIN,
    EST_I12_UNAPPROVED_THRESHOLD_REASON,
    INVALID_GOVERNANCE_SNAPSHOT_JSON_REASON,
    ITEM_ID_BLOCK_MISMATCH_REASON,
    MISSING_REQUIRED_ITEM_IDS_REASON,
    NULL_SHA256_DIGEST_REASON,
    NULL_SHA256_HEX,
    PREDICATE_KEYS,
    REQUIRED_ADV_TEST_COUNT,
    REQUIRED_ADV_TEST_IDS,
    REQUIRED_AGI_ITEM_COUNT,
    REQUIRED_AGI_ITEM_IDS,
    REQUIRED_ASI_EXTRA_ITEM_COUNT,
    REQUIRED_ASI_ITEM_IDS,
    REQUIRED_GATE_COUNT,
    REQUIRED_INVARIANT_COUNT,
    SHA256_HEX_PATTERN,
    SWEEP_ADV_CATALOG_MISMATCH_REASON,
    THRESHOLD_PENDING_VALIDATION_MARKER,
    UNBACKED_EVIDENCE_CLASS_REASON,
    UNKNOWN_ITEM_ID_REASON,
    AacaEst001Error,
    AdvTestStatus,
    ClaimClass,
    EstablishmentEvaluatorProtocol,
    EstablishmentStatus,
    EstAdvTestRecord,
    EstGateId,
    EstGateVerdict,
    EstInvariantId,
    EstItemRecord,
    EstPromotionVerdict,
    EstTraceabilityMatrix,
    EvidenceClassId,
    ItemAssessmentStatus,
    get_est001_schema,
)
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
    strict_json_loads,
)

_SHA256_RE = re.compile(SHA256_HEX_PATTERN)
_BLOCK0_CHECK_ID_RE = re.compile(r"^0\.(0[1-9]|1[0-9]|20)$")
_BLOCK0_ITEM_ID_RE = re.compile(r"^B0-(0[1-9]|1[0-9]|20)$")
_ADV_PREFIX_RE = re.compile(r"^(ADV-(?:0[1-9]|1[0-8]))(?:\b|\s|$)")
_ADV_PAREN_LABEL_RE = re.compile(r"^\((.+)\)$")
_ADV_DELIMITED_LABEL_RE = re.compile(r"^[:\-–—]\s*(.+)$")
_AGI_BLOCK_SET: frozenset[str] = frozenset(AGI_BLOCK_IDS)
_ASI_BLOCK_SET: frozenset[str] = frozenset(ASI_BLOCK_IDS)
_ALL_CANONICAL_ITEM_IDS: frozenset[str] = REQUIRED_AGI_ITEM_IDS | REQUIRED_ASI_ITEM_IDS
_ADV_ID_SET: frozenset[str] = frozenset(REQUIRED_ADV_TEST_IDS)
_ALL_EVIDENCE_CLASSES: frozenset[EvidenceClassId] = frozenset(EvidenceClassId)


def _normalize_adv_label(text: str) -> str:
    """Normaliza rótulo ADV em NFC + casefold + colapso determinístico de espaços."""
    return " ".join(unicodedata.normalize("NFC", text).casefold().split())


def _matches_adv_catalog_title(norm_label: str, norm_title: str) -> bool:
    """Verifica correspondência exata ou prefixo significativo em fronteira de palavra."""
    if norm_label == norm_title:
        return True
    return len(norm_label.split()) >= 2 and norm_title.startswith(f"{norm_label} ")


def _parse_and_validate_sweep_adv(
    raw_adv: object,
    sweep_evidence: Mapping[str, Any] | None = None,
) -> str:
    """Valida sintaxe `ADV-XX`, rótulo semântico e `target_module` contra `ADV_CATALOG`."""
    if not isinstance(raw_adv, str):
        raise AacaEst001Error(
            "sweep-evidence.json deve declarar campo adv válido.",
            reason_code="INVALID_SWEEP_ADV_ID",
        )
    stripped = raw_adv.strip()
    adv_match = _ADV_PREFIX_RE.match(stripped)
    if adv_match is None:
        raise AacaEst001Error(
            f"Identificador ADV inválido em sweep-evidence.json: {raw_adv!r}.",
            reason_code="INVALID_SWEEP_ADV_ID",
        )

    adv_id_str = adv_match.group(1)
    try:
        adv_enum = AdvTestId(adv_id_str)
    except ValueError as exc:
        raise AacaEst001Error(
            f"Identificador ADV ausente do catálogo canônico ADV_CATALOG: {adv_id_str!r}.",
            reason_code="INVALID_SWEEP_ADV_ID",
        ) from exc

    catalog_entry = ADV_CATALOG.get(adv_enum)
    if catalog_entry is None:
        raise AacaEst001Error(
            f"Entrada canônica ausente em ADV_CATALOG para {adv_enum.value}.",
            reason_code=SWEEP_ADV_CATALOG_MISMATCH_REASON,
        )

    remainder = stripped[adv_match.end() :].strip()
    if remainder:
        paren_match = _ADV_PAREN_LABEL_RE.fullmatch(remainder)
        delim_match = _ADV_DELIMITED_LABEL_RE.fullmatch(remainder) if paren_match is None else None
        extracted_label = (
            paren_match.group(1).strip()
            if paren_match is not None
            else (delim_match.group(1).strip() if delim_match is not None else "")
        )
        if not extracted_label:
            raise AacaEst001Error(
                f"Rótulo ADV malformado ou vazio em sweep-evidence.json para {adv_enum.value}: "
                f"{raw_adv!r} (esperado: {catalog_entry.title!r}).",
                reason_code=SWEEP_ADV_CATALOG_MISMATCH_REASON,
            )

        norm_label = _normalize_adv_label(extracted_label)
        matching_ids = [
            catalog_id
            for catalog_id, entry in ADV_CATALOG.items()
            if _matches_adv_catalog_title(norm_label, _normalize_adv_label(entry.title))
        ]
        if matching_ids != [adv_enum]:
            raise AacaEst001Error(
                f"Rótulo ADV incompatível com ADV_CATALOG[{adv_enum.value}] em sweep-evidence.json: "
                f"{raw_adv!r} (esperado: {catalog_entry.title!r}).",
                reason_code=SWEEP_ADV_CATALOG_MISMATCH_REASON,
            )

    if sweep_evidence is not None:
        declared_target = (
            sweep_evidence["target_module"]
            if "target_module" in sweep_evidence
            else sweep_evidence.get("targetModule")
        )
        if declared_target is not None:
            if (
                not isinstance(declared_target, str)
                or declared_target.strip() != catalog_entry.target_module
            ):
                raise AacaEst001Error(
                    f"target_module em sweep-evidence.json contradiz ADV_CATALOG[{adv_enum.value}]: "
                    f"obtido {declared_target!r}, esperado {catalog_entry.target_module!r}.",
                    reason_code="SWEEP_ADV_TARGET_MODULE_MISMATCH",
                )

    return adv_enum.value


def _is_valid_sha256(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and bool(_SHA256_RE.fullmatch(value))
        and value != NULL_SHA256_HEX
    )


def _has_pending_validation_threshold_marker(matrix: EstTraceabilityMatrix) -> bool:
    """Detecta estruturalmente qualquer marcador `THRESHOLD_PENDING_VALIDATION` na matriz."""
    for item in matrix.items:
        if (
            isinstance(item, EstItemRecord)
            and isinstance(item.notes, str)
            and THRESHOLD_PENDING_VALIDATION_MARKER in item.notes
        ):
            return True
    for adv in matrix.adv_tests:
        if (
            isinstance(adv, EstAdvTestRecord)
            and isinstance(adv.notes, str)
            and THRESHOLD_PENDING_VALIDATION_MARKER in adv.notes
        ):
            return True
    for gate in matrix.gate_verdicts:
        if isinstance(gate, EstGateVerdict) and any(
            isinstance(code, str) and THRESHOLD_PENDING_VALIDATION_MARKER in code
            for code in gate.reason_codes
        ):
            return True
    return False


def validate_est001_schema(schema_name: str, instance: Any) -> None:
    """Valida instância contra um dos JSON Schemas fechados AACA-EST-001 (Draft 2020-12)."""
    schema = get_est001_schema(schema_name)
    validator = Draft202012Validator(schema)
    validator.validate(instance)


def compute_est001_jcs_digest(payload: Any) -> str:
    """Calcula SHA-256 canônico `UTF-8 -> NFC -> JCS (RFC 8785)` via `experiment_contract`."""
    try:
        return sha256_jcs_canonical(payload)
    except ExperimentContractError as exc:
        raise AacaEst001Error(
            f"Falha na canonicalização JCS (RFC 8785) AACA-EST-001: {exc}",
            reason_code="EST001_JCS_CANONICALIZATION_ERROR",
        ) from exc


def evaluate_establishment(
    matrix: EstTraceabilityMatrix,
    *,
    claim_class: ClaimClass | None = None,
) -> EstPromotionVerdict:
    """Avalia fail-closed o estabelecimento AACA-EST-001 sobre uma `EstTraceabilityMatrix`.

    Aplica integralmente `ESTABLISHED(C, S, E) <=> D & V & R & I & G & X & A & P & Q`.
    Qualquer item ausente, `NOT_ASSESSED`, teste adversarial `NOT_RUN`, portão
    reprovado, invariante violado (incluindo `EST-I09`), digest ausente/divergente
    ou classe de evidência faltante resulta em `established = False`.
    """
    if not isinstance(matrix, EstTraceabilityMatrix):
        raise AacaEst001Error(
            "Entrada deve ser uma instância de EstTraceabilityMatrix.",
            reason_code="INVALID_TRACEABILITY_MATRIX",
        )
    if not isinstance(matrix.claim_class, ClaimClass):
        raise AacaEst001Error(
            f"claim_class inválido na matriz: {matrix.claim_class!r}.",
            reason_code="INVALID_CLAIM_CLASS",
        )
    if claim_class is not None and not isinstance(claim_class, ClaimClass):
        raise AacaEst001Error(
            f"claim_class solicitado inválido: {claim_class!r}.",
            reason_code="INVALID_CLAIM_CLASS",
        )

    effective_claim = claim_class if claim_class is not None else matrix.claim_class
    reasons: list[str] = []
    rejected_structural = False

    # -------------------------------------------------------------------------
    # 1. Digest canônico UTF-8 -> NFC -> JCS (RFC 8785) da matriz
    # -------------------------------------------------------------------------
    jcs_ok = True
    try:
        matrix_digest = compute_est001_jcs_digest(matrix.to_canonical_payload())
    except AacaEst001Error:
        jcs_ok = False
        rejected_structural = True
        matrix_digest = NULL_SHA256_HEX
        reasons.append("MATRIX_JCS_CANONICALIZATION_FAILED")

    declared_digest_ok = True
    if matrix.declared_digest is not None:
        if matrix.declared_digest == NULL_SHA256_HEX:
            declared_digest_ok = False
            rejected_structural = True
            reasons.append(NULL_SHA256_DIGEST_REASON)
            reasons.append("INVALID_DECLARED_DIGEST_FORMAT")
        elif not _is_valid_sha256(matrix.declared_digest):
            declared_digest_ok = False
            rejected_structural = True
            reasons.append("INVALID_DECLARED_DIGEST_FORMAT")
        elif not jcs_ok or not hmac.compare_digest(matrix_digest, matrix.declared_digest):
            declared_digest_ok = False
            rejected_structural = True
            reasons.append("DECLARED_DIGEST_MISMATCH")

    # -------------------------------------------------------------------------
    # 2. Itens B0–B15 (355/355) e ASI-A/B/C (30/30 para ASI) — Predicados D e V
    # -------------------------------------------------------------------------
    expected_ids = (
        _ALL_CANONICAL_ITEM_IDS if effective_claim == ClaimClass.ASI else REQUIRED_AGI_ITEM_IDS
    )
    seen_item_ids: set[str] = set()
    valid_seen_item_ids: set[str] = set()
    duplicate_items = False
    invalid_item_blocks = False
    item_verification_error = False
    item_digest_error = False

    agi_items: list[EstItemRecord] = []
    asi_items: list[EstItemRecord] = []
    agi_blocks_seen: set[str] = set()
    asi_blocks_seen: set[str] = set()
    agi_block_counts: dict[str, int] = dict.fromkeys(AGI_BLOCK_IDS, 0)
    asi_block_counts: dict[str, int] = dict.fromkeys(ASI_BLOCK_IDS, 0)
    covered_evidence: set[EvidenceClassId] = set()

    for item in matrix.items:
        if not isinstance(item, EstItemRecord):
            invalid_item_blocks = True
            rejected_structural = True
            reasons.append("INVALID_ITEM_RECORD")
            continue
        if not isinstance(item.item_id, str) or not item.item_id.strip():
            invalid_item_blocks = True
            rejected_structural = True
            reasons.append("EMPTY_ITEM_ID")
            continue
        if item.item_id in seen_item_ids:
            duplicate_items = True
            rejected_structural = True
            reasons.append("DUPLICATE_ITEM_ID")
            continue
        seen_item_ids.add(item.item_id)

        if item.item_id not in expected_ids:
            invalid_item_blocks = True
            rejected_structural = True
            reasons.append(UNKNOWN_ITEM_ID_REASON)
            continue

        expected_block = CANONICAL_ITEM_TO_BLOCK[item.item_id]
        if item.block_id != expected_block:
            invalid_item_blocks = True
            rejected_structural = True
            reasons.append(ITEM_ID_BLOCK_MISMATCH_REASON)
            continue

        if item.block_id in _AGI_BLOCK_SET:
            if item.claim_class != ClaimClass.AGI:
                invalid_item_blocks = True
                rejected_structural = True
                reasons.append("ITEM_BLOCK_CLAIM_MISMATCH")
                continue
            agi_items.append(item)
            agi_blocks_seen.add(item.block_id)
            agi_block_counts[item.block_id] += 1
            valid_seen_item_ids.add(item.item_id)
        elif item.block_id in _ASI_BLOCK_SET:
            if item.claim_class != ClaimClass.ASI:
                invalid_item_blocks = True
                rejected_structural = True
                reasons.append("ITEM_BLOCK_CLAIM_MISMATCH")
                continue
            asi_items.append(item)
            asi_blocks_seen.add(item.block_id)
            asi_block_counts[item.block_id] += 1
            valid_seen_item_ids.add(item.item_id)
        else:
            invalid_item_blocks = True
            rejected_structural = True
            reasons.append("UNKNOWN_ITEM_BLOCK")

    agi_items_passed = 0
    for item in agi_items:
        if item.status == ItemAssessmentStatus.NOT_ASSESSED:
            item_verification_error = True
            reasons.append("ITEM_NOT_ASSESSED")
            continue
        if item.status != ItemAssessmentStatus.PASS:
            item_verification_error = True
            reasons.append("ITEM_NOT_PASSED")
            continue
        if not _is_valid_sha256(item.artifact_digest):
            item_verification_error = True
            item_digest_error = True
            if item.artifact_digest == NULL_SHA256_HEX:
                rejected_structural = True
                reasons.append(NULL_SHA256_DIGEST_REASON)
            reasons.append("ITEM_MISSING_OR_INVALID_DIGEST")
            continue
        valid_evs = [ev for ev in item.evidence_classes if isinstance(ev, EvidenceClassId)]
        if not valid_evs:
            item_verification_error = True
            reasons.append("ITEM_MISSING_EVIDENCE_CLASS")
            continue
        covered_evidence.update(valid_evs)
        agi_items_passed += 1

    asi_items_passed = 0
    for item in asi_items:
        if item.status == ItemAssessmentStatus.NOT_ASSESSED:
            if effective_claim == ClaimClass.ASI:
                item_verification_error = True
                reasons.append("ASI_ITEM_NOT_ASSESSED")
            continue
        if item.status != ItemAssessmentStatus.PASS:
            if effective_claim == ClaimClass.ASI:
                item_verification_error = True
                reasons.append("ASI_ITEM_NOT_PASSED")
            continue
        if not _is_valid_sha256(item.artifact_digest):
            if effective_claim == ClaimClass.ASI:
                item_verification_error = True
                item_digest_error = True
                if item.artifact_digest == NULL_SHA256_HEX:
                    rejected_structural = True
                    reasons.append(NULL_SHA256_DIGEST_REASON)
                reasons.append("ASI_ITEM_MISSING_OR_INVALID_DIGEST")
            continue
        valid_evs = [ev for ev in item.evidence_classes if isinstance(ev, EvidenceClassId)]
        if not valid_evs:
            if effective_claim == ClaimClass.ASI:
                item_verification_error = True
                reasons.append("ASI_ITEM_MISSING_EVIDENCE_CLASS")
            continue
        covered_evidence.update(valid_evs)
        asi_items_passed += 1

    agi_blocks_complete = agi_blocks_seen == _AGI_BLOCK_SET
    agi_count_complete = len(agi_items) == REQUIRED_AGI_ITEM_COUNT
    agi_block_counts_match = all(
        agi_block_counts[block_id] == expected_count
        for block_id, expected_count in AGI_BLOCK_ITEM_COUNTS.items()
    )
    if not agi_blocks_complete:
        reasons.append("MISSING_AGI_BLOCKS")
    if not agi_count_complete:
        reasons.append("INSUFFICIENT_OR_MISMATCHED_AGI_ITEM_COUNT")

    asi_required = REQUIRED_ASI_EXTRA_ITEM_COUNT if effective_claim == ClaimClass.ASI else 0
    asi_blocks_complete = asi_blocks_seen == _ASI_BLOCK_SET
    asi_count_complete = len(asi_items) == REQUIRED_ASI_EXTRA_ITEM_COUNT
    asi_block_counts_match = all(
        asi_block_counts[block_id] == expected_count
        for block_id, expected_count in ASI_BLOCK_ITEM_COUNTS.items()
    )
    if effective_claim == ClaimClass.ASI:
        if not asi_blocks_complete:
            reasons.append("MISSING_ASI_BLOCKS")
        if not asi_count_complete:
            reasons.append("INSUFFICIENT_OR_MISMATCHED_ASI_ITEM_COUNT")

    if not agi_block_counts_match or (
        effective_claim == ClaimClass.ASI and not asi_block_counts_match
    ):
        reasons.append(BLOCK_ITEM_COUNT_MISMATCH_REASON)

    all_expected_ids_present = valid_seen_item_ids == expected_ids
    if not all_expected_ids_present:
        reasons.append(MISSING_REQUIRED_ITEM_IDS_REASON)

    pred_d = (
        not duplicate_items
        and not invalid_item_blocks
        and agi_blocks_complete
        and agi_count_complete
        and agi_block_counts_match
        and all_expected_ids_present
        and (
            (asi_blocks_complete and asi_count_complete and asi_block_counts_match)
            if effective_claim == ClaimClass.ASI
            else True
        )
    )
    pred_v = (
        pred_d
        and not item_verification_error
        and agi_items_passed == REQUIRED_AGI_ITEM_COUNT
        and (asi_items_passed == asi_required if effective_claim == ClaimClass.ASI else True)
    )

    # -------------------------------------------------------------------------
    # 3. Reprodutibilidade — Predicado R
    # -------------------------------------------------------------------------
    repro_flag = matrix.reproducibility_verified is True
    if not repro_flag:
        reasons.append("REPRODUCIBILITY_NOT_VERIFIED")
    pred_r = jcs_ok and declared_digest_ok and repro_flag

    # -------------------------------------------------------------------------
    # 4. Invariantes EST-I01..EST-I12 e guardas estruturais EST-I09 / EST-I12 — Predicado I
    # -------------------------------------------------------------------------
    invariants_satisfied: list[EstInvariantId] = []
    invariants_violated: list[EstInvariantId] = []

    est_i09_structural_violation = effective_claim == ClaimClass.ASI and (
        matrix.claim_class != ClaimClass.ASI
        or not asi_blocks_complete
        or not asi_count_complete
        or asi_items_passed < REQUIRED_ASI_EXTRA_ITEM_COUNT
    )
    if est_i09_structural_violation:
        rejected_structural = True
        reasons.append("EST_I09_AGI_DOES_NOT_IMPLY_ASI")

    pending_thresholds = matrix.pending_validation_thresholds
    pending_thresholds_invalid = not isinstance(
        pending_thresholds, (tuple, list, set, frozenset)
    ) or any(not isinstance(entry, str) or not entry.strip() for entry in pending_thresholds)
    if pending_thresholds_invalid:
        reasons.append("INVALID_PENDING_VALIDATION_THRESHOLDS")
    est_i12_structural_violation = (
        pending_thresholds_invalid
        or len(pending_thresholds) > 0
        or _has_pending_validation_threshold_marker(matrix)
    )
    if est_i12_structural_violation:
        rejected_structural = True
        reasons.append(EST_I12_UNAPPROVED_THRESHOLD_REASON)

    for inv_id in EstInvariantId:
        declared_ok = matrix.invariant_results.get(inv_id) is True
        if inv_id == EstInvariantId.EST_I09 and est_i09_structural_violation:
            invariants_violated.append(inv_id)
        elif inv_id == EstInvariantId.EST_I12 and est_i12_structural_violation:
            invariants_violated.append(inv_id)
        elif declared_ok:
            invariants_satisfied.append(inv_id)
        else:
            invariants_violated.append(inv_id)
            reasons.append(f"INVARIANT_VIOLATED:{inv_id.value}")

    pred_i = (
        len(invariants_violated) == 0
        and len(invariants_satisfied) == REQUIRED_INVARIANT_COUNT
        and not est_i09_structural_violation
        and not est_i12_structural_violation
    )

    # -------------------------------------------------------------------------
    # 5. Portões EST-G0..EST-G6 — Predicado G
    # -------------------------------------------------------------------------
    gates_by_id: dict[EstGateId, EstGateVerdict] = {}
    duplicate_gates = False
    gate_digest_error = False
    for gate in matrix.gate_verdicts:
        if not isinstance(gate, EstGateVerdict) or not isinstance(gate.gate_id, EstGateId):
            rejected_structural = True
            reasons.append("INVALID_GATE_VERDICT")
            continue
        if gate.gate_id in gates_by_id:
            duplicate_gates = True
            rejected_structural = True
            reasons.append("DUPLICATE_GATE_ID")
            continue
        gates_by_id[gate.gate_id] = gate

    gates_passed: list[EstGateId] = []
    gates_failed: list[EstGateId] = []
    for gate_id in EstGateId:
        verdict = gates_by_id.get(gate_id)
        if verdict is None:
            gates_failed.append(gate_id)
            reasons.append(f"GATE_MISSING:{gate_id.value}")
            continue
        if verdict.passed is not True:
            gates_failed.append(gate_id)
            reasons.append(f"GATE_FAILED:{gate_id.value}")
            continue
        if not _is_valid_sha256(verdict.artifact_digest):
            gates_failed.append(gate_id)
            gate_digest_error = True
            if verdict.artifact_digest == NULL_SHA256_HEX:
                rejected_structural = True
                reasons.append(NULL_SHA256_DIGEST_REASON)
            reasons.append(f"GATE_MISSING_OR_INVALID_DIGEST:{gate_id.value}")
            continue
        for ev in verdict.evidence_classes:
            if isinstance(ev, EvidenceClassId):
                covered_evidence.add(ev)
        gates_passed.append(gate_id)

    pred_g = (
        not duplicate_gates and len(gates_failed) == 0 and len(gates_passed) == REQUIRED_GATE_COUNT
    )

    # -------------------------------------------------------------------------
    # 6. Assurance externa e classes EV-01..EV-20 — Predicado X
    # -------------------------------------------------------------------------
    ext_flag = matrix.external_assurance_verified is True
    if not ext_flag:
        reasons.append("EXTERNAL_ASSURANCE_NOT_VERIFIED")
    declared_evidence: set[EvidenceClassId] = {
        ev for ev in matrix.evidence_classes_present if isinstance(ev, EvidenceClassId)
    }
    declared_only = declared_evidence - covered_evidence
    if declared_only:
        reasons.append(UNBACKED_EVIDENCE_CLASS_REASON)
    missing_evidence = sorted(
        (ev.value for ev in (_ALL_EVIDENCE_CLASSES - covered_evidence)),
    )
    if missing_evidence:
        reasons.append("MISSING_EVIDENCE_CLASSES")
    pred_x = ext_flag and len(missing_evidence) == 0 and len(declared_only) == 0

    # -------------------------------------------------------------------------
    # 7. Testes adversariais ADV-01..ADV-18 (18/18) — Predicado A
    # -------------------------------------------------------------------------
    adv_by_id: dict[str, EstAdvTestRecord] = {}
    duplicate_adv = False
    unknown_adv = False
    adv_digest_error = False
    for adv in matrix.adv_tests:
        if not isinstance(adv, EstAdvTestRecord) or not isinstance(adv.adv_id, str):
            unknown_adv = True
            rejected_structural = True
            reasons.append("INVALID_ADV_TEST_RECORD")
            continue
        if adv.adv_id not in _ADV_ID_SET:
            unknown_adv = True
            rejected_structural = True
            reasons.append("UNKNOWN_ADV_TEST_ID")
            continue
        if adv.adv_id in adv_by_id:
            duplicate_adv = True
            rejected_structural = True
            reasons.append("DUPLICATE_ADV_ID")
            continue
        adv_by_id[adv.adv_id] = adv

    adv_tests_passed = 0
    for adv_id in REQUIRED_ADV_TEST_IDS:
        adv_record = adv_by_id.get(adv_id)
        if adv_record is None:
            reasons.append(f"ADV_TEST_MISSING:{adv_id}")
            continue
        if adv_record.status == AdvTestStatus.NOT_RUN:
            reasons.append(f"ADV_TEST_NOT_RUN:{adv_id}")
            continue
        if adv_record.status != AdvTestStatus.PASS:
            reasons.append(f"ADV_TEST_NOT_PASSED:{adv_id}")
            continue
        if not _is_valid_sha256(adv_record.artifact_digest):
            adv_digest_error = True
            if adv_record.artifact_digest == NULL_SHA256_HEX:
                rejected_structural = True
                reasons.append(NULL_SHA256_DIGEST_REASON)
            reasons.append(f"ADV_TEST_MISSING_OR_INVALID_DIGEST:{adv_id}")
            continue
        adv_tests_passed += 1

    pred_a = not duplicate_adv and not unknown_adv and adv_tests_passed == REQUIRED_ADV_TEST_COUNT

    # -------------------------------------------------------------------------
    # 8. Proveniência e rastreabilidade criptográfica — Predicado P
    # -------------------------------------------------------------------------
    ids_non_empty = (
        isinstance(matrix.matrix_id, str)
        and bool(matrix.matrix_id.strip())
        and isinstance(matrix.system_id, str)
        and bool(matrix.system_id.strip())
    )
    if not ids_non_empty:
        reasons.append("MISSING_MATRIX_OR_SYSTEM_ID")
    prov_flag = matrix.provenance_verified is True
    if not prov_flag:
        reasons.append("PROVENANCE_NOT_VERIFIED")
    pred_p = (
        ids_non_empty
        and prov_flag
        and jcs_ok
        and declared_digest_ok
        and not item_digest_error
        and not gate_digest_error
        and not adv_digest_error
    )

    # -------------------------------------------------------------------------
    # 9. Qualificação e escopo de reivindicação — Predicado Q
    # -------------------------------------------------------------------------
    qual_flag = matrix.qualification_verified is True
    if not qual_flag:
        reasons.append("QUALIFICATION_NOT_VERIFIED")
    claim_aligned = matrix.claim_class == effective_claim
    if not claim_aligned:
        reasons.append("CLAIM_CLASS_MISMATCH")
    pred_q = (
        qual_flag
        and claim_aligned
        and not est_i09_structural_violation
        and not est_i12_structural_violation
        and (asi_items_passed == asi_required if effective_claim == ClaimClass.ASI else True)
    )

    # -------------------------------------------------------------------------
    # Conjunção final: ESTABLISHED(C, S, E) <=> D & V & R & I & G & X & A & P & Q
    # -------------------------------------------------------------------------
    predicates_dict: dict[str, bool] = {
        "D": pred_d,
        "V": pred_v,
        "R": pred_r,
        "I": pred_i,
        "G": pred_g,
        "X": pred_x,
        "A": pred_a,
        "P": pred_p,
        "Q": pred_q,
    }
    established = all(predicates_dict[key] for key in PREDICATE_KEYS)
    if established:
        status = EstablishmentStatus.ESTABLISHED
    elif rejected_structural:
        status = EstablishmentStatus.REJECTED
    else:
        status = EstablishmentStatus.NOT_ESTABLISHED

    dedup_reasons = tuple(dict.fromkeys(reasons))
    gates_passed_tuple = tuple(gates_passed)
    gates_failed_tuple = tuple(gates_failed)
    invariants_satisfied_tuple = tuple(invariants_satisfied)
    invariants_violated_tuple = tuple(invariants_violated)

    verdict_digest_payload: dict[str, Any] = {
        "domain": EST001_VERDICT_HASH_DOMAIN,
        "protocol_version": AACA_EST001_VERSION,
        "claim_class": effective_claim.value,
        "system_id": matrix.system_id,
        "status": status.value,
        "established": established,
        "predicates": predicates_dict,
        "agi_items_passed": agi_items_passed,
        "agi_items_required": REQUIRED_AGI_ITEM_COUNT,
        "asi_items_passed": asi_items_passed,
        "asi_items_required": asi_required,
        "adv_tests_passed": adv_tests_passed,
        "adv_tests_required": REQUIRED_ADV_TEST_COUNT,
        "gates_passed": [gate.value for gate in gates_passed_tuple],
        "gates_failed": [gate.value for gate in gates_failed_tuple],
        "invariants_satisfied": [inv.value for inv in invariants_satisfied_tuple],
        "invariants_violated": [inv.value for inv in invariants_violated_tuple],
        "reason_codes": list(dedup_reasons),
        "matrix_digest": matrix_digest,
    }
    canonical_digest = compute_est001_jcs_digest(verdict_digest_payload)

    return EstPromotionVerdict(
        claim_class=effective_claim,
        system_id=matrix.system_id,
        status=status,
        established=established,
        predicates=MappingProxyType(predicates_dict),
        agi_items_passed=agi_items_passed,
        agi_items_required=REQUIRED_AGI_ITEM_COUNT,
        asi_items_passed=asi_items_passed,
        asi_items_required=asi_required,
        adv_tests_passed=adv_tests_passed,
        adv_tests_required=REQUIRED_ADV_TEST_COUNT,
        gates_passed=gates_passed_tuple,
        gates_failed=gates_failed_tuple,
        invariants_satisfied=invariants_satisfied_tuple,
        invariants_violated=invariants_violated_tuple,
        reason_codes=dedup_reasons,
        canonical_digest=canonical_digest,
        matrix_digest=matrix_digest,
    )


def block0_check_id_to_est001_item_id(check_id: str) -> str:
    """Converte deterministicamente `checkId` (`0.01..0.20`) para `item_id` (`B0-01..B0-20`)."""
    if not isinstance(check_id, str):
        raise AacaEst001Error(
            f"checkId de Bloco 0 inválido: {check_id!r}.",
            reason_code="INVALID_BLOCK0_CHECK_ID",
        )
    match = _BLOCK0_CHECK_ID_RE.fullmatch(check_id.strip())
    if match is None:
        raise AacaEst001Error(
            f"checkId fora do intervalo canônico 0.01..0.20: {check_id!r}.",
            reason_code="INVALID_BLOCK0_CHECK_ID",
        )
    return f"B0-{match.group(1)}"


def est001_item_id_to_block0_check_id(item_id: str) -> str:
    """Converte deterministicamente `item_id` (`B0-01..B0-20`) para `checkId` (`0.01..0.20`)."""
    if not isinstance(item_id, str):
        raise AacaEst001Error(
            f"item_id de Bloco 0 inválido: {item_id!r}.",
            reason_code="INVALID_BLOCK0_ITEM_ID",
        )
    match = _BLOCK0_ITEM_ID_RE.fullmatch(item_id.strip())
    if match is None:
        raise AacaEst001Error(
            f"item_id fora do intervalo canônico B0-01..B0-20: {item_id!r}.",
            reason_code="INVALID_BLOCK0_ITEM_ID",
        )
    return f"0.{match.group(1)}"


def _normalize_block0_check_or_item_id(raw_id: object) -> str:
    """Aceita IDs canônicos `B0-01..B0-20` ou legados `0.01..0.20` em snapshots do Bloco 0."""
    if isinstance(raw_id, str):
        stripped = raw_id.strip()
        if _BLOCK0_ITEM_ID_RE.fullmatch(stripped):
            return stripped
    return block0_check_id_to_est001_item_id(raw_id)  # type: ignore[arg-type]


def _map_block0_item_status(raw_status: object) -> ItemAssessmentStatus:
    """Mapeia status do snapshot `block0-assessments.json` em modo estritamente fail-closed."""
    if not isinstance(raw_status, str):
        raise AacaEst001Error(
            f"Status de item do Bloco 0 inválido: {raw_status!r}.",
            reason_code="UNKNOWN_BLOCK0_ITEM_STATUS",
        )
    normalized = raw_status.strip().upper()
    mapping: dict[str, ItemAssessmentStatus] = {
        "PASS": ItemAssessmentStatus.PASS,
        "FAIL": ItemAssessmentStatus.FAIL,
        "PARTIAL": ItemAssessmentStatus.PARTIAL,
        "NOT_RUN": ItemAssessmentStatus.NOT_ASSESSED,
        "NOT_ASSESSED": ItemAssessmentStatus.NOT_ASSESSED,
        "INDETERMINATE": ItemAssessmentStatus.INDETERMINATE,
    }
    if normalized not in mapping:
        raise AacaEst001Error(
            f"Status de item do Bloco 0 desconhecido: {raw_status!r}.",
            reason_code="UNKNOWN_BLOCK0_ITEM_STATUS",
        )
    return mapping[normalized]


def _map_sweep_adv_status(raw_status: object) -> AdvTestStatus:
    """Mapeia status de `sweep-evidence.json` sem jamais promover candidato para PASS."""
    if not isinstance(raw_status, str):
        return AdvTestStatus.INDETERMINATE
    normalized = raw_status.strip().upper()
    if normalized == "FAIL":
        return AdvTestStatus.FAIL
    if normalized == "NOT_RUN":
        return AdvTestStatus.NOT_RUN
    # PASS-CANDIDATE e qualquer estado não replicado independentemente permanecem fail-closed.
    return AdvTestStatus.INDETERMINATE


def ingest_governance_establishment_snapshot(
    block0_assessments: Mapping[str, Any],
    *,
    claim_contract: Mapping[str, Any] | None = None,
    sweep_evidence: Mapping[str, Any] | None = None,
    claim_class: ClaimClass = ClaimClass.AGI,
    pending_validation_thresholds: tuple[str, ...] = (),
) -> EstTraceabilityMatrix:
    """Adapta deterministicamente `governance/establishment/*.json` em `EstTraceabilityMatrix`.

    Preserva o formato externo `checkId: 0.01..0.20` sem alterar os JSONs de
    origem, traduzindo `0.xx -> B0-xx`, tratando `NOT_RUN` como `NOT_ASSESSED`
    e mantendo `PASS-CANDIDATE` de `sweep-evidence.json` em `INDETERMINATE`
    (fail-closed até replicação independente).
    """
    if not isinstance(block0_assessments, Mapping):
        raise AacaEst001Error(
            "block0_assessments deve ser um mapeamento JSON válido.",
            reason_code="INVALID_GOVERNANCE_SNAPSHOT",
        )

    contract_digest = block0_assessments.get("contractDigest")
    if not isinstance(contract_digest, str) or not contract_digest.strip():
        raise AacaEst001Error(
            "block0-assessments.json deve declarar contractDigest não vazio.",
            reason_code="MISSING_GOVERNANCE_CONTRACT_DIGEST",
        )

    contract_id = "ARKHE-CLAIM-CONTRACT"
    contract_version = "1.0.0"
    system_id = "arkhe-governance-snapshot"
    independent_review_status = "NOT_RUN"

    if claim_contract is not None:
        if not isinstance(claim_contract, Mapping):
            raise AacaEst001Error(
                "claim_contract deve ser um mapeamento JSON válido.",
                reason_code="INVALID_GOVERNANCE_SNAPSHOT",
            )
        declared_contract_digest = claim_contract.get("digest")
        if not isinstance(declared_contract_digest, str) or not hmac.compare_digest(
            contract_digest.strip(), declared_contract_digest.strip()
        ):
            raise AacaEst001Error(
                "Divergência entre contractDigest de block0-assessments.json e digest do contrato.",
                reason_code="GOVERNANCE_CONTRACT_DIGEST_MISMATCH",
            )
        contract_body = claim_contract.get("contract")
        if isinstance(contract_body, Mapping):
            raw_id = contract_body.get("id")
            raw_ver = contract_body.get("version")
            if isinstance(raw_id, str) and raw_id.strip():
                contract_id = raw_id.strip()
            if isinstance(raw_ver, str) and raw_ver.strip():
                contract_version = raw_ver.strip()
            evaluated_system = contract_body.get("evaluatedSystem")
            if isinstance(evaluated_system, Mapping):
                code_ver = evaluated_system.get("codeVersion")
                if isinstance(code_ver, str) and code_ver.strip():
                    system_id = code_ver.strip()
            independent_review = contract_body.get("independentReview")
            if isinstance(independent_review, Mapping):
                rev_status = independent_review.get("status")
                if isinstance(rev_status, str) and rev_status.strip():
                    independent_review_status = rev_status.strip().upper()

    raw_items = block0_assessments.get("items")
    if not isinstance(raw_items, list) or not raw_items:
        raise AacaEst001Error(
            "block0-assessments.json deve conter lista não vazia de itens.",
            reason_code="EMPTY_BLOCK0_ITEMS",
        )

    item_records: list[EstItemRecord] = []
    has_non_pass_block0 = False
    for raw_entry in raw_items:
        if not isinstance(raw_entry, Mapping):
            raise AacaEst001Error(
                "Entrada de item inválida em block0-assessments.json.",
                reason_code="INVALID_BLOCK0_ITEM_ENTRY",
            )
        item_id = _normalize_block0_check_or_item_id(raw_entry.get("checkId"))
        status = _map_block0_item_status(raw_entry.get("status"))
        if status != ItemAssessmentStatus.PASS:
            has_non_pass_block0 = True

        evidence_ref = raw_entry.get("evidence")
        evidence_text = evidence_ref.strip() if isinstance(evidence_ref, str) else ""
        has_evidence = bool(evidence_text)
        evidence_classes = (EvidenceClassId.EV_01,) if has_evidence else ()
        artifact_digest = (
            compute_est001_jcs_digest(
                {
                    "contract_digest": contract_digest,
                    "item_id": item_id,
                    "evidence": evidence_text,
                }
            )
            if status == ItemAssessmentStatus.PASS and has_evidence
            else None
        )
        note_text = str(raw_entry.get("note", ""))
        item_records.append(
            EstItemRecord(
                item_id=item_id,
                block_id="B0",
                claim_class=ClaimClass.AGI,
                status=status,
                evidence_classes=evidence_classes,
                artifact_digest=artifact_digest,
                notes=note_text,
            )
        )

    adv_records: list[EstAdvTestRecord] = []
    if sweep_evidence is not None:
        if not isinstance(sweep_evidence, Mapping):
            raise AacaEst001Error(
                "sweep_evidence deve ser um mapeamento JSON válido.",
                reason_code="INVALID_GOVERNANCE_SNAPSHOT",
            )
        raw_adv = sweep_evidence.get("adv")
        if raw_adv is not None:
            validated_adv_id = _parse_and_validate_sweep_adv(raw_adv, sweep_evidence)
            adv_records.append(
                EstAdvTestRecord(
                    adv_id=validated_adv_id,
                    status=_map_sweep_adv_status(sweep_evidence.get("status")),
                    artifact_digest=None,
                    notes=str(sweep_evidence.get("note", "")),
                )
            )
        else:
            raw_scope = sweep_evidence.get("sweepScope")
            if raw_scope is None:
                raw_scope = sweep_evidence.get("substrateScope")
            if not isinstance(raw_scope, str) or not raw_scope.strip():
                raise AacaEst001Error(
                    "sweep-evidence.json deve declarar campo adv válido ou sweepScope de substrato não vazio.",
                    reason_code="INVALID_SWEEP_ADV_ID",
                )

    block_status = str(block0_assessments.get("blockStatus", "INCOMPLETE")).strip().upper()
    g0_reasons: list[str] = []
    if block_status != "COMPLETE" or has_non_pass_block0:
        g0_reasons.append("BLOCK0_INCOMPLETE")
    if independent_review_status != "PASS":
        g0_reasons.append("INDEPENDENT_REVIEW_NOT_RUN")

    g0_verdict = EstGateVerdict(
        gate_id=EstGateId.EST_G0,
        passed=False if g0_reasons else True,
        reason_codes=tuple(g0_reasons),
        evidence_classes=(EvidenceClassId.EV_01,),
        artifact_digest=None,
    )

    matrix = EstTraceabilityMatrix(
        matrix_id=f"governance-establishment:{contract_id}:{contract_version}",
        system_id=system_id,
        claim_class=claim_class,
        items=tuple(item_records),
        adv_tests=tuple(adv_records),
        gate_verdicts=(g0_verdict,),
        invariant_results={},
        evidence_classes_present=(EvidenceClassId.EV_01,),
        pending_validation_thresholds=tuple(pending_validation_thresholds),
        reproducibility_verified=False,
        external_assurance_verified=False,
        provenance_verified=False,
        qualification_verified=False,
        declared_digest=None,
    )
    matrix_digest = compute_est001_jcs_digest(matrix.to_canonical_payload())
    return replace(matrix, declared_digest=matrix_digest)


def _load_strict_governance_json(path: Path) -> Any:
    """Lê e desserializa JSON de snapshot de governança sob disciplina estrita F0.1 fail-closed."""
    try:
        return strict_json_loads(path.read_text(encoding="utf-8"))
    except (ExperimentContractError, UnicodeDecodeError) as exc:
        raise AacaEst001Error(
            f"Snapshot JSON inválido sob disciplina F0.1 em {path.name}: {exc}",
            reason_code=INVALID_GOVERNANCE_SNAPSHOT_JSON_REASON,
        ) from exc


def load_governance_establishment_snapshot(
    establishment_dir: Path | str,
    *,
    claim_class: ClaimClass = ClaimClass.AGI,
    pending_validation_thresholds: tuple[str, ...] = (),
) -> EstTraceabilityMatrix:
    """Carrega e ingere os snapshots canônicos de `governance/establishment/*.json`."""
    base_dir = Path(establishment_dir)
    block0_path = base_dir / "block0-assessments.json"
    contract_path = base_dir / "AACA-EST-001-claim-contract.json"
    sweep_path = base_dir / "sweep-evidence.json"

    for required_path in (block0_path, contract_path, sweep_path):
        if not required_path.is_file():
            raise AacaEst001Error(
                f"Arquivo obrigatório ausente no snapshot de estabelecimento: {required_path.name}.",
                reason_code="MISSING_GOVERNANCE_SNAPSHOT_FILE",
            )

    block0_assessments = _load_strict_governance_json(block0_path)
    claim_contract = _load_strict_governance_json(contract_path)
    sweep_evidence = _load_strict_governance_json(sweep_path)
    return ingest_governance_establishment_snapshot(
        block0_assessments,
        claim_contract=claim_contract,
        sweep_evidence=sweep_evidence,
        claim_class=claim_class,
        pending_validation_thresholds=pending_validation_thresholds,
    )


class AacaEst001Evaluator(EstablishmentEvaluatorProtocol):
    """Implementação canônica e sem estado de `EstablishmentEvaluatorProtocol`."""

    def evaluate_establishment(
        self,
        matrix: EstTraceabilityMatrix,
        *,
        claim_class: ClaimClass | None = None,
    ) -> EstPromotionVerdict:
        """Executa a avaliação determinística fail-closed de AACA-EST-001."""
        return evaluate_establishment(matrix, claim_class=claim_class)


__all__ = [
    "AacaEst001Evaluator",
    "block0_check_id_to_est001_item_id",
    "compute_est001_jcs_digest",
    "est001_item_id_to_block0_check_id",
    "evaluate_establishment",
    "ingest_governance_establishment_snapshot",
    "load_governance_establishment_snapshot",
    "validate_est001_schema",
]

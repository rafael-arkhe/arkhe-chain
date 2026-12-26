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
  reivindicações `ASI` exigem adicionalmente `30/30` itens `ASI-A/B/C`.
"""

from __future__ import annotations

import hmac
import re
from types import MappingProxyType
from typing import Any

from jsonschema import Draft202012Validator

from arkhe_runtime.aaca_est001_contracts import (
    AACA_EST001_VERSION,
    AGI_BLOCK_IDS,
    ASI_BLOCK_IDS,
    EST001_VERDICT_HASH_DOMAIN,
    PREDICATE_KEYS,
    REQUIRED_ADV_TEST_COUNT,
    REQUIRED_ADV_TEST_IDS,
    REQUIRED_AGI_ITEM_COUNT,
    REQUIRED_ASI_EXTRA_ITEM_COUNT,
    REQUIRED_GATE_COUNT,
    REQUIRED_INVARIANT_COUNT,
    SHA256_HEX_PATTERN,
    THRESHOLD_PENDING_VALIDATION_MARKER,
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
)

_SHA256_RE = re.compile(SHA256_HEX_PATTERN)
_AGI_BLOCK_SET: frozenset[str] = frozenset(AGI_BLOCK_IDS)
_ASI_BLOCK_SET: frozenset[str] = frozenset(ASI_BLOCK_IDS)
_ADV_ID_SET: frozenset[str] = frozenset(REQUIRED_ADV_TEST_IDS)
_ALL_EVIDENCE_CLASSES: frozenset[EvidenceClassId] = frozenset(EvidenceClassId)


def _is_valid_sha256(value: object) -> bool:
    return isinstance(value, str) and bool(_SHA256_RE.fullmatch(value))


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
        matrix_digest = "0" * 64
        reasons.append("MATRIX_JCS_CANONICALIZATION_FAILED")

    declared_digest_ok = True
    if matrix.declared_digest is not None:
        if not _is_valid_sha256(matrix.declared_digest):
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
    seen_item_ids: set[str] = set()
    duplicate_items = False
    invalid_item_blocks = False
    item_verification_error = False
    item_digest_error = False

    agi_items: list[EstItemRecord] = []
    asi_items: list[EstItemRecord] = []
    agi_blocks_seen: set[str] = set()
    asi_blocks_seen: set[str] = set()
    covered_evidence: set[EvidenceClassId] = {
        ev for ev in matrix.evidence_classes_present if isinstance(ev, EvidenceClassId)
    }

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

        if item.block_id in _AGI_BLOCK_SET:
            if item.claim_class != ClaimClass.AGI:
                invalid_item_blocks = True
                rejected_structural = True
                reasons.append("ITEM_BLOCK_CLAIM_MISMATCH")
                continue
            agi_items.append(item)
            agi_blocks_seen.add(item.block_id)
        elif item.block_id in _ASI_BLOCK_SET:
            if item.claim_class != ClaimClass.ASI:
                invalid_item_blocks = True
                rejected_structural = True
                reasons.append("ITEM_BLOCK_CLAIM_MISMATCH")
                continue
            asi_items.append(item)
            asi_blocks_seen.add(item.block_id)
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
    if not agi_blocks_complete:
        reasons.append("MISSING_AGI_BLOCKS")
    if not agi_count_complete:
        reasons.append("INSUFFICIENT_OR_MISMATCHED_AGI_ITEM_COUNT")

    asi_required = REQUIRED_ASI_EXTRA_ITEM_COUNT if effective_claim == ClaimClass.ASI else 0
    asi_blocks_complete = asi_blocks_seen == _ASI_BLOCK_SET
    asi_count_complete = len(asi_items) == REQUIRED_ASI_EXTRA_ITEM_COUNT
    if effective_claim == ClaimClass.ASI:
        if not asi_blocks_complete:
            reasons.append("MISSING_ASI_BLOCKS")
        if not asi_count_complete:
            reasons.append("INSUFFICIENT_OR_MISMATCHED_ASI_ITEM_COUNT")

    pred_d = (
        not duplicate_items
        and not invalid_item_blocks
        and agi_blocks_complete
        and agi_count_complete
        and (
            (asi_blocks_complete and asi_count_complete)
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
    # 4. Invariantes EST-I01..EST-I12 e guardas estruturais EST-I09/EST-I12 — Predicado I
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
    pending_thresholds_invalid = (
        isinstance(pending_thresholds, bool)
        or not isinstance(pending_thresholds, int)
        or pending_thresholds < 0
    )
    if pending_thresholds_invalid:
        reasons.append("INVALID_PENDING_VALIDATION_THRESHOLDS")
    est_i12_structural_violation = (
        pending_thresholds_invalid
        or (not pending_thresholds_invalid and pending_thresholds > 0)
        or _has_pending_validation_threshold_marker(matrix)
    )
    if est_i12_structural_violation:
        rejected_structural = True
        reasons.append("ERR_EST_I12_UNAPPROVED_THRESHOLD")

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
    missing_evidence = sorted(
        (ev.value for ev in (_ALL_EVIDENCE_CLASSES - covered_evidence)),
    )
    if missing_evidence:
        reasons.append("MISSING_EVIDENCE_CLASSES")
    pred_x = ext_flag and len(missing_evidence) == 0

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
    "compute_est001_jcs_digest",
    "evaluate_establishment",
    "validate_est001_schema",
]

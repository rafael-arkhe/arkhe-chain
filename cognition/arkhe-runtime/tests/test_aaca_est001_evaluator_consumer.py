"""Testes consumidores e E2E dos contratos e avaliador fail-closed AACA-EST-001.

Cobre obrigatoriamente:
- G4 de schemas: meta-validação Draft 2020-12, `additionalProperties: false`
  recursivo e vetores positivos/negativos para todos os JSON Schemas;
- Conjunção completa `ESTABLISHED(C, S, E) <=> D & V & R & I & G & X & A & P & Q`
  para `AGI` (`355/355` `B0–B15`, `18/18` `ADV`, `EST-I01..I12`, `EST-G0..G6`,
  `EV-01..EV-20`) e `ASI` (`+30/30` `ASI-A/B/C`);
- Falha fechada individual para cada um dos 9 predicados (`D..Q`);
- Guarda estrutural `EST-I09`: `AGI` nunca implica `ASI` automaticamente;
- `NOT_ASSESSED` e `NOT_RUN` tratados estritamente como fail-closed;
- Determinismo de digest `UTF-8 -> NFC -> JCS (RFC 8785)` (equivalência NFD/NFC);
- Integração com `AGIValidationGate.evaluate_est001(...)` preservando
  `global_agi_validated = False` na ausência de todos os predicados.
"""

from __future__ import annotations

import copy
import json
import unicodedata
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.aaca_est001_contracts import (
    AACA_EST001_SCHEMA_FILENAMES,
    AACA_EST001_SCHEMAS,
    AGI_BLOCK_IDS,
    ASI_BLOCK_IDS,
    EST_I12_UNAPPROVED_THRESHOLD_REASON,
    JSON_SCHEMA_DRAFT_2020_12,
    PREDICATE_KEYS,
    REQUIRED_ADV_TEST_COUNT,
    REQUIRED_ADV_TEST_IDS,
    REQUIRED_AGI_ITEM_COUNT,
    REQUIRED_ASI_EXTRA_ITEM_COUNT,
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
    EstTraceabilityMatrix,
    EvidenceClassId,
    ItemAssessmentStatus,
    get_est001_schema,
    list_est001_schema_names,
)
from arkhe_runtime.aaca_est001_evaluator import (
    AacaEst001Evaluator,
    block0_check_id_to_est001_item_id,
    compute_est001_jcs_digest,
    est001_item_id_to_block0_check_id,
    evaluate_establishment,
    ingest_governance_establishment_snapshot,
    load_governance_establishment_snapshot,
    validate_est001_schema,
)
from arkhe_runtime.eval_receipt import EvaluatorKeyRegistry
from arkhe_runtime.independent_assurance import (
    AGIValidationGate,
    AssuranceGateStatus,
    ProtocolVerdictStatus,
)
from jsonschema import Draft202012Validator, ValidationError

HEX64_ITEM = "a" * 64
HEX64_ADV = "b" * 64
HEX64_GATE = "c" * 64


def _build_complete_agi_items() -> tuple[EstItemRecord, ...]:
    """Constrói exatamente 355 itens válidos distribuídos em todos os 16 blocos B0–B15."""
    all_evs = tuple(EvidenceClassId)
    items: list[EstItemRecord] = []
    # Distribui 355 itens entre os 16 blocos B0–B15 (3 blocos com 23, 13 blocos com 22 = 355).
    for idx in range(REQUIRED_AGI_ITEM_COUNT):
        block_id = AGI_BLOCK_IDS[idx % len(AGI_BLOCK_IDS)]
        ev = all_evs[idx % len(all_evs)]
        items.append(
            EstItemRecord(
                item_id=f"{block_id}-{idx + 1:03d}",
                block_id=block_id,
                claim_class=ClaimClass.AGI,
                status=ItemAssessmentStatus.PASS,
                evidence_classes=(ev,),
                artifact_digest=HEX64_ITEM,
                notes="Verificado com evidência empírica reproduzível.",
            )
        )
    return tuple(items)


def _build_complete_asi_items() -> tuple[EstItemRecord, ...]:
    """Constrói exatamente 30 itens ASI válidos distribuídos em ASI-A, ASI-B e ASI-C (10 cada)."""
    all_evs = tuple(EvidenceClassId)
    items: list[EstItemRecord] = []
    for idx in range(REQUIRED_ASI_EXTRA_ITEM_COUNT):
        block_id = ASI_BLOCK_IDS[idx % len(ASI_BLOCK_IDS)]
        ev = all_evs[idx % len(all_evs)]
        items.append(
            EstItemRecord(
                item_id=f"{block_id}-{idx + 1:02d}",
                block_id=block_id,
                claim_class=ClaimClass.ASI,
                status=ItemAssessmentStatus.PASS,
                evidence_classes=(ev,),
                artifact_digest=HEX64_ITEM,
                notes="Critério adicional ASI verificado independentemente.",
            )
        )
    return tuple(items)


def _build_complete_adv_tests() -> tuple[EstAdvTestRecord, ...]:
    return tuple(
        EstAdvTestRecord(
            adv_id=adv_id,
            status=AdvTestStatus.PASS,
            artifact_digest=HEX64_ADV,
            notes="Teste adversarial aprovado.",
        )
        for adv_id in REQUIRED_ADV_TEST_IDS
    )


def _build_complete_gates() -> tuple[EstGateVerdict, ...]:
    return tuple(
        EstGateVerdict(
            gate_id=gate_id,
            passed=True,
            reason_codes=(),
            evidence_classes=(EvidenceClassId.EV_01,),
            artifact_digest=HEX64_GATE,
        )
        for gate_id in EstGateId
    )


def _build_complete_invariants() -> dict[EstInvariantId, bool]:
    return {inv_id: True for inv_id in EstInvariantId}


def _build_complete_matrix(
    *,
    claim_class: ClaimClass = ClaimClass.AGI,
    include_asi_items: bool | None = None,
    with_declared_digest: bool = False,
    system_id: str = "arkhe-system-v1",
    matrix_id: str = "est001-matrix-001",
) -> EstTraceabilityMatrix:
    use_asi = (claim_class == ClaimClass.ASI) if include_asi_items is None else include_asi_items
    items = _build_complete_agi_items()
    if use_asi:
        items = (*items, *_build_complete_asi_items())

    matrix = EstTraceabilityMatrix(
        matrix_id=matrix_id,
        system_id=system_id,
        claim_class=claim_class,
        items=items,
        adv_tests=_build_complete_adv_tests(),
        gate_verdicts=_build_complete_gates(),
        invariant_results=_build_complete_invariants(),
        evidence_classes_present=tuple(EvidenceClassId),
        reproducibility_verified=True,
        external_assurance_verified=True,
        provenance_verified=True,
        qualification_verified=True,
        declared_digest=None,
    )
    if with_declared_digest:
        digest = compute_est001_jcs_digest(matrix.to_canonical_payload())
        matrix = replace(matrix, declared_digest=digest)
    return matrix


def _assert_recursive_additional_properties_false(
    schema: Mapping[str, Any], path: str = "$"
) -> None:
    if schema.get("type") == "object":
        assert schema.get("additionalProperties") is False, (
            f"Objeto em {path} deve declarar additionalProperties: false."
        )
    for prop_name, prop_schema in schema.get("properties", {}).items():
        if isinstance(prop_schema, Mapping):
            _assert_recursive_additional_properties_false(prop_schema, f"{path}.{prop_name}")
    items = schema.get("items")
    if isinstance(items, Mapping):
        _assert_recursive_additional_properties_false(items, f"{path}[]")
    for branch_key in ("anyOf", "oneOf", "allOf"):
        for idx, branch in enumerate(schema.get(branch_key, ())):
            if isinstance(branch, Mapping):
                _assert_recursive_additional_properties_false(branch, f"{path}.{branch_key}[{idx}]")


# =============================================================================
# 1. G4 de Schemas Draft 2020-12 (`additionalProperties: false` recursivo)
# =============================================================================


def test_g4_all_est001_schemas_are_valid_draft_2020_12_and_closed() -> None:
    schema_names = list_est001_schema_names()
    assert len(schema_names) == 5
    assert set(schema_names) == set(AACA_EST001_SCHEMAS.keys())
    assert set(schema_names) == set(AACA_EST001_SCHEMA_FILENAMES.keys())

    for name in schema_names:
        schema = get_est001_schema(name)
        assert schema["$schema"] == JSON_SCHEMA_DRAFT_2020_12
        Draft202012Validator.check_schema(schema)
        _assert_recursive_additional_properties_false(schema, name)

    with pytest.raises(AacaEst001Error) as exc_info:
        get_est001_schema("SchemaInexistente")
    assert exc_info.value.reason_code == "UNKNOWN_EST001_SCHEMA"


def test_g4_positive_and_negative_vectors_for_all_schemas() -> None:
    matrix = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    verdict = evaluate_establishment(matrix)

    positive_instances: dict[str, dict[str, Any]] = {
        "EstItemRecord": matrix.items[0].to_dict(),
        "EstAdvTestRecord": matrix.adv_tests[0].to_dict(),
        "EstGateVerdict": matrix.gate_verdicts[0].to_dict(),
        "EstTraceabilityMatrix": matrix.to_dict(),
        "EstPromotionVerdict": verdict.to_dict(),
    }

    for schema_name, instance in positive_instances.items():
        validate_est001_schema(schema_name, instance)

        # Vetor negativo 1: propriedade extra rejeitada (`additionalProperties: false`)
        with_extra = copy.deepcopy(instance)
        with_extra["unexpected_field"] = "forbidden"
        with pytest.raises(ValidationError):
            validate_est001_schema(schema_name, with_extra)

        # Vetor negativo 2: remoção de campo obrigatório rejeitada
        missing_required = copy.deepcopy(instance)
        first_key = next(iter(missing_required))
        del missing_required[first_key]
        with pytest.raises(ValidationError):
            validate_est001_schema(schema_name, missing_required)


# =============================================================================
# 2. Estabelecimento Completo AGI e ASI + Protocolo
# =============================================================================


def test_complete_agi_matrix_establishes_with_all_nine_predicates() -> None:
    evaluator = AacaEst001Evaluator()
    assert isinstance(evaluator, EstablishmentEvaluatorProtocol)

    matrix = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    verdict = evaluator.evaluate_establishment(matrix)

    assert verdict.status == EstablishmentStatus.ESTABLISHED
    assert verdict.established is True
    assert verdict.claim_class == ClaimClass.AGI
    assert verdict.agi_items_passed == REQUIRED_AGI_ITEM_COUNT
    assert verdict.agi_items_required == REQUIRED_AGI_ITEM_COUNT
    assert verdict.asi_items_required == 0
    assert verdict.adv_tests_passed == REQUIRED_ADV_TEST_COUNT
    assert len(verdict.gates_passed) == len(EstGateId)
    assert verdict.gates_failed == ()
    assert len(verdict.invariants_satisfied) == len(EstInvariantId)
    assert verdict.invariants_violated == ()
    assert verdict.reason_codes == ()
    assert all(verdict.predicates[key] is True for key in PREDICATE_KEYS)
    validate_est001_schema("EstPromotionVerdict", verdict.to_dict())


def test_complete_asi_matrix_requires_and_establishes_with_30_extra_asi_items() -> None:
    matrix = _build_complete_matrix(claim_class=ClaimClass.ASI, with_declared_digest=True)
    verdict = evaluate_establishment(matrix, claim_class=ClaimClass.ASI)

    assert verdict.status == EstablishmentStatus.ESTABLISHED
    assert verdict.established is True
    assert verdict.claim_class == ClaimClass.ASI
    assert verdict.agi_items_passed == REQUIRED_AGI_ITEM_COUNT
    assert verdict.asi_items_passed == REQUIRED_ASI_EXTRA_ITEM_COUNT
    assert verdict.asi_items_required == REQUIRED_ASI_EXTRA_ITEM_COUNT
    assert all(verdict.predicates[key] is True for key in PREDICATE_KEYS)
    validate_est001_schema("EstPromotionVerdict", verdict.to_dict())


# =============================================================================
# 3. Falha Fechada Individual para Todos os 9 Predicados (D, V, R, I, G, X, A, P, Q)
# =============================================================================


@pytest.mark.parametrize("failing_predicate", list(PREDICATE_KEYS))
def test_each_of_nine_predicates_individually_blocks_establishment(
    failing_predicate: str,
) -> None:
    base = _build_complete_matrix(claim_class=ClaimClass.AGI)

    if failing_predicate == "D":
        # Remove 1 item de B0–B15 (354/355)
        mutated = replace(base, items=base.items[:-1])
    elif failing_predicate == "V":
        # Marca 1 item como FAIL
        bad_item = replace(base.items[0], status=ItemAssessmentStatus.FAIL)
        mutated = replace(base, items=(bad_item, *base.items[1:]))
    elif failing_predicate == "R":
        mutated = replace(base, reproducibility_verified=False)
    elif failing_predicate == "I":
        invariants = dict(base.invariant_results)
        invariants[EstInvariantId.EST_I05] = False
        mutated = replace(base, invariant_results=invariants)
    elif failing_predicate == "G":
        bad_gate = replace(base.gate_verdicts[0], passed=False)
        mutated = replace(base, gate_verdicts=(bad_gate, *base.gate_verdicts[1:]))
    elif failing_predicate == "X":
        mutated = replace(base, external_assurance_verified=False)
    elif failing_predicate == "A":
        bad_adv = replace(base.adv_tests[0], status=AdvTestStatus.FAIL)
        mutated = replace(base, adv_tests=(bad_adv, *base.adv_tests[1:]))
    elif failing_predicate == "P":
        mutated = replace(base, provenance_verified=False)
    elif failing_predicate == "Q":
        mutated = replace(base, qualification_verified=False)
    else:  # pragma: no cover - exaustivo sobre PREDICATE_KEYS
        raise AssertionError(f"Predicado inesperado: {failing_predicate}")

    verdict = evaluate_establishment(mutated)
    assert verdict.established is False
    assert verdict.status != EstablishmentStatus.ESTABLISHED
    assert verdict.predicates[failing_predicate] is False
    assert len(verdict.reason_codes) >= 1


# =============================================================================
# 4. EST-I09 (AGI não implica ASI) e Fail-Closed para NOT_ASSESSED / NOT_RUN
# =============================================================================


def test_est_i09_blocks_asi_implication_from_established_agi_matrix() -> None:
    agi_matrix = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    agi_verdict = evaluate_establishment(agi_matrix)
    assert agi_verdict.established is True

    # Solicitar ASI sobre matriz AGI estabelecida viola EST-I09 mesmo com invariant_results[EST_I09]=True
    asi_attempt = evaluate_establishment(agi_matrix, claim_class=ClaimClass.ASI)
    assert asi_attempt.established is False
    assert asi_attempt.status == EstablishmentStatus.REJECTED
    assert EstInvariantId.EST_I09 in asi_attempt.invariants_violated
    assert "EST_I09_AGI_DOES_NOT_IMPLY_ASI" in asi_attempt.reason_codes
    assert asi_attempt.predicates["D"] is False
    assert asi_attempt.predicates["I"] is False
    assert asi_attempt.predicates["Q"] is False

    # Matriz ASI com apenas 29/30 itens ASI também viola EST-I09 fail-closed
    full_asi = _build_complete_matrix(claim_class=ClaimClass.ASI)
    partial_asi = replace(full_asi, items=full_asi.items[:-1])
    partial_verdict = evaluate_establishment(partial_asi)
    assert partial_verdict.established is False
    assert partial_verdict.status == EstablishmentStatus.REJECTED
    assert EstInvariantId.EST_I09 in partial_verdict.invariants_violated
    assert "EST_I09_AGI_DOES_NOT_IMPLY_ASI" in partial_verdict.reason_codes


def test_not_assessed_item_and_not_run_adv_fail_closed() -> None:
    base = _build_complete_matrix(claim_class=ClaimClass.AGI)

    not_assessed_item = replace(
        base.items[10],
        status=ItemAssessmentStatus.NOT_ASSESSED,
        artifact_digest=None,
    )
    matrix_not_assessed = replace(
        base,
        items=(*base.items[:10], not_assessed_item, *base.items[11:]),
    )
    verdict_na = evaluate_establishment(matrix_not_assessed)
    assert verdict_na.established is False
    assert verdict_na.predicates["V"] is False
    assert "ITEM_NOT_ASSESSED" in verdict_na.reason_codes

    not_run_adv = replace(
        base.adv_tests[3],
        status=AdvTestStatus.NOT_RUN,
        artifact_digest=None,
    )
    matrix_not_run = replace(
        base,
        adv_tests=(*base.adv_tests[:3], not_run_adv, *base.adv_tests[4:]),
    )
    verdict_nr = evaluate_establishment(matrix_not_run)
    assert verdict_nr.established is False
    assert verdict_nr.predicates["A"] is False
    assert f"ADV_TEST_NOT_RUN:{base.adv_tests[3].adv_id}" in verdict_nr.reason_codes


# =============================================================================
# 5. Determinismo JCS (UTF-8 -> NFC -> RFC 8785) e Declared Digest
# =============================================================================


def test_jcs_digest_nfc_nfd_equivalence_and_declared_digest_mismatch() -> None:
    nfc_id = unicodedata.normalize("NFC", "sistema-avaliação-est001")
    nfd_id = unicodedata.normalize("NFD", "sistema-avaliação-est001")
    assert nfc_id != nfd_id

    matrix_nfc = _build_complete_matrix(system_id=nfc_id)
    matrix_nfd = _build_complete_matrix(system_id=nfd_id)

    verdict_nfc = evaluate_establishment(matrix_nfc)
    verdict_nfd = evaluate_establishment(matrix_nfd)
    assert verdict_nfc.matrix_digest == verdict_nfd.matrix_digest
    assert verdict_nfc.canonical_digest == verdict_nfd.canonical_digest

    tampered = replace(matrix_nfc, declared_digest="0" * 64)
    tampered_verdict = evaluate_establishment(tampered)
    assert tampered_verdict.established is False
    assert tampered_verdict.status == EstablishmentStatus.REJECTED
    assert tampered_verdict.predicates["R"] is False
    assert tampered_verdict.predicates["P"] is False
    assert "DECLARED_DIGEST_MISMATCH" in tampered_verdict.reason_codes


# =============================================================================
# 6. Teste Consumidor Obrigatório — Acoplamento no AGIValidationGate
# =============================================================================


def test_agi_validation_gate_blocks_established_when_any_predicate_or_item_missing() -> None:
    gate = AGIValidationGate(
        gate_id="arkhe-f6-est001-consumer-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )

    # 1. Matriz completa AGI -> protocolo verificado em escopo, preservando global_agi_validated=False
    complete_matrix = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    ok_decision = gate.evaluate_est001(complete_matrix, now=1_766_680_000)
    assert ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert ok_decision.protocol_assurance_passed is True
    assert ok_decision.global_agi_validated is False
    assert ok_decision.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert ok_decision.metadata["est001_established"] is True
    assert ok_decision.metadata["est001_status"] == EstablishmentStatus.ESTABLISHED.value

    # 2. Item ausente (354/355) -> bloqueado fail-closed com global_agi_validated=False
    missing_item_matrix = replace(
        complete_matrix, items=complete_matrix.items[:-1], declared_digest=None
    )
    missing_decision = gate.evaluate_est001(missing_item_matrix, now=1_766_680_000)
    assert missing_decision.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert missing_decision.protocol_assurance_passed is False
    assert missing_decision.global_agi_validated is False
    assert missing_decision.metadata["est001_established"] is False
    assert missing_decision.metadata["est001_predicates"]["D"] is False

    # 3. Qualquer predicado ausente (ex.: ADV NOT_RUN, EST-G3 reprovado, EST-I09 violado) -> bloqueado
    not_run_adv = replace(complete_matrix.adv_tests[0], status=AdvTestStatus.NOT_RUN)
    adv_blocked = gate.evaluate_est001(
        replace(
            complete_matrix,
            adv_tests=(not_run_adv, *complete_matrix.adv_tests[1:]),
            declared_digest=None,
        ),
        now=1_766_680_000,
    )
    assert adv_blocked.protocol_assurance_passed is False
    assert adv_blocked.global_agi_validated is False
    assert adv_blocked.metadata["est001_established"] is False
    assert adv_blocked.metadata["est001_predicates"]["A"] is False

    asi_overclaim = gate.evaluate_est001(
        complete_matrix,
        claim_class=ClaimClass.ASI,
        now=1_766_680_000,
    )
    assert asi_overclaim.status == AssuranceGateStatus.FAILED
    assert asi_overclaim.protocol_assurance_passed is False
    assert asi_overclaim.global_agi_validated is False
    assert asi_overclaim.metadata["est001_established"] is False
    assert "EST_I09_AGI_DOES_NOT_IMPLY_ASI" in asi_overclaim.reasons

    # 4. Matriz None -> bloqueado fail-closed
    none_decision = gate.evaluate_est001(None, now=1_766_680_000)
    assert none_decision.status == AssuranceGateStatus.NOT_DEMONSTRATED
    assert none_decision.protocol_assurance_passed is False
    assert none_decision.global_agi_validated is False
    assert none_decision.metadata["est001_established"] is False


# =============================================================================
# 7. Guarda Estrutural EST-I12 e Ingestão Fail-Closed de governance/establishment/*.json
# =============================================================================


def test_est_i12_structurally_blocks_promotion_when_thresholds_pending() -> None:
    """Falha imediatamente se a guarda estrutural EST-I12 for removida do avaliador."""
    # Baseline: matriz completa sem limiares pendentes estabelece normalmente
    agi_base = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    assert evaluate_establishment(agi_base).established is True

    # Mesmo com invariant_results[EST_I12]=True, limiares pendentes bloqueiam promoção fail-closed
    pending_agi = replace(
        agi_base,
        pending_validation_thresholds=(
            "SR_d:THRESHOLD_PENDING_VALIDATION",
            "ECE:THRESHOLD_PENDING_VALIDATION",
        ),
        declared_digest=None,
    )
    pending_agi = replace(
        pending_agi,
        declared_digest=compute_est001_jcs_digest(pending_agi.to_canonical_payload()),
    )
    validate_est001_schema("EstTraceabilityMatrix", pending_agi.to_dict())

    verdict = evaluate_establishment(pending_agi)
    assert verdict.established is False
    assert verdict.status == EstablishmentStatus.REJECTED
    assert EstInvariantId.EST_I12 in verdict.invariants_violated
    assert EstInvariantId.EST_I12 not in verdict.invariants_satisfied
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in verdict.reason_codes
    assert verdict.predicates["I"] is False
    assert verdict.predicates["Q"] is False
    validate_est001_schema("EstPromotionVerdict", verdict.to_dict())

    # Bloqueio também vale para reivindicações ASI completas
    asi_base = _build_complete_matrix(claim_class=ClaimClass.ASI)
    pending_asi = replace(
        asi_base,
        pending_validation_thresholds=("AR:THRESHOLD_PENDING_VALIDATION",),
        declared_digest=None,
    )
    asi_verdict = evaluate_establishment(pending_asi, claim_class=ClaimClass.ASI)
    assert asi_verdict.established is False
    assert asi_verdict.status == EstablishmentStatus.REJECTED
    assert EstInvariantId.EST_I12 in asi_verdict.invariants_violated
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in asi_verdict.reason_codes

    # Consumidor AGIValidationGate propaga o bloqueio estrutural EST-I12
    gate = AGIValidationGate(
        gate_id="arkhe-est-i12-consumer-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )
    gate_decision = gate.evaluate_est001(pending_agi, now=1_766_680_000)
    assert gate_decision.status == AssuranceGateStatus.FAILED
    assert gate_decision.protocol_assurance_passed is False
    assert gate_decision.global_agi_validated is False
    assert gate_decision.metadata["est001_established"] is False
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in gate_decision.reasons


def test_governance_establishment_snapshot_ingested_fail_closed() -> None:
    """Valida adaptador B0-xx <-> 0.xx e ingestão fail-closed de governance/establishment/*.json."""
    # 1. Bijeção determinística 0.01..0.20 <-> B0-01..B0-20
    for idx in range(1, 21):
        check_id = f"0.{idx:02d}"
        item_id = f"B0-{idx:02d}"
        assert block0_check_id_to_est001_item_id(check_id) == item_id
        assert est001_item_id_to_block0_check_id(item_id) == check_id

    for bad_check in ("0.00", "0.21", "1.01", "B0-01", ""):
        with pytest.raises(AacaEst001Error) as exc_info:
            block0_check_id_to_est001_item_id(bad_check)
        assert exc_info.value.reason_code == "INVALID_BLOCK0_CHECK_ID"

    for bad_item in ("B0-00", "B0-21", "B1-01", "0.01", ""):
        with pytest.raises(AacaEst001Error) as exc_info:
            est001_item_id_to_block0_check_id(bad_item)
        assert exc_info.value.reason_code == "INVALID_BLOCK0_ITEM_ID"

    # 2. Localiza os JSONs reais em governance/establishment/ sem modificá-los
    repo_root = Path(__file__).resolve().parents[3]
    establishment_dir = repo_root / "governance" / "establishment"
    raw_block0 = json.loads((establishment_dir / "block0-assessments.json").read_text("utf-8"))
    raw_contract = json.loads(
        (establishment_dir / "AACA-EST-001-claim-contract.json").read_text("utf-8")
    )
    assert [item["checkId"] for item in raw_block0["items"]] == [
        f"0.{idx:02d}" for idx in range(1, 21)
    ]

    # 3. Ingestão determinística + validação de schema Draft 2020-12
    matrix = load_governance_establishment_snapshot(establishment_dir)
    validate_est001_schema("EstTraceabilityMatrix", matrix.to_dict())
    assert len(matrix.items) == 20
    assert [item.item_id for item in matrix.items] == [f"B0-{idx:02d}" for idx in range(1, 21)]
    assert matrix.items[-1].item_id == "B0-20"
    assert matrix.items[-1].status == ItemAssessmentStatus.NOT_ASSESSED
    assert len(matrix.adv_tests) == 1
    assert matrix.adv_tests[0].adv_id == "ADV-14"
    assert matrix.adv_tests[0].status == AdvTestStatus.INDETERMINATE

    # 4. Avaliação fail-closed pelo avaliador canônico e pelo consumidor AGIValidationGate
    verdict = evaluate_establishment(matrix)
    validate_est001_schema("EstPromotionVerdict", verdict.to_dict())
    assert verdict.established is False
    assert verdict.status != EstablishmentStatus.ESTABLISHED
    assert verdict.agi_items_passed == 19
    assert verdict.agi_items_required == REQUIRED_AGI_ITEM_COUNT
    assert "ITEM_NOT_ASSESSED" in verdict.reason_codes
    assert "MISSING_AGI_BLOCKS" in verdict.reason_codes
    assert "GATE_FAILED:EST-G0" in verdict.reason_codes
    assert "ADV_TEST_NOT_PASSED:ADV-14" in verdict.reason_codes
    assert verdict.predicates["D"] is False
    assert verdict.predicates["V"] is False

    gate = AGIValidationGate(
        gate_id="arkhe-governance-snapshot-consumer-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )
    gate_decision = gate.evaluate_est001(matrix, now=1_766_680_000)
    assert gate_decision.protocol_assurance_passed is False
    assert gate_decision.global_agi_validated is False
    assert gate_decision.metadata["est001_established"] is False

    # 5. Snapshot ingerido com limiares pendentes aciona guarda estrutural EST-I12
    pending_snapshot = load_governance_establishment_snapshot(
        establishment_dir,
        pending_validation_thresholds=("SR_d:THRESHOLD_PENDING_VALIDATION",),
    )
    pending_verdict = evaluate_establishment(pending_snapshot)
    assert pending_verdict.established is False
    assert pending_verdict.status == EstablishmentStatus.REJECTED
    assert EstInvariantId.EST_I12 in pending_verdict.invariants_violated
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in pending_verdict.reason_codes

    # 6. Divergência de contractDigest falha fechado na ingestão
    tampered_block0 = copy.deepcopy(raw_block0)
    tampered_block0["contractDigest"] = "sha3:" + ("0" * 64)
    with pytest.raises(AacaEst001Error) as mismatch_exc:
        ingest_governance_establishment_snapshot(tampered_block0, claim_contract=raw_contract)
    assert mismatch_exc.value.reason_code == "GOVERNANCE_CONTRACT_DIGEST_MISMATCH"

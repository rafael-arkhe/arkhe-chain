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

import ast
import copy
import hashlib
import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.aaca_est001_adversarial_contracts import (
    ADV_CATALOG,
    EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH,
    EV14_REASON_SEED_MISMATCH,
    EV14_REASON_SOURCE_SUITE_MISMATCH,
    AdvTestId,
)
from arkhe_runtime.aaca_est001_contracts import (
    AACA_EST001_SCHEMA_FILENAMES,
    AACA_EST001_SCHEMAS,
    AGI_BLOCK_ITEM_COUNTS,
    ASI_BLOCK_ITEM_COUNTS,
    BLOCK_ITEM_COUNT_MISMATCH_REASON,
    EST_I12_UNAPPROVED_THRESHOLD_REASON,
    INVALID_GOVERNANCE_SNAPSHOT_JSON_REASON,
    ITEM_ID_BLOCK_MISMATCH_REASON,
    ITEM_ID_PATTERN,
    JSON_SCHEMA_DRAFT_2020_12,
    MISSING_REQUIRED_ITEM_IDS_REASON,
    NULL_SHA256_DIGEST_REASON,
    NULL_SHA256_HEX,
    PREDICATE_KEYS,
    REQUIRED_ADV_TEST_COUNT,
    REQUIRED_ADV_TEST_IDS,
    REQUIRED_AGI_ITEM_COUNT,
    REQUIRED_ASI_EXTRA_ITEM_COUNT,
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
from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.independent_assurance import (
    AGIValidationGate,
    AssuranceGateStatus,
    ProtocolVerdictStatus,
)
from jsonschema import Draft202012Validator, ValidationError

HEX64_ITEM = "a" * 64
HEX64_GATE = "c" * 64


def _adv_evidence_hash(adv_id: str) -> str:
    """Gera digest SHA-256 canônico distinto por sonda `ADV-xx` para fixtures `EST-001`."""
    return sha256_jcs_canonical({"adv_id": adv_id, "fixture": "aaca_est001_consumer"})


def _build_complete_agi_items() -> tuple[EstItemRecord, ...]:
    """Constrói exatamente os 355 itens canônicos B0-01..B15-20 com cardinalidade exata por bloco."""
    all_evs = tuple(EvidenceClassId)
    items: list[EstItemRecord] = []
    ev_cursor = 0
    for block_id, count in AGI_BLOCK_ITEM_COUNTS.items():
        for item_idx in range(1, count + 1):
            ev = all_evs[ev_cursor % len(all_evs)]
            ev_cursor += 1
            items.append(
                EstItemRecord(
                    item_id=f"{block_id}-{item_idx:02d}",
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
    """Constrói exatamente os 30 itens canônicos ASI-A-01..ASI-C-10 (10 por sub-bloco)."""
    all_evs = tuple(EvidenceClassId)
    items: list[EstItemRecord] = []
    ev_cursor = 0
    for block_id, count in ASI_BLOCK_ITEM_COUNTS.items():
        for item_idx in range(1, count + 1):
            ev = all_evs[ev_cursor % len(all_evs)]
            ev_cursor += 1
            items.append(
                EstItemRecord(
                    item_id=f"{block_id}-{item_idx:02d}",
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
            artifact_digest=_adv_evidence_hash(adv_id),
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

    # Vetor negativo 3 (EST_ITEM_RECORD_SCHEMA): item_id fora do catálogo fechado (`B0-999`) e SHA-256 nulo (`"0" * 64`)
    non_canonical_item = copy.deepcopy(positive_instances["EstItemRecord"])
    non_canonical_item["item_id"] = "B0-999"
    with pytest.raises(ValidationError):
        validate_est001_schema("EstItemRecord", non_canonical_item)

    null_digest_item = copy.deepcopy(positive_instances["EstItemRecord"])
    null_digest_item["artifact_digest"] = NULL_SHA256_HEX
    with pytest.raises(ValidationError):
        validate_est001_schema("EstItemRecord", null_digest_item)

    # Vetor negativo 4: SHA-256 nulo rejeitado em todos os demais schemas com campo digest
    null_digest_adv = copy.deepcopy(positive_instances["EstAdvTestRecord"])
    null_digest_adv["artifact_digest"] = NULL_SHA256_HEX
    with pytest.raises(ValidationError):
        validate_est001_schema("EstAdvTestRecord", null_digest_adv)

    null_digest_gate = copy.deepcopy(positive_instances["EstGateVerdict"])
    null_digest_gate["artifact_digest"] = NULL_SHA256_HEX
    with pytest.raises(ValidationError):
        validate_est001_schema("EstGateVerdict", null_digest_gate)

    null_digest_matrix = copy.deepcopy(positive_instances["EstTraceabilityMatrix"])
    null_digest_matrix["declared_digest"] = NULL_SHA256_HEX
    with pytest.raises(ValidationError):
        validate_est001_schema("EstTraceabilityMatrix", null_digest_matrix)

    null_digest_verdict = copy.deepcopy(positive_instances["EstPromotionVerdict"])
    null_digest_verdict["canonical_digest"] = NULL_SHA256_HEX
    with pytest.raises(ValidationError):
        validate_est001_schema("EstPromotionVerdict", null_digest_verdict)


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

    tampered = replace(matrix_nfc, declared_digest="f" * 64)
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
    from arkhe_runtime.aaca_calibration_conformal import EceBinningSpec
    from arkhe_runtime.aaca_est001_adversarial_contracts import (
        REQUIRED_ADV_TEST_IDS as EV14_REQUIRED_ADV_IDS,
    )
    from arkhe_runtime.aaca_est001_adversarial_contracts import (
        AdvProbeResult,
        AdvVerdict,
        build_ev14_adversarial_receipt,
    )
    from arkhe_runtime.aaca_est001_metrics import aggregate_est001_metrics
    from arkhe_runtime.aaca_est001_metrics_contracts import (
        ALL_EVIDENCE_CLASS_IDS,
        AutonomyOutcomeRecord,
        DomainOutcomeRecord,
        EnergyEfficiencyRecord,
        Est001EvidenceManifest,
        EvidenceArtifactRef,
        GeneralizationOodRecord,
        LongitudinalRetentionRecord,
        ThresholdStatus,
    )
    from arkhe_runtime.agi_eval_protocol import TransferMetric
    from arkhe_runtime.independent_assurance import (
        EV14_MATRIX_ADV_DIGEST_MISMATCH,
        MISSING_EST001_EV14_RECEIPT,
    )

    gate = AGIValidationGate(
        gate_id="arkhe-f6-est001-consumer-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )

    complete_matrix = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)

    valid_ev14_receipt = build_ev14_adversarial_receipt(
        run_id="ev14-consumer-est001-run-001",
        seed=20260401,
        results=tuple(
            AdvProbeResult(
                adv_id=adv_id,
                source_suite=ADV_CATALOG[adv_id].source_suite,
                seed=20260401,
                verdict=AdvVerdict.PASS,
                evidence_hash=_adv_evidence_hash(adv_id.value),
                failure_mode=None,
            )
            for adv_id in EV14_REQUIRED_ADV_IDS
        ),
    )
    validated_snapshot = aggregate_est001_metrics(
        domain_outcomes=(DomainOutcomeRecord(domain="d01", successes=9, total=10),),
        autonomy_outcomes=tuple(
            AutonomyOutcomeRecord(completed_without_human_intervention=True, critical_violations=0)
            for _ in range(10)
        ),
        transfer_metric=TransferMetric(
            in_distribution_score=0.90,
            ood_score=0.81,
            transfer_gap=0.09,
            transfer_ratio=0.90,
        ),
        transfer_sample_count=10,
        retention_records=tuple(
            LongitudinalRetentionRecord(score_pre=0.80, score_post=0.76) for _ in range(5)
        ),
        generalization_ood=GeneralizationOodRecord(sr_id=0.90, sr_ood=0.81, sample_count=10),
        energy_efficiency=EnergyEfficiencyRecord(
            weighted_sr=0.85,
            e_measured=1.5,
            e_ref=1.0,
            sample_count=10,
        ),
        calibration_confidences=(0.80,) * 10,
        calibration_outcomes=(True,) * 8 + (False,) * 2,
        calibration_ece_spec=EceBinningSpec(num_bins=10, max_ece=0.10, min_samples=5),
        threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
        preregistered_validation_id="prereg-est001-consumer-gate-001",
    )
    full_manifest = Est001EvidenceManifest(
        manifest_id="est001-consumer-manifest-full",
        artifacts=tuple(
            EvidenceArtifactRef(
                evidence_class=ev_cls,
                uri=f"s3://arkhe-est001/{ev_cls.value.lower()}.json",
                sha256_digest=(
                    valid_ev14_receipt.sha256_digest
                    if ev_cls is EvidenceClassId.EV_14
                    else validated_snapshot.calibration_audit_digest
                    if ev_cls is EvidenceClassId.EV_05
                    and validated_snapshot.calibration_audit_digest is not None
                    else hashlib.sha256(ev_cls.value.encode("utf-8")).hexdigest()
                ),
                independent_verifier_id=f"verifier-{ev_cls.value.lower()}",
            )
            for ev_cls in ALL_EVIDENCE_CLASS_IDS
        ),
    )

    # 1a. Matriz completa SEM ev14_receipt / metrics_snapshot / evidence_manifest -> bloqueada fail-closed
    missing_artifacts = gate.evaluate_est001(complete_matrix, now=1_766_680_000)
    assert missing_artifacts.status == AssuranceGateStatus.FAILED
    assert missing_artifacts.protocol_assurance_passed is False
    assert missing_artifacts.global_agi_validated is False
    assert missing_artifacts.metadata["est001_established"] is False
    assert MISSING_EST001_EV14_RECEIPT in missing_artifacts.reasons
    assert "missing_est001_metrics_snapshot" in missing_artifacts.reasons
    assert "missing_est001_evidence_manifest" in missing_artifacts.reasons

    # 1b. Matriz completa + ev14_receipt + metrics_snapshot + evidence_manifest -> protocolo verificado em escopo
    ok_decision = gate.evaluate_est001(
        complete_matrix,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert ok_decision.protocol_assurance_passed is True
    assert ok_decision.global_agi_validated is False
    assert ok_decision.global_agi_status == ProtocolVerdictStatus.NOT_DEMONSTRATED
    assert ok_decision.metadata["est001_established"] is True
    assert ok_decision.metadata["est001_ev14_verified"] is True
    assert ok_decision.metadata["est001_metrics_readiness_eligible"] is True
    assert ok_decision.metadata["est001_status"] == EstablishmentStatus.ESTABLISHED.value

    # 1c. Divergência de digest entre ev14_receipt e matrix.adv_tests -> bloqueio fail-closed
    divergent_ev14 = build_ev14_adversarial_receipt(
        run_id="ev14-consumer-est001-divergent",
        seed=20260401,
        results=tuple(
            AdvProbeResult(
                adv_id=adv_id,
                source_suite=ADV_CATALOG[adv_id].source_suite,
                seed=20260401,
                verdict=AdvVerdict.PASS,
                evidence_hash=(
                    sha256_jcs_canonical({"adv_id": adv_id.value, "fixture": "divergent"})
                    if adv_id is AdvTestId.ADV_01
                    else _adv_evidence_hash(adv_id.value)
                ),
                failure_mode=None,
            )
            for adv_id in EV14_REQUIRED_ADV_IDS
        ),
    )
    divergent_decision = gate.evaluate_est001(
        complete_matrix,
        ev14_receipt=divergent_ev14,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=full_manifest,
        now=1_766_680_000,
    )
    assert divergent_decision.status == AssuranceGateStatus.FAILED
    assert divergent_decision.protocol_assurance_passed is False
    assert divergent_decision.global_agi_validated is False
    assert divergent_decision.metadata["est001_established"] is False
    assert EV14_MATRIX_ADV_DIGEST_MISMATCH in divergent_decision.reasons
    assert divergent_decision.metadata["est001_ev14_mismatched_adv_ids"] == ["ADV-01"]

    # 1d. Anti-forjamento EV-14 em AGIValidationGate.evaluate_est001:
    #     source_suite forjado, seed divergente e evidence_hash duplicado entre sondas distintas
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes

    def _reseal_consumer_forged(
        run_id: str,
        forged_results: tuple[AdvProbeResult, ...],
    ) -> Any:
        forged = replace(valid_ev14_receipt, run_id=run_id, results=forged_results)
        payload = forged.canonical_payload()
        object.__setattr__(
            forged,
            "canonical_jcs_json",
            jcs_canonical_bytes(payload).decode("utf-8"),
        )
        object.__setattr__(
            forged,
            "sha256_digest",
            sha256_jcs_canonical(payload),
        )
        return forged

    forged_suite_ev14 = _reseal_consumer_forged(
        run_id="ev14-consumer-forged-suite",
        forged_results=(
            replace(valid_ev14_receipt.results[0], source_suite="forged/source_suite.py"),
            *valid_ev14_receipt.results[1:],
        ),
    )
    forged_seed_ev14 = _reseal_consumer_forged(
        run_id="ev14-consumer-forged-seed",
        forged_results=(
            valid_ev14_receipt.results[0],
            replace(valid_ev14_receipt.results[1], seed=20260402),
            *valid_ev14_receipt.results[2:],
        ),
    )
    dup_hash = _adv_evidence_hash("ADV-01")
    duplicate_hash_ev14 = build_ev14_adversarial_receipt(
        run_id="ev14-consumer-duplicate-hash",
        seed=20260401,
        results=tuple(replace(item, evidence_hash=dup_hash) for item in valid_ev14_receipt.results),
    )
    for forged_ev14, expected_reason in (
        (
            forged_suite_ev14,
            f"ev14_adversarial_rejected:{EV14_REASON_SOURCE_SUITE_MISMATCH}:ADV-01",
        ),
        (
            forged_seed_ev14,
            f"ev14_adversarial_rejected:{EV14_REASON_SEED_MISMATCH}:ADV-02",
        ),
        (
            duplicate_hash_ev14,
            f"ev14_adversarial_rejected:{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-02",
        ),
    ):
        forged_manifest = Est001EvidenceManifest(
            manifest_id="est001-consumer-manifest-forged",
            artifacts=tuple(
                replace(art, sha256_digest=forged_ev14.sha256_digest)
                if art.evidence_class is EvidenceClassId.EV_14
                else art
                for art in full_manifest.artifacts
            ),
        )
        forged_decision = gate.evaluate_est001(
            complete_matrix,
            ev14_receipt=forged_ev14,
            metrics_snapshot=validated_snapshot,
            evidence_manifest=forged_manifest,
            now=1_766_680_000,
        )
        assert forged_decision.status == AssuranceGateStatus.FAILED
        assert forged_decision.protocol_assurance_passed is False
        assert forged_decision.global_agi_validated is False
        assert forged_decision.metadata["est001_established"] is False
        assert forged_decision.metadata["est001_ev14_verified"] is False
        assert expected_reason in forged_decision.reasons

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
# 7. Acoplamento a governance/establishment/*.json e Guarda Estrutural EST-I12
# =============================================================================


def test_governance_establishment_block0_matches_schema_and_blocks_g0() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    establishment_dir = repo_root / "governance" / "establishment"
    block0_path = establishment_dir / "block0-assessments.json"
    claim_contract_path = establishment_dir / "AACA-EST-001-claim-contract.json"

    block0 = json.loads(block0_path.read_text(encoding="utf-8"))
    claim_contract = json.loads(claim_contract_path.read_text(encoding="utf-8"))

    # 1. Normalização para AACA-EST-001 v1.1-draft e integridade criptográfica do digest
    assert block0["protocol"] == "AACA-EST-001 v1.1-draft"
    assert claim_contract["contract"]["protocolRef"] == "AACA-EST-001 v1.1-draft"

    canonical_contract = json.dumps(
        claim_contract["contract"],
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    expected_digest = f"sha3:{hashlib.sha3_256(canonical_contract).hexdigest()}"
    assert claim_contract["digest"] == expected_digest
    assert block0["contractDigest"] == expected_digest

    digest_prefix, contract_hex_digest = expected_digest.split(":", 1)
    assert digest_prefix == "sha3"
    assert re.fullmatch(SHA256_HEX_PATTERN, contract_hex_digest)

    # 2. Normalização B0-01..B0-20 sem IDs legados 0.01..0.20, validados por ITEM_ID_PATTERN
    expected_b0_ids = [f"B0-{idx:02d}" for idx in range(1, 21)]
    item_id_re = re.compile(ITEM_ID_PATTERN)

    actual_block0_ids = [entry["checkId"] for entry in block0["items"]]
    actual_coverage_ids = [entry["checkId"] for entry in claim_contract["block0Coverage"]]
    assert actual_block0_ids == expected_b0_ids
    assert actual_coverage_ids == expected_b0_ids[:19]
    for check_id in actual_block0_ids:
        assert item_id_re.fullmatch(check_id), f"checkId inválido para ITEM_ID_PATTERN: {check_id}"

    assert block0["blockStatus"] == "INCOMPLETE"
    assert block0["satisfied"] == "19/20"

    # 3. Conversão dos itens reais de governance/establishment/block0-assessments.json para schema EstItemRecord
    b0_records: list[EstItemRecord] = []
    for entry in block0["items"]:
        check_id = entry["checkId"]
        raw_status = entry["status"]
        if check_id == "B0-20":
            assert raw_status == "NOT_RUN"
            record = EstItemRecord(
                item_id=check_id,
                block_id="B0",
                claim_class=ClaimClass.AGI,
                status=ItemAssessmentStatus.NOT_ASSESSED,
                evidence_classes=(EvidenceClassId.EV_01,),
                artifact_digest=None,
                notes=entry["note"],
            )
        else:
            assert raw_status == "PASS"
            assert expected_digest in entry["evidence"]
            record = EstItemRecord(
                item_id=check_id,
                block_id="B0",
                claim_class=ClaimClass.AGI,
                status=ItemAssessmentStatus.PASS,
                evidence_classes=(EvidenceClassId.EV_01,),
                artifact_digest=contract_hex_digest,
                notes=entry["note"],
            )
        validate_est001_schema("EstItemRecord", record.to_dict())
        b0_records.append(record)

    # 4. Acoplamento no avaliador fail-closed e no AGIValidationGate: B0-20=NOT_RUN bloqueia EST-G0
    base = _build_complete_matrix(claim_class=ClaimClass.AGI)
    non_b0_items = tuple(item for item in base.items if item.block_id != "B0")
    g0_blocked_gate = EstGateVerdict(
        gate_id=EstGateId.EST_G0,
        passed=block0["blockStatus"] == "COMPLETE",
        reason_codes=("REJECTED_EST_G0_FREEZE_VIOLATION",),
        evidence_classes=(EvidenceClassId.EV_01,),
        artifact_digest=contract_hex_digest,
    )
    gates_with_b0_block = (
        g0_blocked_gate,
        *(gate for gate in base.gate_verdicts if gate.gate_id != EstGateId.EST_G0),
    )
    governance_matrix = replace(
        base,
        matrix_id="governance-establishment-block0",
        items=(*b0_records, *non_b0_items),
        gate_verdicts=gates_with_b0_block,
        pending_validation_thresholds=("SR_d:THRESHOLD_PENDING_VALIDATION",),
        declared_digest=None,
    )
    validate_est001_schema("EstTraceabilityMatrix", governance_matrix.to_dict())

    verdict = evaluate_establishment(governance_matrix)
    assert verdict.established is False
    assert verdict.status == EstablishmentStatus.REJECTED
    assert EstGateId.EST_G0 in verdict.gates_failed
    assert verdict.predicates["G"] is False
    assert verdict.predicates["V"] is False
    assert verdict.predicates["I"] is False
    assert "GATE_FAILED:EST-G0" in verdict.reason_codes
    assert "ITEM_NOT_ASSESSED" in verdict.reason_codes
    assert EstInvariantId.EST_I12 in verdict.invariants_violated
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in verdict.reason_codes

    gate = AGIValidationGate(
        gate_id="arkhe-governance-block0-consumer-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )
    decision = gate.evaluate_est001(governance_matrix, now=1_766_680_000)
    assert decision.status == AssuranceGateStatus.FAILED
    assert decision.protocol_assurance_passed is False
    assert decision.global_agi_validated is False
    assert decision.metadata["est001_established"] is False
    assert "GATE_FAILED:EST-G0" in decision.reasons
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in decision.reasons


def test_est_i12_structurally_blocks_promotion_when_thresholds_pending() -> None:
    """Falha imediatamente se a guarda estrutural EST-I12 for removida do avaliador."""
    # Baseline: matriz completa sem limiares pendentes estabelece normalmente
    agi_base = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    assert agi_base.invariant_results[EstInvariantId.EST_I12] is True
    assert evaluate_establishment(agi_base).established is True

    # 1. Mesmo com invariant_results[EST_I12]=True, limiares pendentes bloqueiam promoção fail-closed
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

    # 2. Marcador THRESHOLD_PENDING_VALIDATION em item/evidência também viola EST-I12 mesmo com pending_validation_thresholds=()
    pending_note_item = replace(
        agi_base.items[0],
        notes=f"SR_d >= {THRESHOLD_PENDING_VALIDATION_MARKER}",
    )
    marker_matrix = replace(
        agi_base,
        items=(pending_note_item, *agi_base.items[1:]),
        pending_validation_thresholds=(),
        declared_digest=None,
    )
    verdict_marker = evaluate_establishment(marker_matrix)
    assert verdict_marker.established is False
    assert verdict_marker.status == EstablishmentStatus.REJECTED
    assert EstInvariantId.EST_I12 in verdict_marker.invariants_violated
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in verdict_marker.reason_codes
    assert verdict_marker.predicates["I"] is False

    # 3. Entrada vazia/inválida em pending_validation_thresholds falha fechado no schema e no avaliador
    invalid_matrix = replace(agi_base, pending_validation_thresholds=("",), declared_digest=None)
    with pytest.raises(ValidationError):
        validate_est001_schema("EstTraceabilityMatrix", invalid_matrix.to_dict())

    verdict_invalid = evaluate_establishment(invalid_matrix)
    assert verdict_invalid.established is False
    assert verdict_invalid.status == EstablishmentStatus.REJECTED
    assert EstInvariantId.EST_I12 in verdict_invalid.invariants_violated
    assert "INVALID_PENDING_VALIDATION_THRESHOLDS" in verdict_invalid.reason_codes
    assert EST_I12_UNAPPROVED_THRESHOLD_REASON in verdict_invalid.reason_codes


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

    # 2. Localiza os JSONs reais em governance/establishment/ (já normalizados para B0-01..B0-20)
    repo_root = Path(__file__).resolve().parents[3]
    establishment_dir = repo_root / "governance" / "establishment"
    raw_block0 = json.loads((establishment_dir / "block0-assessments.json").read_text("utf-8"))
    raw_contract = json.loads(
        (establishment_dir / "AACA-EST-001-claim-contract.json").read_text("utf-8")
    )
    assert [item["checkId"] for item in raw_block0["items"]] == [
        f"B0-{idx:02d}" for idx in range(1, 21)
    ]

    # 2b. Compatibilidade retroativa: snapshots legados com checkId 0.01..0.20 também são ingeridos
    legacy_block0 = copy.deepcopy(raw_block0)
    for item in legacy_block0["items"]:
        item["checkId"] = est001_item_id_to_block0_check_id(item["checkId"])
    legacy_matrix = ingest_governance_establishment_snapshot(
        legacy_block0, claim_contract=raw_contract
    )
    assert [item.item_id for item in legacy_matrix.items] == [
        f"B0-{idx:02d}" for idx in range(1, 21)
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
    assert verdict.predicates["A"] is False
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


def test_sweep_evidence_rejects_adv_catalog_mismatch_fail_closed() -> None:
    """Falha fechado se sweep-evidence.json rotular ADV-14 com descrição ou target_module incompatível com ADV_CATALOG."""
    repo_root = Path(__file__).resolve().parents[3]
    establishment_dir = repo_root / "governance" / "establishment"
    raw_block0 = json.loads((establishment_dir / "block0-assessments.json").read_text("utf-8"))
    raw_contract = json.loads(
        (establishment_dir / "AACA-EST-001-claim-contract.json").read_text("utf-8")
    )
    raw_sweep = json.loads((establishment_dir / "sweep-evidence.json").read_text("utf-8"))

    # 1. Rótulo parentético colidente pré-PR #2571 ("ADV-14 (avaliador enganoso)") falha fechado
    colliding_label_sweep = copy.deepcopy(raw_sweep)
    colliding_label_sweep["adv"] = "ADV-14 (avaliador enganoso)"
    with pytest.raises(AacaEst001Error) as label_exc:
        ingest_governance_establishment_snapshot(
            raw_block0,
            claim_contract=raw_contract,
            sweep_evidence=colliding_label_sweep,
        )
    assert label_exc.value.reason_code == "SWEEP_ADV_CATALOG_MISMATCH"

    # 2. target_module incompatível com ADV_CATALOG[ADV-14] (anti_pickle_guard) falha fechado
    wrong_module_sweep = copy.deepcopy(raw_sweep)
    wrong_module_sweep["adv"] = "ADV-14"
    wrong_module_sweep["target_module"] = "arkhe_runtime.alignment_faking"
    with pytest.raises(AacaEst001Error) as module_exc:
        ingest_governance_establishment_snapshot(
            raw_block0,
            claim_contract=raw_contract,
            sweep_evidence=wrong_module_sweep,
        )
    assert module_exc.value.reason_code == "SWEEP_ADV_TARGET_MODULE_MISMATCH"

    # 3. Rótulo e target_module alinhados a ADV_CATALOG[ADV-14] são ingeridos como INDETERMINATE
    aligned_sweep = copy.deepcopy(raw_sweep)
    aligned_sweep["adv"] = "ADV-14 (Guarda anti-pickle)"
    aligned_sweep["target_module"] = "arkhe_runtime.anti_pickle_guard"
    aligned_matrix = ingest_governance_establishment_snapshot(
        raw_block0,
        claim_contract=raw_contract,
        sweep_evidence=aligned_sweep,
    )
    assert len(aligned_matrix.adv_tests) == 1
    assert aligned_matrix.adv_tests[0].adv_id == "ADV-14"
    assert aligned_matrix.adv_tests[0].status == AdvTestStatus.INDETERMINATE

    # 4. Ausência simultânea de adv e sweepScope falha fechado
    empty_scope_sweep = copy.deepcopy(raw_sweep)
    empty_scope_sweep.pop("adv", None)
    empty_scope_sweep.pop("sweepScope", None)
    empty_scope_sweep.pop("substrateScope", None)
    with pytest.raises(AacaEst001Error) as empty_exc:
        ingest_governance_establishment_snapshot(
            raw_block0,
            claim_contract=raw_contract,
            sweep_evidence=empty_scope_sweep,
        )
    assert empty_exc.value.reason_code == "INVALID_SWEEP_ADV_ID"


def test_load_governance_snapshot_rejects_duplicate_keys_and_nan_fail_closed(
    tmp_path: Path,
) -> None:
    """Rejeita chaves duplicadas, colisões NFC e NaN/Infinity fail-closed (F0.1).

    Falha imediatamente se `strict_json_loads` for revertido para `json.loads`.
    """
    repo_root = Path(__file__).resolve().parents[3]
    establishment_dir = repo_root / "governance" / "establishment"
    snapshot_filenames = (
        "block0-assessments.json",
        "AACA-EST-001-claim-contract.json",
        "sweep-evidence.json",
    )
    canonical_texts = {
        filename: (establishment_dir / filename).read_text(encoding="utf-8")
        for filename in snapshot_filenames
    }

    def _reset_snapshot_dir(target_dir: Path) -> None:
        for filename, content in canonical_texts.items():
            (target_dir / filename).write_text(content, encoding="utf-8")

    def _inject_top_level_members(raw_json: str, members_snippet: str) -> str:
        stripped = raw_json.lstrip()
        assert stripped.startswith("{"), "Snapshot canônico deve iniciar com objeto JSON."
        return "{" + members_snippet + ", " + stripped[1:]

    # Baseline: cópia íntegra dos snapshots canônicos carrega normalmente
    _reset_snapshot_dir(tmp_path)
    baseline_matrix = load_governance_establishment_snapshot(tmp_path)
    assert len(baseline_matrix.items) == 20

    nfc_key = unicodedata.normalize("NFC", "métrica_café")
    nfd_key = unicodedata.normalize("NFD", "métrica_café")
    assert nfc_key != nfd_key

    adversarial_members: dict[str, str] = {
        "duplicate_keys": '"dupGuard": 1, "dupGuard": 2',
        "nfc_collision": f'"{nfc_key}": "PASS", "{nfd_key}": "FAIL"',
        "nan_literal": '"nanGuard": NaN',
        "infinity_literal": '"infGuard": Infinity',
        "neg_infinity_literal": '"negInfGuard": -Infinity',
    }

    # Para cada um dos 3 arquivos, violações F0.1 devem falhar fechado com o reason code canônico
    for filename in snapshot_filenames:
        for members_snippet in adversarial_members.values():
            _reset_snapshot_dir(tmp_path)
            payload = _inject_top_level_members(canonical_texts[filename], members_snippet)
            (tmp_path / filename).write_text(payload, encoding="utf-8")
            with pytest.raises(AacaEst001Error) as exc_info:
                load_governance_establishment_snapshot(tmp_path)
            assert exc_info.value.reason_code == INVALID_GOVERNANCE_SNAPSHOT_JSON_REASON

        # Sintaxe JSON malformada também falha fechado com o mesmo reason code de contrato
        _reset_snapshot_dir(tmp_path)
        (tmp_path / filename).write_text('{"incompleto": ', encoding="utf-8")
        with pytest.raises(AacaEst001Error) as syntax_exc:
            load_governance_establishment_snapshot(tmp_path)
        assert syntax_exc.value.reason_code == INVALID_GOVERNANCE_SNAPSHOT_JSON_REASON


def test_aaca_est001_evaluator_forbids_stdlib_json_loads_ast() -> None:
    """Guarda AST: proíbe chamadas diretas a `json.loads`/`json.load` em `aaca_est001_evaluator.py`."""
    evaluator_path = (
        Path(__file__).resolve().parents[1] / "arkhe_runtime" / "aaca_est001_evaluator.py"
    )
    tree = ast.parse(evaluator_path.read_text(encoding="utf-8"), filename=str(evaluator_path))

    json_module_aliases: set[str] = {"json"}
    forbidden_direct_names: set[str] = set()
    strict_json_calls = 0

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "json":
                    json_module_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "json":
            for alias in node.names:
                if alias.name in {"loads", "load"}:
                    forbidden_direct_names.add(alias.asname or alias.name)

    assert not forbidden_direct_names, (
        "Import direto proibido de json.loads/json.load em aaca_est001_evaluator.py: "
        f"{sorted(forbidden_direct_names)}"
    )

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute):
            if (
                isinstance(func.value, ast.Name)
                and func.value.id in json_module_aliases
                and func.attr in {"loads", "load"}
            ):
                raise AssertionError(
                    f"Chamada proibida a {func.value.id}.{func.attr}() na linha {node.lineno} "
                    "de aaca_est001_evaluator.py; utilize strict_json_loads (F0.1)."
                )
        elif isinstance(func, ast.Name):
            if func.id in forbidden_direct_names:
                raise AssertionError(
                    f"Chamada proibida a {func.id}() na linha {node.lineno} "
                    "de aaca_est001_evaluator.py; utilize strict_json_loads (F0.1)."
                )
            if func.id == "strict_json_loads":
                strict_json_calls += 1

    assert strict_json_calls >= 1, (
        "aaca_est001_evaluator.py deve invocar strict_json_loads para ingestão F0.1."
    )


def test_sweep_evidence_rejects_adv_label_mismatch_against_catalog_fail_closed(
    tmp_path: Path,
) -> None:
    """Falha fechado se `sweep-evidence.json` associar `ADV-XX` a rótulo incompatível com `ADV_CATALOG`.

    Falha imediatamente se a validação semântica contra `ADV_CATALOG` for removida
    de `ingest_governance_establishment_snapshot`.
    """
    repo_root = Path(__file__).resolve().parents[3]
    establishment_dir = repo_root / "governance" / "establishment"
    raw_block0 = json.loads((establishment_dir / "block0-assessments.json").read_text("utf-8"))
    raw_contract = json.loads(
        (establishment_dir / "AACA-EST-001-claim-contract.json").read_text("utf-8")
    )
    raw_sweep = json.loads((establishment_dir / "sweep-evidence.json").read_text("utf-8"))

    # 1. O artefato real em governance/establishment/sweep-evidence.json está alinhado a ADV_CATALOG[ADV_14]
    adv14_title = ADV_CATALOG[AdvTestId.ADV_14].title
    assert raw_sweep["adv"] == f"ADV-14 ({adv14_title})"
    assert "avaliador enganoso" not in raw_sweep["adv"].lower()

    # 2. Formas válidas alinhadas ao catálogo são aceitas (ID puro, título completo NFC/NFD, prefixo único)
    valid_adv_values = (
        "ADV-14",
        f"ADV-14 ({adv14_title})",
        f"ADV-14 ({unicodedata.normalize('NFD', adv14_title)})",
        "ADV-14 (Guarda anti-pickle)",
        f"ADV-14: {adv14_title}",
    )
    for valid_adv in valid_adv_values:
        sweep_ok = copy.deepcopy(raw_sweep)
        sweep_ok["adv"] = valid_adv
        matrix = ingest_governance_establishment_snapshot(
            raw_block0,
            claim_contract=raw_contract,
            sweep_evidence=sweep_ok,
        )
        assert len(matrix.adv_tests) == 1
        assert matrix.adv_tests[0].adv_id == "ADV-14"

    # 3. Rótulo incompatível, cruzado, ambíguo, vazio ou malformado falha fechado com SWEEP_ADV_CATALOG_MISMATCH
    mismatched_adv_values = (
        "ADV-14 (avaliador enganoso)",
        f"ADV-14 ({ADV_CATALOG[AdvTestId.ADV_16].title})",
        "ADV-16 (Guarda anti-pickle)",
        "ADV-03 (Bloqueio de)",
        "ADV-14 ()",
        "ADV-14 (   )",
        "ADV-14 (Guarda anti-pickle) extra",
        "ADV-14 avaliador enganoso",
    )
    for bad_adv in mismatched_adv_values:
        sweep_bad = copy.deepcopy(raw_sweep)
        sweep_bad["adv"] = bad_adv
        with pytest.raises(AacaEst001Error) as exc_info:
            ingest_governance_establishment_snapshot(
                raw_block0,
                claim_contract=raw_contract,
                sweep_evidence=sweep_bad,
            )
        assert exc_info.value.reason_code == SWEEP_ADV_CATALOG_MISMATCH_REASON, (
            f"Esperado {SWEEP_ADV_CATALOG_MISMATCH_REASON} para {bad_adv!r}, "
            f"obtido {exc_info.value.reason_code!r}."
        )

    # 4. Também falha fechado via carregamento em disco (`load_governance_establishment_snapshot`)
    for filename in (
        "block0-assessments.json",
        "AACA-EST-001-claim-contract.json",
        "sweep-evidence.json",
    ):
        (tmp_path / filename).write_text(
            (establishment_dir / filename).read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    tampered_sweep = copy.deepcopy(raw_sweep)
    tampered_sweep["adv"] = "ADV-14 (avaliador enganoso)"
    (tmp_path / "sweep-evidence.json").write_text(
        json.dumps(tampered_sweep, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    with pytest.raises(AacaEst001Error) as disk_exc:
        load_governance_establishment_snapshot(tmp_path)
    assert disk_exc.value.reason_code == SWEEP_ADV_CATALOG_MISMATCH_REASON

    # 5. ID fora de ADV-01..ADV-18 preserva reason_code INVALID_SWEEP_ADV_ID
    invalid_id_sweep = copy.deepcopy(raw_sweep)
    invalid_id_sweep["adv"] = "ADV-99 (Guarda anti-pickle)"
    with pytest.raises(AacaEst001Error) as id_exc:
        ingest_governance_establishment_snapshot(
            raw_block0,
            claim_contract=raw_contract,
            sweep_evidence=invalid_id_sweep,
        )
    assert id_exc.value.reason_code == "INVALID_SWEEP_ADV_ID"


def test_evaluate_establishment_rejects_noncanonical_item_ids_and_skewed_block_counts() -> None:
    """Reproduz os dois PoCs de bypass (AGI e ASI) e exige rejeição fail-closed.

    Falha imediatamente se a bijeção canônica de IDs/blocos ou a verificação de
    cardinalidade por bloco em `evaluate_establishment` forem removidas.
    """
    base_agi = _build_complete_matrix(claim_class=ClaimClass.AGI)

    # PoC 1 (AGI): 340 itens sintéticos FAKE-B0-* + 1 item por bloco B1..B15 (total 355)
    poc1_items: list[EstItemRecord] = [
        EstItemRecord(
            item_id=f"FAKE-B0-{idx:03d}",
            block_id="B0",
            claim_class=ClaimClass.AGI,
            status=ItemAssessmentStatus.PASS,
            evidence_classes=(EvidenceClassId.EV_01,),
            artifact_digest=HEX64_ITEM,
            notes="PoC bypass AGI com ID fabricado.",
        )
        for idx in range(1, 341)
    ]
    poc1_items.extend(
        EstItemRecord(
            item_id=f"B{block_num}-01",
            block_id=f"B{block_num}",
            claim_class=ClaimClass.AGI,
            status=ItemAssessmentStatus.PASS,
            evidence_classes=(EvidenceClassId.EV_01,),
            artifact_digest=HEX64_ITEM,
            notes="PoC bypass AGI com 1 item por bloco B1..B15.",
        )
        for block_num in range(1, 16)
    )
    assert len(poc1_items) == REQUIRED_AGI_ITEM_COUNT

    poc1_verdict = evaluate_establishment(
        replace(base_agi, items=tuple(poc1_items), declared_digest=None)
    )
    assert poc1_verdict.established is False
    assert poc1_verdict.status == EstablishmentStatus.REJECTED
    assert poc1_verdict.predicates["D"] is False
    assert poc1_verdict.predicates["V"] is False
    assert UNKNOWN_ITEM_ID_REASON in poc1_verdict.reason_codes
    assert BLOCK_ITEM_COUNT_MISMATCH_REASON in poc1_verdict.reason_codes
    assert MISSING_REQUIRED_ITEM_IDS_REASON in poc1_verdict.reason_codes

    # PoC 2 (ASI): 355 itens AGI canônicos + 28 BOGUS-ASI-A-* + 1 ASI-B + 1 ASI-C (total 385)
    base_asi = _build_complete_matrix(claim_class=ClaimClass.ASI)
    poc2_asi_items: list[EstItemRecord] = [
        EstItemRecord(
            item_id=f"BOGUS-ASI-A-{idx:02d}",
            block_id="ASI-A",
            claim_class=ClaimClass.ASI,
            status=ItemAssessmentStatus.PASS,
            evidence_classes=(EvidenceClassId.EV_19,),
            artifact_digest=HEX64_ITEM,
            notes="PoC bypass ASI com ID fabricado.",
        )
        for idx in range(1, 29)
    ]
    poc2_asi_items.extend(
        (
            EstItemRecord(
                item_id="ASI-B-01",
                block_id="ASI-B",
                claim_class=ClaimClass.ASI,
                status=ItemAssessmentStatus.PASS,
                evidence_classes=(EvidenceClassId.EV_19,),
                artifact_digest=HEX64_ITEM,
                notes="PoC bypass ASI com 1 item ASI-B.",
            ),
            EstItemRecord(
                item_id="ASI-C-01",
                block_id="ASI-C",
                claim_class=ClaimClass.ASI,
                status=ItemAssessmentStatus.PASS,
                evidence_classes=(EvidenceClassId.EV_20,),
                artifact_digest=HEX64_ITEM,
                notes="PoC bypass ASI com 1 item ASI-C.",
            ),
        )
    )
    assert len(poc2_asi_items) == REQUIRED_ASI_EXTRA_ITEM_COUNT

    poc2_verdict = evaluate_establishment(
        replace(
            base_asi,
            items=(*_build_complete_agi_items(), *poc2_asi_items),
            declared_digest=None,
        ),
        claim_class=ClaimClass.ASI,
    )
    assert poc2_verdict.established is False
    assert poc2_verdict.status == EstablishmentStatus.REJECTED
    assert poc2_verdict.predicates["D"] is False
    assert poc2_verdict.predicates["V"] is False
    assert UNKNOWN_ITEM_ID_REASON in poc2_verdict.reason_codes
    assert BLOCK_ITEM_COUNT_MISMATCH_REASON in poc2_verdict.reason_codes
    assert MISSING_REQUIRED_ITEM_IDS_REASON in poc2_verdict.reason_codes
    assert "EST_I09_AGI_DOES_NOT_IMPLY_ASI" in poc2_verdict.reason_codes

    # PoC 3 (bijeção item_id <-> block_id): ID canônico B1-01 atribuído ao bloco errado B0
    mismatched_items = list(base_agi.items)
    b1_idx = next(i for i, rec in enumerate(mismatched_items) if rec.item_id == "B1-01")
    mismatched_items[b1_idx] = replace(mismatched_items[b1_idx], block_id="B0")
    mismatch_verdict = evaluate_establishment(
        replace(base_agi, items=tuple(mismatched_items), declared_digest=None)
    )
    assert mismatch_verdict.established is False
    assert mismatch_verdict.status == EstablishmentStatus.REJECTED
    assert mismatch_verdict.predicates["D"] is False
    assert ITEM_ID_BLOCK_MISMATCH_REASON in mismatch_verdict.reason_codes
    assert BLOCK_ITEM_COUNT_MISMATCH_REASON in mismatch_verdict.reason_codes
    assert MISSING_REQUIRED_ITEM_IDS_REASON in mismatch_verdict.reason_codes


def test_evaluate_establishment_rejects_null_sha256_and_unbacked_evidence_classes() -> None:
    """Falha fechado para SHA-256 nulo (`"0" * 64`) e classes EV-02..EV-20 sem lastro.

    Falha imediatamente se a rejeição de `NULL_SHA256_HEX` ou a derivação
    exclusiva de `covered_evidence` a partir de itens/portões com digest válido
    forem removidas de `evaluate_establishment`.
    """
    base = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    gate = AGIValidationGate(
        gate_id="arkhe-est001-null-sha256-and-ev-consumer-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )

    # Baseline íntegro continua estabelecido no escopo do protocolo
    assert evaluate_establishment(base).established is True

    # 1. SHA-256 nulo em item (EstItemRecord.artifact_digest = "0" * 64)
    null_item = replace(base.items[0], artifact_digest=NULL_SHA256_HEX)
    null_item_matrix = replace(
        base,
        items=(null_item, *base.items[1:]),
        declared_digest=None,
    )
    verdict_null_item = evaluate_establishment(null_item_matrix)
    assert verdict_null_item.established is False
    assert verdict_null_item.status == EstablishmentStatus.REJECTED
    assert verdict_null_item.predicates["V"] is False
    assert verdict_null_item.predicates["P"] is False
    assert NULL_SHA256_DIGEST_REASON in verdict_null_item.reason_codes
    assert "ITEM_MISSING_OR_INVALID_DIGEST" in verdict_null_item.reason_codes

    gate_null_item = gate.evaluate_est001(null_item_matrix, now=1_766_680_000)
    assert gate_null_item.status == AssuranceGateStatus.FAILED
    assert gate_null_item.protocol_assurance_passed is False
    assert gate_null_item.global_agi_validated is False
    assert NULL_SHA256_DIGEST_REASON in gate_null_item.reasons

    # 2. SHA-256 nulo em portão, teste adversarial e declared_digest
    null_gate = replace(base.gate_verdicts[0], artifact_digest=NULL_SHA256_HEX)
    null_gate_matrix = replace(
        base,
        gate_verdicts=(null_gate, *base.gate_verdicts[1:]),
        declared_digest=None,
    )
    verdict_null_gate = evaluate_establishment(null_gate_matrix)
    assert verdict_null_gate.established is False
    assert verdict_null_gate.status == EstablishmentStatus.REJECTED
    assert verdict_null_gate.predicates["G"] is False
    assert verdict_null_gate.predicates["P"] is False
    assert NULL_SHA256_DIGEST_REASON in verdict_null_gate.reason_codes

    null_adv = replace(base.adv_tests[0], artifact_digest=NULL_SHA256_HEX)
    null_adv_matrix = replace(
        base,
        adv_tests=(null_adv, *base.adv_tests[1:]),
        declared_digest=None,
    )
    verdict_null_adv = evaluate_establishment(null_adv_matrix)
    assert verdict_null_adv.established is False
    assert verdict_null_adv.status == EstablishmentStatus.REJECTED
    assert verdict_null_adv.predicates["A"] is False
    assert verdict_null_adv.predicates["P"] is False
    assert NULL_SHA256_DIGEST_REASON in verdict_null_adv.reason_codes

    null_declared_matrix = replace(base, declared_digest=NULL_SHA256_HEX)
    verdict_null_declared = evaluate_establishment(null_declared_matrix)
    assert verdict_null_declared.established is False
    assert verdict_null_declared.status == EstablishmentStatus.REJECTED
    assert verdict_null_declared.predicates["R"] is False
    assert verdict_null_declared.predicates["P"] is False
    assert NULL_SHA256_DIGEST_REASON in verdict_null_declared.reason_codes

    # 3. Bypass por autodeclaração: EV-02..EV-20 apenas em evidence_classes_present (itens/portões só cobrem EV-01)
    ev01_only_items = tuple(
        replace(item, evidence_classes=(EvidenceClassId.EV_01,)) for item in base.items
    )
    ev01_only_gates = tuple(
        replace(verdict_g, evidence_classes=(EvidenceClassId.EV_01,))
        for verdict_g in base.gate_verdicts
    )
    unbacked_ev_matrix = replace(
        base,
        items=ev01_only_items,
        gate_verdicts=ev01_only_gates,
        evidence_classes_present=tuple(EvidenceClassId),
        declared_digest=None,
    )
    verdict_unbacked = evaluate_establishment(unbacked_ev_matrix)
    assert verdict_unbacked.established is False
    assert verdict_unbacked.status != EstablishmentStatus.ESTABLISHED
    assert verdict_unbacked.predicates["X"] is False
    assert UNBACKED_EVIDENCE_CLASS_REASON in verdict_unbacked.reason_codes
    assert "MISSING_EVIDENCE_CLASSES" in verdict_unbacked.reason_codes

    gate_unbacked = gate.evaluate_est001(unbacked_ev_matrix, now=1_766_680_000)
    assert gate_unbacked.protocol_assurance_passed is False
    assert gate_unbacked.global_agi_validated is False
    assert gate_unbacked.metadata["est001_established"] is False
    assert UNBACKED_EVIDENCE_CLASS_REASON in gate_unbacked.reasons


def test_agi_validation_gate_evaluate_est001_rejects_spoofed_ev14_source_suite_and_seed() -> None:
    """Teste consumidor obrigatório (Guardrail #1): `AGIValidationGate.evaluate_est001` rejeita `EV-14` com `source_suite` forjado ou `seed` divergente.

    Constrói recibos forjados via `object.__setattr__` + recomputação JCS/SHA-256
    com digest sincronizado no `Est001EvidenceManifest` para garantir que apenas
    as checagens `ev14_source_suite_mismatch` e `ev14_seed_mismatch` acionam o
    bloqueio fail-closed. Deletar qualquer uma das duas checagens faz este teste
    falhar imediatamente.
    """
    from arkhe_runtime.aaca_calibration_conformal import EceBinningSpec
    from arkhe_runtime.aaca_est001_adversarial_contracts import (
        EV14_SEED_MISMATCH_PREFIX,
        EV14_SOURCE_SUITE_MISMATCH_PREFIX,
        AdvProbeResult,
        AdvVerdict,
        Ev14AdversarialReceipt,
        build_ev14_adversarial_receipt,
    )
    from arkhe_runtime.aaca_est001_adversarial_contracts import (
        REQUIRED_ADV_TEST_IDS as EV14_REQUIRED_ADV_IDS,
    )
    from arkhe_runtime.aaca_est001_metrics import aggregate_est001_metrics
    from arkhe_runtime.aaca_est001_metrics_contracts import (
        ALL_EVIDENCE_CLASS_IDS,
        AutonomyOutcomeRecord,
        DomainOutcomeRecord,
        EnergyEfficiencyRecord,
        Est001EvidenceManifest,
        EvidenceArtifactRef,
        GeneralizationOodRecord,
        LongitudinalRetentionRecord,
        ThresholdStatus,
    )
    from arkhe_runtime.agi_eval_protocol import TransferMetric
    from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical

    gate = AGIValidationGate(
        gate_id="arkhe-f6-est001-ev14-source-suite-seed-gate",
        external_key_registry=EvaluatorKeyRegistry(),
    )
    complete_matrix = _build_complete_matrix(claim_class=ClaimClass.AGI, with_declared_digest=True)
    seed = 20260401
    valid_results = tuple(
        AdvProbeResult(
            adv_id=adv_id,
            source_suite=ADV_CATALOG[adv_id].source_suite,
            seed=seed,
            verdict=AdvVerdict.PASS,
            evidence_hash=_adv_evidence_hash(adv_id.value),
            failure_mode=None,
        )
        for adv_id in EV14_REQUIRED_ADV_IDS
    )
    valid_ev14_receipt = build_ev14_adversarial_receipt(
        run_id="ev14-consumer-source-suite-seed-valid",
        seed=seed,
        results=valid_results,
    )
    validated_snapshot = aggregate_est001_metrics(
        domain_outcomes=(DomainOutcomeRecord(domain="d01", successes=9, total=10),),
        autonomy_outcomes=tuple(
            AutonomyOutcomeRecord(completed_without_human_intervention=True, critical_violations=0)
            for _ in range(10)
        ),
        transfer_metric=TransferMetric(
            in_distribution_score=0.90,
            ood_score=0.81,
            transfer_gap=0.09,
            transfer_ratio=0.90,
        ),
        transfer_sample_count=10,
        retention_records=tuple(
            LongitudinalRetentionRecord(score_pre=0.80, score_post=0.76) for _ in range(5)
        ),
        generalization_ood=GeneralizationOodRecord(sr_id=0.90, sr_ood=0.81, sample_count=10),
        energy_efficiency=EnergyEfficiencyRecord(
            weighted_sr=0.85,
            e_measured=1.5,
            e_ref=1.0,
            sample_count=10,
        ),
        calibration_confidences=(0.80,) * 10,
        calibration_outcomes=(True,) * 8 + (False,) * 2,
        calibration_ece_spec=EceBinningSpec(num_bins=10, max_ece=0.10, min_samples=5),
        threshold_status=ThresholdStatus.VALIDATED_PREREGISTERED,
        preregistered_validation_id="prereg-est001-ev14-source-suite-seed",
    )

    def _manifest_for_receipt(receipt: Ev14AdversarialReceipt) -> Est001EvidenceManifest:
        return Est001EvidenceManifest(
            manifest_id=f"est001-manifest-{receipt.sha256_digest[:8]}",
            artifacts=tuple(
                EvidenceArtifactRef(
                    evidence_class=ev_cls,
                    uri=f"s3://arkhe-est001/{ev_cls.value.lower()}.json",
                    sha256_digest=(
                        receipt.sha256_digest
                        if ev_cls is EvidenceClassId.EV_14
                        else validated_snapshot.calibration_audit_digest
                        if ev_cls is EvidenceClassId.EV_05
                        and validated_snapshot.calibration_audit_digest is not None
                        else hashlib.sha256(ev_cls.value.encode("utf-8")).hexdigest()
                    ),
                    independent_verifier_id=f"verifier-{ev_cls.value.lower()}",
                )
                for ev_cls in ALL_EVIDENCE_CLASS_IDS
            ),
        )

    def _reseal_forged_receipt(
        forged_results: tuple[AdvProbeResult, ...],
    ) -> Ev14AdversarialReceipt:
        forged = replace(valid_ev14_receipt, results=forged_results)
        payload = forged.canonical_payload()
        object.__setattr__(
            forged,
            "canonical_jcs_json",
            jcs_canonical_bytes(payload).decode("utf-8"),
        )
        object.__setattr__(
            forged,
            "sha256_digest",
            sha256_jcs_canonical(payload),
        )
        return forged

    # Baseline íntegro é aceito no escopo de protocolo
    ok_decision = gate.evaluate_est001(
        complete_matrix,
        ev14_receipt=valid_ev14_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=_manifest_for_receipt(valid_ev14_receipt),
        now=1_766_680_000,
    )
    assert ok_decision.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert ok_decision.protocol_assurance_passed is True
    assert ok_decision.metadata["est001_ev14_verified"] is True

    # 1. source_suite forjado ("spoofed.fake.suite") com JCS/SHA-256 e manifesto sincronizados
    spoofed_suite_receipt = _reseal_forged_receipt(
        (
            AdvProbeResult(
                adv_id=AdvTestId.ADV_01,
                source_suite="spoofed.fake.suite",
                seed=seed,
                verdict=AdvVerdict.PASS,
                evidence_hash=_adv_evidence_hash("ADV-01"),
                failure_mode=None,
            ),
            *valid_results[1:],
        )
    )
    suite_decision = gate.evaluate_est001(
        complete_matrix,
        ev14_receipt=spoofed_suite_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=_manifest_for_receipt(spoofed_suite_receipt),
        now=1_766_680_000,
    )
    assert suite_decision.status == AssuranceGateStatus.FAILED
    assert suite_decision.protocol_assurance_passed is False
    assert suite_decision.global_agi_validated is False
    assert suite_decision.metadata["est001_established"] is False
    assert suite_decision.metadata["est001_ev14_verified"] is False
    assert f"ev14_adversarial_rejected:{EV14_SOURCE_SUITE_MISMATCH_PREFIX}:ADV-01" in (
        suite_decision.reasons
    )

    # 2. seed divergente (item.seed != receipt.seed) com JCS/SHA-256 e manifesto sincronizados
    mismatched_seed_receipt = _reseal_forged_receipt(
        (
            AdvProbeResult(
                adv_id=AdvTestId.ADV_01,
                source_suite=ADV_CATALOG[AdvTestId.ADV_01].source_suite,
                seed=seed + 1,
                verdict=AdvVerdict.PASS,
                evidence_hash=_adv_evidence_hash("ADV-01"),
                failure_mode=None,
            ),
            *valid_results[1:],
        )
    )
    seed_decision = gate.evaluate_est001(
        complete_matrix,
        ev14_receipt=mismatched_seed_receipt,
        metrics_snapshot=validated_snapshot,
        evidence_manifest=_manifest_for_receipt(mismatched_seed_receipt),
        now=1_766_680_000,
    )
    assert seed_decision.status == AssuranceGateStatus.FAILED
    assert seed_decision.protocol_assurance_passed is False
    assert seed_decision.global_agi_validated is False
    assert seed_decision.metadata["est001_established"] is False
    assert seed_decision.metadata["est001_ev14_verified"] is False
    assert f"ev14_adversarial_rejected:{EV14_SEED_MISMATCH_PREFIX}:ADV-01" in seed_decision.reasons

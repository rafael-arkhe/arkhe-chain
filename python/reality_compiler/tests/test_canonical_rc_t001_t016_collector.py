"""Testes de consumidor para o coletor executável canônico RC-T001..RC-T016.

Valida:
- Alinhamento 1:1 de RC-T001..RC-T016 com RC-I01..RC-I16 segundo CANONICAL_RC_CATALOG;
- Execução real positiva e negativa fail-closed para todos os 16 invariantes,
  incluindo os quatro contratos recém-endurecidos (RC-T009, RC-T014, RC-T015, RC-T016);
- Determinismo de digests SHA-256 e ausência de revisão externa forjada;
- Fluxo CLI `collect-evidence` e `export-evidence --run-suite`;
- Promoção para TESTED (RC-M01..M12, RC-I01..I16, RC-T001..T016, RC-AC01..AC25)
  mantendo `FREEZE_NOT_AUTHORIZED` sem revisão externa independente assinada.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from python.reality_compiler.canonical_ids import TEST_MANIFEST
from python.reality_compiler.service_cli import (
    _ALLOWED_RC_AC21_CLAIM_KEYS,
    EXIT_EPISTEMIC_OR_GATE_REJECTED,
    EXIT_OK,
    BehavioralEvidenceCollectorProtocol,
    CanonicalBehavioralEvidenceCollector,
    ComplianceStatus,
    EvidenceBundleInput,
    ReadinessVerdict,
    collect_behavioral_evidence,
    evaluate_readiness,
    export_gate_evidence,
    main,
)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ZERO_SHA256 = "0" * 64


def test_canonical_collector_protocol_and_1to1_alignment() -> None:
    """Coletor implementa BehavioralEvidenceCollectorProtocol e cobre RC-T001..RC-T016 1:1."""
    collector = CanonicalBehavioralEvidenceCollector()
    assert isinstance(collector, BehavioralEvidenceCollectorProtocol)

    bundle_a = collect_behavioral_evidence(seed=42)
    bundle_b = collector.collect(seed=42)

    assert isinstance(bundle_a, EvidenceBundleInput)
    assert len(bundle_a.test_executions) == 16

    expected_pairs = tuple((spec.test_id, spec.invariant_id) for spec in TEST_MANIFEST)
    actual_pairs = tuple((item.test_id, item.invariant_id) for item in bundle_a.test_executions)
    assert actual_pairs == expected_pairs

    # Determinismo e integridade de cada evidência positiva + negativa + SHA-256
    for item_a, item_b in zip(bundle_a.test_executions, bundle_b.test_executions, strict=True):
        assert item_a.passed is True
        assert item_a.positive_evidence
        assert all(entry.strip() for entry in item_a.positive_evidence)
        assert item_a.negative_evidence
        assert all(entry.strip() for entry in item_a.negative_evidence)
        assert _SHA256_RE.fullmatch(item_a.evidence_digest_sha256)
        assert item_a.evidence_digest_sha256 != _ZERO_SHA256
        assert item_a.evidence_digest_sha256 == item_b.evidence_digest_sha256

    # RC-LAB-001 executado com reprodutibilidade determinística
    assert bundle_a.rc_lab_001 is not None
    assert bundle_b.rc_lab_001 is not None
    assert bundle_a.rc_lab_001.lab_id == "RC-LAB-001"
    assert bundle_a.rc_lab_001.linear_status == "FALSIFIED"
    assert bundle_a.rc_lab_001.quadratic_status == "VERIFIED_IN_SCOPE"
    assert _SHA256_RE.fullmatch(bundle_a.rc_lab_001.report_sha256)
    assert bundle_a.rc_lab_001.report_sha256 == bundle_b.rc_lab_001.report_sha256

    # Nunca forja revisão externa independente assinada
    assert bundle_a.external_independent_review is None


def test_evaluate_readiness_promotes_all_25_criteria_to_tested_without_freeze() -> None:
    """Bundle coletado promove RC-AC01..RC-AC25 a TESTED e mantém FREEZE_NOT_AUTHORIZED."""
    bundle = collect_behavioral_evidence(seed=42)
    report = evaluate_readiness(evidence=bundle)

    assert len(report.checks) == 25
    assert all(check.status is ComplianceStatus.TESTED for check in report.checks)
    assert report.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    assert any("Revisão externa independente" in reason for reason in report.blocking_reasons)


def test_cli_collect_evidence_and_export_evidence_run_suite(tmp_path: Path) -> None:
    """CLI `collect-evidence` e `export-evidence --run-suite` geram artefatos canônicos válidos."""
    bundle_path = tmp_path / "rc_bundle.json"
    exported_from_file = tmp_path / "rc_exported_from_file.json"
    exported_run_suite = tmp_path / "rc_exported_run_suite.json"

    # 1. collect-evidence -> arquivo de bundle
    rc_collect = main(["collect-evidence", "--seed", "42", "--output", str(bundle_path)])
    assert rc_collect == EXIT_OK
    assert bundle_path.is_file()

    # 2. export-evidence --evidence <bundle> -> JSON do gate
    rc_export_file = main(
        [
            "export-evidence",
            "--evidence",
            str(bundle_path),
            "--output",
            str(exported_from_file),
        ]
    )
    assert rc_export_file == EXIT_OK
    assert exported_from_file.is_file()

    # 3. export-evidence --run-suite -> JSON do gate diretamente
    rc_export_suite = main(
        [
            "export-evidence",
            "--run-suite",
            "--seed",
            "42",
            "--output",
            str(exported_run_suite),
        ]
    )
    assert rc_export_suite == EXIT_OK
    assert exported_run_suite.is_file()

    payload_file = json.loads(exported_from_file.read_text(encoding="utf-8"))
    payload_suite = json.loads(exported_run_suite.read_text(encoding="utf-8"))
    assert payload_file == payload_suite

    # Estrutura canônica compatível com check_reality_compiler_gate.py
    assert payload_suite["schema_version"] == "arkhe-reality-compiler-gate/v1"
    assert "external_independent_review" not in payload_suite
    assert len(payload_suite["subsystems"]) == 12
    assert len(payload_suite["invariants"]) == 16
    assert len(payload_suite["tests"]) == 16
    assert len(payload_suite["acceptance_criteria"]) == 25

    for sub_status in payload_suite["subsystems"].values():
        assert sub_status == "TESTED"
    for inv in payload_suite["invariants"].values():
        assert inv["status"] == "TESTED"
        assert inv["positive_evidence"]
        assert inv["negative_evidence"]
    for test_status in payload_suite["tests"].values():
        assert test_status == "TESTED"
    for ac_status in payload_suite["acceptance_criteria"].values():
        assert ac_status == "TESTED"

    # 4. Fail-closed: combinar --run-suite e --evidence na mesma invocação é rejeitado
    rc_conflict = main(
        [
            "export-evidence",
            "--run-suite",
            "--evidence",
            str(bundle_path),
            "--output",
            str(tmp_path / "should_not_exist.json"),
        ]
    )
    assert rc_conflict == EXIT_EPISTEMIC_OR_GATE_REJECTED


def test_dedicated_probes_cover_rc_t009_rc_t014_rc_t015_rc_t016() -> None:
    """Confirma evidência positiva e negativa dedicada para RC-T009, RC-T014, RC-T015 e RC-T016."""
    bundle = collect_behavioral_evidence(seed=42)
    by_test = {item.test_id: item for item in bundle.test_executions}

    for test_id, inv_id in (
        ("RC-T009", "RC-I09"),
        ("RC-T014", "RC-I14"),
        ("RC-T015", "RC-I15"),
        ("RC-T016", "RC-I16"),
    ):
        item = by_test[test_id]
        assert item.invariant_id == inv_id
        assert item.passed is True
        assert item.positive_evidence
        assert all(entry.strip() for entry in item.positive_evidence)
        assert item.negative_evidence
        assert all(entry.strip() for entry in item.negative_evidence)
        assert _SHA256_RE.fullmatch(item.evidence_digest_sha256)


def test_canonical_collector_emits_rc_ac21_claims_from_rc_t003_and_exports_for_gate() -> None:
    """Coletor emite rc_ac21_claims reais do probe RC-T003 (FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY)."""
    bundle_a = collect_behavioral_evidence(seed=42)
    bundle_b = collect_behavioral_evidence(seed=42)

    assert bundle_a.rc_ac21_claims != ()
    assert len(bundle_a.rc_ac21_claims) >= 1
    assert bundle_a.rc_ac21_claims == bundle_b.rc_ac21_claims

    claim = bundle_a.rc_ac21_claims[0]
    assert set(claim.keys()) == _ALLOWED_RC_AC21_CLAIM_KEYS
    assert claim["claim_id"] == "rc-t003-formal-software-proof-only-seed-42"
    assert claim["proof_kind"] == "FORMAL_SOFTWARE_PROOF_ONLY"
    assert claim["claimed_validity"] == "FORMAL_SOFTWARE_PROOF_ONLY"
    assert claim["claimed_validity"] != "EMPIRICAL_VALIDITY"
    assert claim["provenance"] == "in_memory_simulation"
    assert claim["tau_status"] == "DERIVADO"
    assert claim["attestation_digest"] is None
    assert claim["lesion_mode"] == "none"

    exported = export_gate_evidence(evidence=bundle_a)
    assert len(exported["rc_ac21_claims"]) == len(bundle_a.rc_ac21_claims)
    assert exported["rc_ac21_claims"][0] == dict(claim)

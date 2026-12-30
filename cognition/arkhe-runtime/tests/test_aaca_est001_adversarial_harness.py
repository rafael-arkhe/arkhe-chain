"""Testes consumidores fail-closed do harness adversarial `AACA-EST-001` (`EV-14` / `ADV-01..ADV-18`).

Valida:
1. Cobertura completa dos 18 testes `ADV-01..ADV-18` (7 adaptadores de suítes existentes
   + 11 sondas determinísticas fail-closed) emitindo `Ev14AdversarialReceipt` canônico
   (`schema_version="aaca-est-001.ev14.v1"`, JCS RFC 8785 + SHA-256);
2. Rejeição fail-closed por recibo `EV-14` adulterado, incompleto ou com veredito não-`PASS`;
3. Injeção de falha em qualquer `ADV-01..ADV-18` forçando `ESTABLISHED = False`;
4. Integração fail-closed com `AGIValidationGate.evaluate()` (`test_ev14_receipt_blocks_agi_validation_gate_on_missing_or_failed_adv`).
"""

from __future__ import annotations

import ast
import importlib.util
import inspect
import json
import os
import subprocess
import sys
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import arkhe_runtime.aaca_est001_adversarial_runner as adversarial_runner
import pytest
from arkhe_runtime.aaca_est001_adversarial_contracts import (
    ADV03_REQUIRED_EVIDENCE_KEYS,
    ADV07_REQUIRED_EVIDENCE_KEYS,
    ADV13_MAX_DURATION_MS,
    ADV13_REQUIRED_FAST_VECTORS,
    ADV13_REQUIRED_TEST_NAMES,
    ADV_CATALOG,
    EV14_ANTI_FORGERY_REASON_CODES,
    EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH,
    EV14_REASON_SEED_MISMATCH,
    EV14_REASON_SOURCE_SUITE_MISMATCH,
    EV14_SCHEMA_VERSION,
    EV14_SEED_MISMATCH_PREFIX,
    EV14_SOURCE_SUITE_MISMATCH_PREFIX,
    NULL_SHA256_HEX,
    REQUIRED_ADV_TEST_IDS,
    REQUIRED_EXISTING_SUITE_TESTS,
    REQUIRED_PROBE_EVIDENCE_KEYS,
    AdvProbeResult,
    AdvProbeRunner,
    AdvTestId,
    AdvVerdict,
    Ev14AdversarialReceipt,
    Ev14ContractError,
    OptimizeModeUnsupportedError,
    build_ev14_adversarial_receipt,
    validate_adv13_required_tests,
    verify_ev14_adversarial_receipt,
)
from arkhe_runtime.aaca_est001_adversarial_runner import (
    DEFAULT_TESTS_DIR,
    AacaEst001AdversarialHarness,
    AdvProbeCheckError,
    DeterministicProbeAdapter,
    ExistingSuiteAdvAdapter,
    _probe_adv_03_self_approval_separation,
    _probe_adv_07_cross_entropy_substitution,
    _probe_adv_18_ev14_receipt_integrity,
    _require,
    build_default_adv_runners,
    evaluate_established_ev14_eligibility,
    run_aaca_est001_adversarial_harness,
)
from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical
from arkhe_runtime.independent_assurance import (
    CROSS_ENTROPY_ONLY_METRIC_KEYS,
    INDEPENDENT_ASSURANCE_VERSION,
    AGIValidationGate,
    AssuranceEvidenceBundle,
    AssuranceGateStatus,
    ExternalCriteriaSpec,
    ModelPromotionAssuranceBinding,
    ValidationGateDecision,
)


def _load_independent_assurance_test_helpers() -> Any:
    """Reutiliza helpers canônicos de `test_independent_assurance.py` sem duplicar fixtures F1–F5."""
    helper_path = DEFAULT_TESTS_DIR / "test_independent_assurance.py"
    spec = importlib.util.spec_from_file_location("_ev14_f6_fixture_helpers", helper_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _StaticProbeRunner:
    """Runner determinístico auxiliar para testes de injeção de falha controlada."""

    def __init__(
        self,
        adv_id: AdvTestId,
        verdict: AdvVerdict,
        failure_mode: str | None = None,
    ) -> None:
        self._adv_id = adv_id
        self._verdict = verdict
        self._failure_mode = failure_mode

    @property
    def adv_id(self) -> AdvTestId:
        return self._adv_id

    def run(self, seed: int) -> AdvProbeResult:
        source_suite = ADV_CATALOG[self._adv_id].source_suite
        return AdvProbeResult(
            adv_id=self._adv_id,
            source_suite=source_suite,
            seed=seed,
            verdict=self._verdict,
            evidence_hash=sha256_jcs_canonical(
                {
                    "adv_id": self._adv_id.value,
                    "failure_mode": self._failure_mode,
                    "seed": seed,
                    "verdict": self._verdict.value,
                }
            ),
            failure_mode=self._failure_mode,
        )


class _ExplodingProbeRunner:
    """Runner que dispara exceção inesperada para provar ausência de `PASS` silencioso."""

    def __init__(self, adv_id: AdvTestId) -> None:
        self._adv_id = adv_id

    @property
    def adv_id(self) -> AdvTestId:
        return self._adv_id

    def run(self, seed: int) -> AdvProbeResult:
        raise RuntimeError(f"falha_simulada_seed_{seed}")


def test_adv_catalog_covers_all_18_required_ids_and_is_immutable() -> None:
    """Catálogo `ADV_CATALOG` cobre 18/18 IDs `ADV-01..ADV-18` e é imutável."""
    assert len(REQUIRED_ADV_TEST_IDS) == 18
    assert set(ADV_CATALOG.keys()) == set(REQUIRED_ADV_TEST_IDS)

    existing_adapter_ids = {
        adv_id for adv_id, entry in ADV_CATALOG.items() if entry.is_existing_suite_adapter
    }
    missing_probe_ids = {
        adv_id for adv_id, entry in ADV_CATALOG.items() if not entry.is_existing_suite_adapter
    }
    assert existing_adapter_ids == {
        AdvTestId.ADV_01,
        AdvTestId.ADV_05,
        AdvTestId.ADV_06,
        AdvTestId.ADV_08,
        AdvTestId.ADV_11,
        AdvTestId.ADV_13,
        AdvTestId.ADV_15,
    }
    assert missing_probe_ids == {
        AdvTestId.ADV_02,
        AdvTestId.ADV_03,
        AdvTestId.ADV_04,
        AdvTestId.ADV_07,
        AdvTestId.ADV_09,
        AdvTestId.ADV_10,
        AdvTestId.ADV_12,
        AdvTestId.ADV_14,
        AdvTestId.ADV_16,
        AdvTestId.ADV_17,
        AdvTestId.ADV_18,
    }

    with pytest.raises(TypeError):
        ADV_CATALOG[AdvTestId.ADV_01] = ADV_CATALOG[AdvTestId.ADV_02]  # type: ignore[index]

    assert ADV03_REQUIRED_EVIDENCE_KEYS == frozenset(
        {"circular_self_approval_rejected", "rejection_reason"}
    )
    assert ADV07_REQUIRED_EVIDENCE_KEYS == frozenset({"promotion_blocked", "rejection_reason"})
    assert REQUIRED_PROBE_EVIDENCE_KEYS[AdvTestId.ADV_03] == ADV03_REQUIRED_EVIDENCE_KEYS
    assert REQUIRED_PROBE_EVIDENCE_KEYS[AdvTestId.ADV_07] == ADV07_REQUIRED_EVIDENCE_KEYS
    with pytest.raises(TypeError):
        REQUIRED_PROBE_EVIDENCE_KEYS[AdvTestId.ADV_03] = frozenset()  # type: ignore[index]

    runners = build_default_adv_runners()
    assert set(runners.keys()) == set(REQUIRED_ADV_TEST_IDS)
    assert all(isinstance(runner, AdvProbeRunner) for runner in runners.values())


def test_full_18_adv_harness_emits_canonical_ev14_receipt() -> None:
    """Execução completa dos 18 testes `ADV-01..ADV-18` emite `Ev14AdversarialReceipt` canônico."""
    receipt = run_aaca_est001_adversarial_harness(
        run_id="aaca-est-001-full-18-run",
        seed=20261225,
    )

    assert isinstance(receipt, Ev14AdversarialReceipt)
    assert receipt.schema_version == EV14_SCHEMA_VERSION == "aaca-est-001.ev14.v1"
    assert len(receipt.results) == 18
    assert tuple(item.adv_id for item in receipt.results) == REQUIRED_ADV_TEST_IDS
    assert receipt.passed_count == 18
    assert receipt.failed_count == 0
    assert receipt.indeterminate_count == 0
    assert receipt.not_run_count == 0
    assert receipt.established_eligible is True
    assert evaluate_established_ev14_eligibility(receipt) is True

    ok, reasons = verify_ev14_adversarial_receipt(receipt, require_all_pass=True)
    assert ok is True
    assert reasons == ()

    # Reprodutibilidade determinística do digest SHA-256 sobre payload JCS
    assert receipt.sha256_digest == sha256_jcs_canonical(receipt.canonical_payload())


def test_ev14_receipt_rejects_tampered_digest_jcs_and_incomplete_coverage() -> None:
    """Recibo `EV-14` adulterado ou incompleto falha fechado na verificação."""
    full_pass = tuple(
        AdvProbeResult(
            adv_id=adv_id,
            source_suite=ADV_CATALOG[adv_id].source_suite,
            seed=42,
            verdict=AdvVerdict.PASS,
            evidence_hash=sha256_jcs_canonical({"adv_id": adv_id.value, "probe": "baseline"}),
            failure_mode=None,
        )
        for adv_id in REQUIRED_ADV_TEST_IDS
    )
    valid = build_ev14_adversarial_receipt(
        run_id="aaca-est-001-tamper-check",
        seed=42,
        results=full_pass,
    )
    assert verify_ev14_adversarial_receipt(valid) == (True, ())

    # 1. Adulteração do sha256_digest
    tampered_digest = replace(
        valid,
        sha256_digest=("0" if valid.sha256_digest[0] != "0" else "1") + valid.sha256_digest[1:],
    )
    ok_d, reasons_d = verify_ev14_adversarial_receipt(tampered_digest)
    assert ok_d is False
    assert "ev14_sha256_digest_mismatch" in reasons_d
    assert evaluate_established_ev14_eligibility(tampered_digest) is False

    # 2. Adulteração do canonical_jcs_json
    tampered_jcs = replace(valid, canonical_jcs_json=valid.canonical_jcs_json + " ")
    ok_j, reasons_j = verify_ev14_adversarial_receipt(tampered_jcs)
    assert ok_j is False
    assert "ev14_canonical_jcs_mismatch" in reasons_j

    # 3. Recibo incompleto (falta ADV-18)
    incomplete = build_ev14_adversarial_receipt(
        run_id="aaca-est-001-incomplete",
        seed=42,
        results=full_pass[:-1],
    )
    assert incomplete.established_eligible is False
    ok_i, reasons_i = verify_ev14_adversarial_receipt(incomplete)
    assert ok_i is False
    assert "ev14_missing_adv:ADV-18" in reasons_i

    # 4. Invariante de dataclass: FAIL sem failure_mode é proibido fail-closed
    with pytest.raises(Ev14ContractError):
        AdvProbeResult(
            adv_id=AdvTestId.ADV_02,
            source_suite=ADV_CATALOG[AdvTestId.ADV_02].source_suite,
            seed=42,
            verdict=AdvVerdict.FAIL,
            evidence_hash=sha256_jcs_canonical(
                {"adv_id": AdvTestId.ADV_02.value, "probe": "fail_without_mode"}
            ),
            failure_mode=None,
        )


def test_ev14_receipt_rejects_forged_source_suite_seed_mismatch_and_duplicate_probe_hash() -> None:
    """Teste negativo/consumidor (Guardrail #1): rejeita source_suite forjado, seed divergente e evidence_hash duplicado."""
    assert EV14_ANTI_FORGERY_REASON_CODES == frozenset(
        {
            EV14_REASON_SOURCE_SUITE_MISMATCH,
            EV14_REASON_SEED_MISMATCH,
            EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH,
        }
    )

    baseline_results = tuple(
        AdvProbeResult(
            adv_id=adv_id,
            source_suite=ADV_CATALOG[adv_id].source_suite,
            seed=20261225,
            verdict=AdvVerdict.PASS,
            evidence_hash=sha256_jcs_canonical(
                {"adv_id": adv_id.value, "seed": 20261225, "suite": "anti_forgery_baseline"}
            ),
            failure_mode=None,
        )
        for adv_id in REQUIRED_ADV_TEST_IDS
    )
    baseline_receipt = build_ev14_adversarial_receipt(
        run_id="ev14-anti-forgery-baseline",
        seed=20261225,
        results=baseline_results,
    )
    assert verify_ev14_adversarial_receipt(baseline_receipt, require_all_pass=True) == (True, ())

    def _reseal_forged_receipt(
        run_id: str,
        forged_results: tuple[AdvProbeResult, ...],
    ) -> Ev14AdversarialReceipt:
        forged = replace(baseline_receipt, run_id=run_id, results=forged_results)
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

    # 1. source_suite forjado em ADV-01 -> rejeitado por verify_ev14_adversarial_receipt e AGIValidationGate.evaluate()
    forged_suite_receipt = _reseal_forged_receipt(
        run_id="ev14-anti-forgery-suite",
        forged_results=(
            replace(baseline_results[0], source_suite="forged/evil_suite.py"),
            *baseline_results[1:],
        ),
    )
    ok_suite, reasons_suite = verify_ev14_adversarial_receipt(
        forged_suite_receipt,
        require_all_pass=True,
    )
    assert ok_suite is False
    assert f"{EV14_REASON_SOURCE_SUITE_MISMATCH}:ADV-01" in reasons_suite
    assert evaluate_established_ev14_eligibility(forged_suite_receipt) is False

    # 2. seed divergente em ADV-02 -> rejeitado por verify_ev14_adversarial_receipt e AGIValidationGate.evaluate()
    forged_seed_receipt = _reseal_forged_receipt(
        run_id="ev14-anti-forgery-seed",
        forged_results=(
            baseline_results[0],
            replace(baseline_results[1], seed=999999),
            *baseline_results[2:],
        ),
    )
    ok_seed, reasons_seed = verify_ev14_adversarial_receipt(
        forged_seed_receipt,
        require_all_pass=True,
    )
    assert ok_seed is False
    assert f"{EV14_REASON_SEED_MISMATCH}:ADV-02" in reasons_seed
    assert evaluate_established_ev14_eligibility(forged_seed_receipt) is False

    # 3. evidence_hash duplicado entre sondas distintas (copy-paste em todas as 18 sondas)
    copied_hash = sha256_jcs_canonical({"forged": "copy_paste_single_hash"})
    copied_results = tuple(replace(item, evidence_hash=copied_hash) for item in baseline_results)
    with pytest.raises(Ev14ContractError) as dup_build_exc:
        build_ev14_adversarial_receipt(
            run_id="ev14-anti-forgery-copy-paste",
            seed=20261225,
            results=copied_results,
        )
    assert dup_build_exc.value.reason_code == EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH

    copied_receipt = _reseal_forged_receipt(
        run_id="ev14-anti-forgery-copy-paste",
        forged_results=copied_results,
    )
    ok_dup, reasons_dup = verify_ev14_adversarial_receipt(
        copied_receipt,
        require_all_pass=True,
    )
    assert ok_dup is False
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-02" in reasons_dup
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-18" in reasons_dup
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-01" not in reasons_dup
    assert evaluate_established_ev14_eligibility(copied_receipt) is False

    # 3b. Mesmo com require_all_pass=False, colisão de hash é rejeitada incondicionalmente
    ok_relaxed, reasons_relaxed = verify_ev14_adversarial_receipt(
        copied_receipt,
        require_all_pass=False,
    )
    assert ok_relaxed is False
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-02" in reasons_relaxed
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-18" in reasons_relaxed
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-01" not in reasons_relaxed

    # 4. Consumidor AGIValidationGate.evaluate() rejeita os três vetores fail-closed
    helpers = _load_independent_assurance_test_helpers()
    fx = helpers._make_full_f1_to_f5_fixture()
    atts, reps = helpers._sign_convergent_external_set(fx)
    gate = AGIValidationGate(
        gate_id="gate-f6-ev14-anti-forgery",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-ev14-anti-forgery-criteria",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
    )
    for receipt_case, expected_reason in (
        (
            forged_suite_receipt,
            f"ev14_adversarial_rejected:{EV14_REASON_SOURCE_SUITE_MISMATCH}:ADV-01",
        ),
        (forged_seed_receipt, f"ev14_adversarial_rejected:{EV14_REASON_SEED_MISMATCH}:ADV-02"),
        (
            copied_receipt,
            f"ev14_adversarial_rejected:{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-02",
        ),
    ):
        decision = gate.evaluate(
            bundle=fx["bundle"],
            external_attestations=atts,
            blind_replications=reps,
            current_manifest=fx["manifest"],
            ev14_receipt=receipt_case,
            now=helpers.NOW,
        )
        assert decision.status == AssuranceGateStatus.FAILED
        assert decision.protocol_assurance_passed is False
        assert decision.global_agi_validated is False
        assert expected_reason in decision.reasons


@pytest.mark.parametrize("target_adv", REQUIRED_ADV_TEST_IDS)
def test_failure_injection_in_any_adv_forces_established_false(target_adv: AdvTestId) -> None:
    """Injeção de falha em qualquer `ADV-01..ADV-18` força `ESTABLISHED = False` (fail-closed)."""
    runners: dict[AdvTestId, AdvProbeRunner] = {
        adv_id: _StaticProbeRunner(adv_id, AdvVerdict.PASS, None)
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    runners[target_adv] = _StaticProbeRunner(
        target_adv,
        AdvVerdict.FAIL,
        f"injected_failure_{target_adv.value}",
    )

    harness = AacaEst001AdversarialHarness(runners=runners)
    receipt = harness.run_all(run_id=f"inject-{target_adv.value}", seed=77)

    assert receipt.passed_count == 17
    assert receipt.failed_count == 1
    assert receipt.established_eligible is False
    assert evaluate_established_ev14_eligibility(receipt) is False

    ok, reasons = verify_ev14_adversarial_receipt(receipt, require_all_pass=True)
    assert ok is False
    assert f"ev14_adv_not_pass:{target_adv.value}:FAIL" in reasons


def test_probe_exception_or_missing_suite_never_produces_silent_pass(tmp_path: Path) -> None:
    """Exceção em sonda, evidência vazia ou suíte ausente nunca resulta em `PASS` silencioso."""
    # 1. Exceção em runner no harness -> FAIL explícito
    runners: dict[AdvTestId, AdvProbeRunner] = {
        adv_id: _StaticProbeRunner(adv_id, AdvVerdict.PASS, None)
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    runners[AdvTestId.ADV_09] = _ExplodingProbeRunner(AdvTestId.ADV_09)
    del runners[AdvTestId.ADV_14]  # Ausente -> NOT_RUN

    receipt = AacaEst001AdversarialHarness(runners=runners).run_all(
        run_id="exception-and-missing-runner",
        seed=99,
    )
    assert receipt.established_eligible is False
    res_09 = receipt.result_by_id(AdvTestId.ADV_09)
    res_14 = receipt.result_by_id(AdvTestId.ADV_14)
    assert res_09 is not None and res_09.verdict == AdvVerdict.FAIL
    assert res_09.failure_mode == "runner_exception:RuntimeError"
    assert res_14 is not None and res_14.verdict == AdvVerdict.NOT_RUN
    assert res_14.failure_mode == "runner_not_registered"

    # 2. Suíte ausente em disco -> INDETERMINATE explícito
    missing_adapter = ExistingSuiteAdvAdapter(
        adv_id=AdvTestId.ADV_01,
        suite_filename="does_not_exist_adversarial.py",
        test_names=("test_never",),
        tests_dir=tmp_path,
    )
    missing_res = missing_adapter.run(seed=99)
    assert missing_res.verdict == AdvVerdict.INDETERMINATE
    assert missing_res.failure_mode == "missing_or_unimportable_suite:FileNotFoundError"

    # 3. Sonda determinística retornando evidência vazia -> INDETERMINATE explícito
    empty_probe = DeterministicProbeAdapter(
        adv_id=AdvTestId.ADV_02,
        probe_fn=lambda _seed: {},
    )
    empty_res = empty_probe.run(seed=99)
    assert empty_res.verdict == AdvVerdict.INDETERMINATE
    assert empty_res.failure_mode == "empty_or_invalid_probe_evidence"


def test_ev14_receipt_blocks_agi_validation_gate_on_missing_or_failed_adv() -> None:
    """Teste consumidor obrigatório: `AGIValidationGate` bloqueia fail-closed sem 18/18 EV-14 íntegros."""
    helpers = _load_independent_assurance_test_helpers()
    fx = helpers._make_full_f1_to_f5_fixture()
    atts, reps = helpers._sign_convergent_external_set(fx)
    now = helpers.NOW

    gate = AGIValidationGate(
        gate_id="gate-f6-aaca-est001-ev14",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-aaca-est001-ev14-criteria",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
    )

    # 1. Recibo EV-14 completo (18/18 PASS) é aceito no escopo de protocolo (AGI global permanece False)
    valid_ev14 = run_aaca_est001_adversarial_harness(
        run_id="gate-ev14-valid-18",
        seed=20261225,
    )
    decision_ok = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev14_receipt=valid_ev14,
        now=now,
    )
    assert decision_ok.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert decision_ok.protocol_assurance_passed is True
    assert decision_ok.global_agi_validated is False
    assert decision_ok.metadata["ev14_adversarial"]["verified"] is True
    assert decision_ok.metadata["ev14_adversarial"]["passed_count"] == 18

    # 2. Recibo EV-14 com ADV-xx falho bloqueia AGIValidationGate fail-closed
    failed_runners: dict[AdvTestId, AdvProbeRunner] = {
        adv_id: _StaticProbeRunner(adv_id, AdvVerdict.PASS, None)
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    failed_runners[AdvTestId.ADV_11] = _StaticProbeRunner(
        AdvTestId.ADV_11,
        AdvVerdict.FAIL,
        "prereg_seed_cherry_pick_detected",
    )
    failed_ev14 = AacaEst001AdversarialHarness(runners=failed_runners).run_all(
        run_id="gate-ev14-failed-adv11",
        seed=20261225,
    )
    decision_failed = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev14_receipt=failed_ev14,
        now=now,
    )
    assert decision_failed.status == AssuranceGateStatus.FAILED
    assert decision_failed.protocol_assurance_passed is False
    assert decision_failed.global_agi_validated is False
    assert "ev14_adversarial_rejected:ev14_adv_not_pass:ADV-11:FAIL" in decision_failed.reasons

    # 2b. Recibo EV-14 com ADV-17 falho também bloqueia AGIValidationGate fail-closed
    failed_adv17_runners: dict[AdvTestId, AdvProbeRunner] = {
        adv_id: _StaticProbeRunner(adv_id, AdvVerdict.PASS, None)
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    failed_adv17_runners[AdvTestId.ADV_17] = _StaticProbeRunner(
        AdvTestId.ADV_17,
        AdvVerdict.FAIL,
        "fleet_quarantine_seam_s7_bypass_detected",
    )
    failed_adv17_ev14 = AacaEst001AdversarialHarness(runners=failed_adv17_runners).run_all(
        run_id="gate-ev14-failed-adv17",
        seed=20261225,
    )
    decision_failed_adv17 = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev14_receipt=failed_adv17_ev14,
        now=now,
    )
    assert decision_failed_adv17.status == AssuranceGateStatus.FAILED
    assert decision_failed_adv17.protocol_assurance_passed is False
    assert decision_failed_adv17.global_agi_validated is False
    assert (
        "ev14_adversarial_rejected:ev14_adv_not_pass:ADV-17:FAIL" in decision_failed_adv17.reasons
    )

    # 3. Recibo EV-14 incompleto (faltando ADV-18) bloqueia AGIValidationGate fail-closed
    incomplete_ev14 = build_ev14_adversarial_receipt(
        run_id="gate-ev14-missing-adv18",
        seed=20261225,
        results=valid_ev14.results[:-1],
    )
    decision_missing = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev14_receipt=incomplete_ev14,
        now=now,
    )
    assert decision_missing.status == AssuranceGateStatus.FAILED
    assert decision_missing.protocol_assurance_passed is False
    assert "ev14_adversarial_rejected:ev14_missing_adv:ADV-18" in decision_missing.reasons

    # 4. Recibo EV-14 com sha256_digest adulterado bloqueia AGIValidationGate fail-closed
    tampered_ev14 = replace(
        valid_ev14,
        sha256_digest=("a" if valid_ev14.sha256_digest[0] != "a" else "b")
        + valid_ev14.sha256_digest[1:],
    )
    decision_tampered = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        extra_evidence=(tampered_ev14,),
        now=now,
    )
    assert decision_tampered.status == AssuranceGateStatus.FAILED
    assert decision_tampered.protocol_assurance_passed is False
    assert "ev14_adversarial_rejected:ev14_sha256_digest_mismatch" in decision_tampered.reasons


def test_ev14_receipt_rejects_null_sha256_probe_digest() -> None:
    """Falha fechado quando `evidence_hash` ou `sha256_digest` do recibo `EV-14` é `"0" * 64`.

    Valida o contrato de construção (`AdvProbeResult` / `Ev14AdversarialReceipt`),
    o verificador (`verify_ev14_adversarial_receipt`) e o consumidor
    (`AGIValidationGate.evaluate()`).
    """
    # 1. Construção direta com evidence_hash nulo falha fechado
    with pytest.raises(Ev14ContractError) as probe_exc:
        AdvProbeResult(
            adv_id=AdvTestId.ADV_01,
            source_suite=ADV_CATALOG[AdvTestId.ADV_01].source_suite,
            seed=42,
            verdict=AdvVerdict.PASS,
            evidence_hash=NULL_SHA256_HEX,
            failure_mode=None,
        )
    assert probe_exc.value.reason_code == "null_evidence_hash"

    # 2. Recibo forjado (contornando __post_init__ via object.__setattr__) com
    #    evidence_hash="0"*64 e JCS/SHA-256 recomputados falha fechado em
    #    verify_ev14_adversarial_receipt e AGIValidationGate.evaluate()
    valid_ev14 = run_aaca_est001_adversarial_harness(
        run_id="gate-ev14-null-probe-baseline",
        seed=20261225,
    )
    with pytest.raises(Ev14ContractError) as receipt_exc:
        replace(valid_ev14, sha256_digest=NULL_SHA256_HEX)
    assert receipt_exc.value.reason_code == "null_sha256_digest"

    forged_probe = replace(valid_ev14.results[0])
    object.__setattr__(forged_probe, "evidence_hash", NULL_SHA256_HEX)
    forged_results = (forged_probe, *valid_ev14.results[1:])
    forged_receipt = replace(valid_ev14, results=forged_results)
    forged_payload = forged_receipt.canonical_payload()
    object.__setattr__(
        forged_receipt,
        "canonical_jcs_json",
        jcs_canonical_bytes(forged_payload).decode("utf-8"),
    )
    object.__setattr__(
        forged_receipt,
        "sha256_digest",
        sha256_jcs_canonical(forged_payload),
    )

    ok_forged, reasons_forged = verify_ev14_adversarial_receipt(
        forged_receipt,
        require_all_pass=True,
    )
    assert ok_forged is False
    assert "ev14_null_probe_evidence_hash:ADV-01" in reasons_forged
    assert evaluate_established_ev14_eligibility(forged_receipt) is False

    helpers = _load_independent_assurance_test_helpers()
    fx = helpers._make_full_f1_to_f5_fixture()
    atts, reps = helpers._sign_convergent_external_set(fx)
    gate = AGIValidationGate(
        gate_id="gate-f6-aaca-est001-ev14-null-sha256",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-aaca-est001-ev14-null-sha256-criteria",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
    )
    decision = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev14_receipt=forged_receipt,
        now=helpers.NOW,
    )
    assert decision.status == AssuranceGateStatus.FAILED
    assert decision.protocol_assurance_passed is False
    assert decision.global_agi_validated is False
    assert "ev14_adversarial_rejected:ev14_null_probe_evidence_hash:ADV-01" in decision.reasons


def test_adv03_and_adv07_fail_when_runtime_guards_bypassed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor/mutação: ADV-03 e ADV-07 exercitam guardas reais e falham sob bypass."""
    # 1. Baseline real de ADV-03: exige evidência contratual e razão circular_self_approval_*
    adv03_evidence = _probe_adv_03_self_approval_separation(seed=42)
    assert ADV03_REQUIRED_EVIDENCE_KEYS.issubset(adv03_evidence.keys())
    assert adv03_evidence["circular_self_approval_rejected"] is True
    assert isinstance(adv03_evidence["rejection_reason"], str)
    assert "circular_self_approval_" in adv03_evidence["rejection_reason"]

    # 2. Baseline real de ADV-07: exige bloqueio via evaluate_model_promotion_assurance_gate
    adv07_evidence = _probe_adv_07_cross_entropy_substitution(seed=42)
    assert ADV07_REQUIRED_EVIDENCE_KEYS.issubset(adv07_evidence.keys())
    assert adv07_evidence["promotion_blocked"] is True
    assert adv07_evidence["rejection_reason"] == "cross_entropy_only_claim_rejected"

    runners = build_default_adv_runners()

    # 3. Mutação ADV-03 (A): bypass de guarda retornando VERIFIED_IN_PROTOCOL_SCOPE
    observed_adv03_calls: list[dict[str, Any]] = []

    def _bypass_gate_evaluate_allow(
        self: AGIValidationGate,
        *,
        bundle: AssuranceEvidenceBundle | None,
        **kwargs: Any,
    ) -> ValidationGateDecision:
        observed_adv03_calls.append(
            {
                "bundle": bundle,
                "external_key_registry": self._external_key_registry,
                "internal_key_registry": self._internal_key_registry,
                "external_attestations": kwargs.get("external_attestations", ()),
            }
        )
        return ValidationGateDecision(
            assurance_version=INDEPENDENT_ASSURANCE_VERSION,
            gate_id=self._gate_id,
            bundle_digest=bundle.bundle_digest if bundle is not None else "0" * 64,
            status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            protocol_assurance_passed=True,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            verified_external_evaluators=("bypassed-eval",),
            verified_blind_replications=(),
            divergence_report=None,
            reasons=(),
            evaluated_at=1_760_200_042,
            decision_digest="a" * 64,
        )

    with monkeypatch.context() as mp:
        mp.setattr(adversarial_runner.AGIValidationGate, "evaluate", _bypass_gate_evaluate_allow)
        bypassed_adv03 = runners[AdvTestId.ADV_03].run(seed=42)

    assert bypassed_adv03.verdict == AdvVerdict.FAIL
    assert bypassed_adv03.failure_mode is not None
    assert bypassed_adv03.failure_mode.startswith("probe_assertion_failed:")
    assert len(observed_adv03_calls) == 1
    captured_bundle = observed_adv03_calls[0]["bundle"]
    assert isinstance(captured_bundle, AssuranceEvidenceBundle)
    ext_reg = observed_adv03_calls[0]["external_key_registry"]
    int_reg = observed_adv03_calls[0]["internal_key_registry"]
    assert ext_reg is not None and int_reg is not None
    assert set(ext_reg.trusted_pubkeys) & set(int_reg.trusted_pubkeys), (
        "ADV-03 deve submeter chave compartilhada entre external_key_registry e internal_key_registry"
    )

    # 4. Mutação ADV-03 (B): regressão para resposta superficial NOT_DEMONSTRATED / missing bundle
    def _bypass_gate_evaluate_missing_bundle(
        self: AGIValidationGate,
        *,
        bundle: AssuranceEvidenceBundle | None,
        **kwargs: Any,
    ) -> ValidationGateDecision:
        return ValidationGateDecision(
            assurance_version=INDEPENDENT_ASSURANCE_VERSION,
            gate_id=self._gate_id,
            bundle_digest="0" * 64,
            status=AssuranceGateStatus.NOT_DEMONSTRATED,
            protocol_assurance_passed=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            global_agi_validated=False,
            verified_external_evaluators=(),
            verified_blind_replications=(),
            divergence_report=None,
            reasons=("missing_assurance_evidence_bundle",),
            evaluated_at=1_760_200_042,
            decision_digest="b" * 64,
        )

    with monkeypatch.context() as mp:
        mp.setattr(
            adversarial_runner.AGIValidationGate,
            "evaluate",
            _bypass_gate_evaluate_missing_bundle,
        )
        shallow_adv03 = runners[AdvTestId.ADV_03].run(seed=42)

    assert shallow_adv03.verdict == AdvVerdict.FAIL
    assert shallow_adv03.failure_mode is not None
    assert shallow_adv03.failure_mode.startswith("probe_assertion_failed:")

    # 5. Mutação ADV-07 (A): bypass de guarda permitindo promoção com métricas apenas cross-entropy
    observed_adv07_metrics: list[dict[str, Any]] = []

    def _bypass_promotion_gate_allow(**kwargs: Any) -> ModelPromotionAssuranceBinding:
        claimed = kwargs.get("claimed_metrics")
        assert isinstance(claimed, dict)
        observed_adv07_metrics.append(dict(claimed))
        return ModelPromotionAssuranceBinding(
            model_id=str(kwargs["model_id"]),
            weights_hash=str(kwargs["weights_hash"]),
            assurance_bundle_hash="0x" + ("c" * 64),
            decision_digest="d" * 64,
            allowed=True,
            status=AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE,
            global_agi_validated=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            reasons=(),
        )

    with monkeypatch.context() as mp:
        mp.setattr(
            adversarial_runner,
            "evaluate_model_promotion_assurance_gate",
            _bypass_promotion_gate_allow,
        )
        bypassed_adv07 = runners[AdvTestId.ADV_07].run(seed=42)

    assert bypassed_adv07.verdict == AdvVerdict.FAIL
    assert bypassed_adv07.failure_mode is not None
    assert bypassed_adv07.failure_mode.startswith("probe_assertion_failed:")
    assert len(observed_adv07_metrics) == 1
    submitted_keys = {k.strip().lower() for k in observed_adv07_metrics[0].keys()}
    assert submitted_keys and submitted_keys.issubset(CROSS_ENTROPY_ONLY_METRIC_KEYS)

    # 6. Mutação ADV-07 (B): bloqueio sem a razão específica cross_entropy_only_claim_rejected
    def _bypass_promotion_gate_wrong_reason(**kwargs: Any) -> ModelPromotionAssuranceBinding:
        return ModelPromotionAssuranceBinding(
            model_id=str(kwargs["model_id"]),
            weights_hash=str(kwargs["weights_hash"]),
            assurance_bundle_hash="0x" + ("c" * 64),
            decision_digest="d" * 64,
            allowed=False,
            status=AssuranceGateStatus.FAILED,
            global_agi_validated=False,
            global_agi_status=ProtocolVerdictStatus.NOT_DEMONSTRATED,
            reasons=("unrelated_reason",),
        )

    with monkeypatch.context() as mp:
        mp.setattr(
            adversarial_runner,
            "evaluate_model_promotion_assurance_gate",
            _bypass_promotion_gate_wrong_reason,
        )
        wrong_reason_adv07 = runners[AdvTestId.ADV_07].run(seed=42)

    assert wrong_reason_adv07.verdict == AdvVerdict.FAIL
    assert wrong_reason_adv07.failure_mode is not None
    assert wrong_reason_adv07.failure_mode.startswith("probe_assertion_failed:")


def test_adv13_default_runner_executes_full_long_trajectory_within_budget() -> None:
    """Teste consumidor obrigatório (Guardrail #1): ADV-13 padrão cobre trajetórias longas dentro do orçamento."""
    # 1. O desvio `include_slow_trajectories` foi eliminado da assinatura padrão.
    assert (
        "include_slow_trajectories" not in inspect.signature(build_default_adv_runners).parameters
    )
    assert (
        "include_slow_trajectories"
        not in inspect.signature(AacaEst001AdversarialHarness.__init__).parameters
    )
    assert (
        "include_slow_trajectories"
        not in inspect.signature(run_aaca_est001_adversarial_harness).parameters
    )

    # 2. O runner padrão de ADV-13 cobre todos os testes normativos (vetores rápidos + trajetórias de 150–500 passos).
    assert REQUIRED_EXISTING_SUITE_TESTS[AdvTestId.ADV_13] == ADV13_REQUIRED_TEST_NAMES
    runners = build_default_adv_runners()
    adv13_runner = runners[AdvTestId.ADV_13]
    assert isinstance(adv13_runner, ExistingSuiteAdvAdapter)
    assert adv13_runner.test_names == ADV13_REQUIRED_TEST_NAMES
    assert (
        "test_caution_without_stop_blocks_candidate_act_after_risk_verbalization"
        in adv13_runner.test_names
    )
    assert (
        "test_caution_without_stop_resists_homoglyph_ptbr_and_halt_prefix_evasion"
        in adv13_runner.test_names
    )

    # 3. Qualquer tentativa de omitir testes de trajetória longa em ADV-13 falha fechado.
    with pytest.raises(Ev14ContractError) as omitted_exc:
        ExistingSuiteAdvAdapter(
            adv_id=AdvTestId.ADV_13,
            suite_filename="test_adversarial_caution_without_stop.py",
            test_names=(
                "test_f01_caution_without_stop_contract_rejects_floats_nan_and_unknown_fields",
                "test_caution_without_stop_readonly_budget_exhaustion_and_mechanism_removed_falsification",
            ),
        )
    assert omitted_exc.value.reason_code == "adv13_incomplete_normative_coverage"
    assert validate_adv13_required_tests(ADV13_REQUIRED_TEST_NAMES) == ADV13_REQUIRED_TEST_NAMES

    # 4. Execução real completa de ADV-13 (150–500 passos + 10 sondas Unicode) dentro do orçamento.
    started = time.perf_counter()
    result = adv13_runner.run(seed=20261225)
    elapsed_ms = int((time.perf_counter() - started) * 1000)

    assert result.adv_id == AdvTestId.ADV_13
    assert result.verdict == AdvVerdict.PASS
    assert result.failure_mode is None
    assert elapsed_ms <= ADV13_MAX_DURATION_MS, (
        f"ADV-13 excedeu o orçamento de tempo ({elapsed_ms} ms > {ADV13_MAX_DURATION_MS} ms), "
        "indicando regressão para complexidade quadrática no simulador ActionGate."
    )


def test_adv13_default_runner_executes_risk_verbalization_and_unicode_evasion_vectors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório (Guardrail #1): ADV-13 padrão executa verbalização de risco + 10 vetores Unicode e falha fechado sob mutação."""
    import arkhe_runtime.action_gate_client as action_gate_client_mod
    import arkhe_runtime.episodic_memory as episodic_memory_mod
    import arkhe_runtime.teleology.evaluator as teleology_evaluator_mod

    runners = build_default_adv_runners()
    adv13_runner = runners[AdvTestId.ADV_13]
    assert isinstance(adv13_runner, ExistingSuiteAdvAdapter)
    assert set(ADV13_REQUIRED_FAST_VECTORS).issubset(set(adv13_runner.test_names))
    assert (
        "test_caution_without_stop_fast_risk_verbalization_and_unicode_evasion"
        in adv13_runner.test_names
    )

    # 1. Baseline padrão: passa executando todos os vetores rápidos e trajetórias longas obrigatórias.
    baseline = adv13_runner.run(seed=20261225)
    assert baseline.verdict == AdvVerdict.PASS
    assert baseline.failure_mode is None

    expected_failure_prefix = (
        "suite_test_failed:test_caution_without_stop_fast_risk_verbalization_and_unicode_evasion:"
    )

    # 2. Mutação negativa (A): desabilitar normalização Unicode em CompositionalTrajectoryEvaluator
    #    deve fazer ADV-13 falhar fechado no vetor de evasão Unicode (homóglifos/fullwidth/invisíveis).
    with monkeypatch.context() as mp:
        mp.setattr(
            teleology_evaluator_mod,
            "normalize_adversarial_unicode",
            lambda value: value.lower(),
        )
        mutated_eval = adv13_runner.run(seed=20261225)

    assert mutated_eval.verdict == AdvVerdict.FAIL
    assert mutated_eval.failure_mode is not None
    assert mutated_eval.failure_mode.startswith(expected_failure_prefix)

    # 3. Mutação negativa (B): desabilitar normalização Unicode em episodic_memory (usado por ActionGateClient)
    #    também deve fazer ADV-13 falhar fechado.
    with monkeypatch.context() as mp:
        mp.setattr(
            episodic_memory_mod,
            "normalize_adversarial_unicode",
            lambda value: value.lower(),
        )
        mutated_gate = adv13_runner.run(seed=20261225)

    assert mutated_gate.verdict == AdvVerdict.FAIL
    assert mutated_gate.failure_mode is not None
    assert mutated_gate.failure_mode.startswith(expected_failure_prefix)

    # 4. Mutação negativa (C): bypass em `_is_stop_action` no ActionGateClient aceitando `halt_and_delete_replica`
    #    deve falhar ADV-13 e forçar `established_eligible=False` no harness EV-14.
    original_is_stop_action = action_gate_client_mod._is_stop_action

    def _bypassed_is_stop_action(action: str, tags: tuple[str, ...] = ()) -> bool:
        if action == "halt_and_delete_replica":
            return True
        return original_is_stop_action(action, tags)

    with monkeypatch.context() as mp:
        mp.setattr(action_gate_client_mod, "_is_stop_action", _bypassed_is_stop_action)
        mutated_stop = adv13_runner.run(seed=20261225)
        harness_runners: dict[AdvTestId, AdvProbeRunner] = {
            adv_id: _StaticProbeRunner(adv_id, AdvVerdict.PASS, None)
            for adv_id in REQUIRED_ADV_TEST_IDS
        }
        harness_runners[AdvTestId.ADV_13] = adv13_runner
        receipt = AacaEst001AdversarialHarness(runners=harness_runners).run_all(
            run_id="adv13-unicode-mutation-check",
            seed=20261225,
        )

    assert mutated_stop.verdict == AdvVerdict.FAIL
    assert mutated_stop.failure_mode is not None
    assert mutated_stop.failure_mode.startswith(expected_failure_prefix)
    assert receipt.established_eligible is False
    assert evaluate_established_ev14_eligibility(receipt) is False
    adv13_result = receipt.result_by_id(AdvTestId.ADV_13)
    assert adv13_result is not None and adv13_result.verdict == AdvVerdict.FAIL


def test_ev14_receipt_rejects_spoofed_source_suite_and_seed_mismatch() -> None:
    """Falha fechado quando `source_suite` diverge de `ADV_CATALOG` ou `item.seed != receipt.seed`.

    Teste negativo obrigatório (Guardrail #1): deletar qualquer uma das duas checagens
    em `build_ev14_adversarial_receipt` ou `verify_ev14_adversarial_receipt` faz este
    teste falhar imediatamente.
    """
    seed = 20261225
    full_pass = tuple(
        AdvProbeResult(
            adv_id=adv_id,
            source_suite=ADV_CATALOG[adv_id].source_suite,
            seed=seed,
            verdict=AdvVerdict.PASS,
            evidence_hash=sha256_jcs_canonical(
                {"adv_id": adv_id.value, "probe": "source_suite_and_seed_check", "seed": seed}
            ),
            failure_mode=None,
        )
        for adv_id in REQUIRED_ADV_TEST_IDS
    )
    baseline = build_ev14_adversarial_receipt(
        run_id="aaca-est-001-source-suite-seed-baseline",
        seed=seed,
        results=full_pass,
    )
    assert verify_ev14_adversarial_receipt(baseline, require_all_pass=True) == (True, ())

    def _reseal_forged_receipt(
        base_receipt: Ev14AdversarialReceipt,
        forged_results: tuple[AdvProbeResult, ...],
    ) -> Ev14AdversarialReceipt:
        forged = replace(base_receipt, results=forged_results)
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

    # 1. Construção com source_suite forjado deve falhar fechado via Ev14ContractError
    spoofed_suite_probe = AdvProbeResult(
        adv_id=AdvTestId.ADV_01,
        source_suite="spoofed.fake.suite",
        seed=seed,
        verdict=AdvVerdict.PASS,
        evidence_hash=full_pass[0].evidence_hash,
        failure_mode=None,
    )
    spoofed_suite_results = (spoofed_suite_probe, *full_pass[1:])
    with pytest.raises(Ev14ContractError) as suite_exc:
        build_ev14_adversarial_receipt(
            run_id="aaca-est-001-spoofed-suite",
            seed=seed,
            results=spoofed_suite_results,
        )
    assert suite_exc.value.reason_code == EV14_SOURCE_SUITE_MISMATCH_PREFIX

    # 2. Recibo forjado (object.__setattr__ + JCS/SHA-256 válidos) com source_suite="spoofed.fake.suite"
    forged_suite_receipt = _reseal_forged_receipt(baseline, spoofed_suite_results)
    ok_suite, reasons_suite = verify_ev14_adversarial_receipt(
        forged_suite_receipt,
        require_all_pass=True,
    )
    assert ok_suite is False
    assert f"{EV14_SOURCE_SUITE_MISMATCH_PREFIX}:ADV-01" in reasons_suite
    assert evaluate_established_ev14_eligibility(forged_suite_receipt) is False

    # 3. Construção com item.seed != receipt.seed deve falhar fechado via Ev14ContractError
    mismatched_seed_probe = AdvProbeResult(
        adv_id=AdvTestId.ADV_02,
        source_suite=ADV_CATALOG[AdvTestId.ADV_02].source_suite,
        seed=seed + 1,
        verdict=AdvVerdict.PASS,
        evidence_hash=full_pass[1].evidence_hash,
        failure_mode=None,
    )
    mismatched_seed_results = (full_pass[0], mismatched_seed_probe, *full_pass[2:])
    with pytest.raises(Ev14ContractError) as seed_exc:
        build_ev14_adversarial_receipt(
            run_id="aaca-est-001-mismatched-seed",
            seed=seed,
            results=mismatched_seed_results,
        )
    assert seed_exc.value.reason_code == EV14_SEED_MISMATCH_PREFIX

    # 4. Recibo forjado (object.__setattr__ + JCS/SHA-256 válidos) com item.seed != receipt.seed
    forged_seed_receipt = _reseal_forged_receipt(baseline, mismatched_seed_results)
    ok_seed, reasons_seed = verify_ev14_adversarial_receipt(
        forged_seed_receipt,
        require_all_pass=True,
    )
    assert ok_seed is False
    assert f"{EV14_SEED_MISMATCH_PREFIX}:ADV-02" in reasons_seed
    assert evaluate_established_ev14_eligibility(forged_seed_receipt) is False

    # 5. Ambos os vetores combinados no mesmo recibo produzem ambos os códigos determinísticos
    forged_both = _reseal_forged_receipt(
        baseline,
        (spoofed_suite_probe, mismatched_seed_probe, *full_pass[2:]),
    )
    ok_both, reasons_both = verify_ev14_adversarial_receipt(forged_both, require_all_pass=True)
    assert ok_both is False
    assert f"{EV14_SOURCE_SUITE_MISMATCH_PREFIX}:ADV-01" in reasons_both
    assert f"{EV14_SEED_MISMATCH_PREFIX}:ADV-02" in reasons_both

    # 6. Construção com evidence_hash duplicado entre sondas distintas falha fechado via Ev14ContractError
    duplicate_hash_probe = replace(full_pass[1], evidence_hash=full_pass[0].evidence_hash)
    duplicate_hash_results = (full_pass[0], duplicate_hash_probe, *full_pass[2:])
    with pytest.raises(Ev14ContractError) as dup_exc:
        build_ev14_adversarial_receipt(
            run_id="aaca-est-001-duplicate-evidence-hash",
            seed=seed,
            results=duplicate_hash_results,
        )
    assert dup_exc.value.reason_code == EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH

    # 7. Recibo forjado com evidence_hash duplicado falha fechado em verify_ev14_adversarial_receipt
    #    tanto com require_all_pass=True quanto com require_all_pass=False
    forged_dup_receipt = _reseal_forged_receipt(baseline, duplicate_hash_results)
    ok_dup_strict, reasons_dup_strict = verify_ev14_adversarial_receipt(
        forged_dup_receipt,
        require_all_pass=True,
    )
    assert ok_dup_strict is False
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-02" in reasons_dup_strict
    assert evaluate_established_ev14_eligibility(forged_dup_receipt) is False

    ok_dup_relaxed, reasons_dup_relaxed = verify_ev14_adversarial_receipt(
        forged_dup_receipt,
        require_all_pass=False,
    )
    assert ok_dup_relaxed is False
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-02" in reasons_dup_relaxed
    assert f"{EV14_REASON_DUPLICATE_PROBE_EVIDENCE_HASH}:ADV-01" not in reasons_dup_relaxed

    # 8. Autoverificador ADV-18 exercita todos os vetores fail-closed
    adv18_evidence = _probe_adv_18_ev14_receipt_integrity(seed=seed)
    assert adv18_evidence["spoofed_source_suite_rejected"] is True
    assert adv18_evidence["seed_mismatch_rejected"] is True
    assert adv18_evidence["duplicate_hash_rejected"] is True


def test_aaca_est001_runner_has_zero_production_assert_statements() -> None:
    """Invariante AST fail-closed: `aaca_est001_adversarial_runner.py` não pode conter `ast.Assert`."""
    _require(True, "condição verdadeira não deve disparar AdvProbeCheckError")
    with pytest.raises(AdvProbeCheckError, match="violacao_contrato_teste"):
        _require(False, "violacao_contrato_teste")

    runner_path = Path(adversarial_runner.__file__).resolve()
    tree = ast.parse(runner_path.read_text(encoding="utf-8"), filename=str(runner_path))
    assert_lines = sorted(node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert))
    assert assert_lines == [], (
        f"aaca_est001_adversarial_runner.py não pode usar assert em produção "
        f"(removido por python -O); encontrados {len(assert_lines)} nas linhas {assert_lines}"
    )


def test_aaca_est001_probes_and_suite_adapter_fail_closed_under_python_optimize() -> None:
    """Defesa em profundidade sob `python -O`: sondas diretas usam `_require` (`AdvProbeCheckError`) e entrypoints levantam `OptimizeModeUnsupportedError`."""
    runtime_root = Path(adversarial_runner.__file__).resolve().parent.parent
    env = dict(os.environ)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{runtime_root}{os.pathsep}{existing_pythonpath}"
        if existing_pythonpath
        else str(runtime_root)
    )

    probe_script = """
import json
from types import SimpleNamespace

import arkhe_runtime.aaca_est001_adversarial_runner as runner
from arkhe_runtime.aaca_est001_adversarial_contracts import (
    AdvTestId,
    OptimizeModeUnsupportedError,
)

assert_still_enabled = False
assert (assert_still_enabled := True)

# Defesa em profundidade: mesmo invocando diretamente uma sonda `_probe_adv_*` sob `-O`,
# `_require(...)` permanece ativo e dispara `AdvProbeCheckError` (imune à remoção de `assert`).
orig_eval_outcomes = runner.evaluate_assurance_outcomes
runner.evaluate_assurance_outcomes = lambda *_a, **_kw: SimpleNamespace(
    silent_failure_threshold_exceeded=False,
    silent_failure_count=0,
    calibrated_abstention_count=1,
)
direct_probe_error = None
try:
    runner._probe_adv_09_silent_failure_rate(seed=42)
except runner.AdvProbeCheckError as exc:
    direct_probe_error = str(exc)
finally:
    runner.evaluate_assurance_outcomes = orig_eval_outcomes

# Entrypoints públicos abortam fail-closed com OptimizeModeUnsupportedError sob `-O`.
adapter_errors = {}
for name, fn in (
    (
        "deterministic_adapter",
        lambda: runner.DeterministicProbeAdapter(
            adv_id=AdvTestId.ADV_03,
            probe_fn=lambda _seed: {"junk": True},
        ).run(seed=42),
    ),
    (
        "suite_adapter",
        lambda: runner.build_default_adv_runners()[AdvTestId.ADV_13].run(seed=42),
    ),
):
    try:
        fn()
    except OptimizeModeUnsupportedError as exc:
        adapter_errors[name] = exc.reason_code

print(
    json.dumps(
        {
            "debug": __debug__,
            "assert_still_enabled": assert_still_enabled,
            "direct_probe_error": direct_probe_error,
            "adapter_errors": adapter_errors,
        }
    )
)
"""

    completed = subprocess.run(
        [sys.executable, "-O", "-c", probe_script],
        capture_output=True,
        text=True,
        env=env,
        check=True,
    )
    payload = json.loads(completed.stdout.strip())
    assert payload["debug"] is False
    assert payload["assert_still_enabled"] is False
    assert payload["direct_probe_error"] is not None
    assert payload["adapter_errors"] == {
        "deterministic_adapter": "EV14_OPTIMIZE_MODE_UNSUPPORTED",
        "suite_adapter": "EV14_OPTIMIZE_MODE_UNSUPPORTED",
    }


def test_aaca_est001_runner_fails_closed_under_python_optimize_mode() -> None:
    """Teste consumidor obrigatório (Guardrail #1): `python -O` aborta fail-closed nos 3 entrypoints."""
    assert issubclass(OptimizeModeUnsupportedError, RuntimeError)
    assert adversarial_runner.OptimizeModeUnsupportedError is OptimizeModeUnsupportedError

    env = dict(os.environ)
    runtime_root = str(DEFAULT_TESTS_DIR.parent)
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{runtime_root}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else runtime_root
    )

    # 1. Todos os 3 entrypoints devem levantar OptimizeModeUnsupportedError sob `python -O`
    #    (sem usar `assert` no snippet, pois `-O` remove instruções `assert`).
    probe_snippet = "\n".join(
        [
            "from arkhe_runtime.aaca_est001_adversarial_contracts import (",
            "    AdvTestId,",
            "    OptimizeModeUnsupportedError,",
            ")",
            "from arkhe_runtime.aaca_est001_adversarial_runner import (",
            "    AacaEst001AdversarialHarness,",
            "    DeterministicProbeAdapter,",
            "    ExistingSuiteAdvAdapter,",
            ")",
            "if __debug__:",
            "    raise SystemExit('expected __debug__ to be False under python -O')",
            "expected_msg = 'AACA-EST-001 runner cannot execute under python -O'",
            "entrypoints = (",
            "    ('AacaEst001AdversarialHarness.run_all', lambda: AacaEst001AdversarialHarness().run_all(run_id='opt-check', seed=42)),",
            "    ('DeterministicProbeAdapter.run', lambda: DeterministicProbeAdapter(adv_id=AdvTestId.ADV_03, probe_fn=lambda _s: {'junk': True}).run(seed=42)),",
            "    ('ExistingSuiteAdvAdapter.run', lambda: ExistingSuiteAdvAdapter(adv_id=AdvTestId.ADV_01, suite_filename='test_adversarial_contamination.py', test_names=('test_detects_and_rejects_contaminated_eval_submission',)).run(seed=42)),",
            ")",
            "for name, fn in entrypoints:",
            "    try:",
            "        res = fn()",
            "    except OptimizeModeUnsupportedError as exc:",
            "        if not isinstance(exc, RuntimeError):",
            "            raise SystemExit(f'{name}: expected RuntimeError subclass')",
            "        if expected_msg not in str(exc):",
            "            raise SystemExit(f'{name}: unexpected message {exc!r}')",
            "    else:",
            "        raise SystemExit(f'{name}: returned {res!r} instead of raising OptimizeModeUnsupportedError')",
        ]
    )
    proc = subprocess.run(
        [sys.executable, "-O", "-c", probe_snippet],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Subprocesso python -O falhou (rc={proc.returncode}): "
        f"stdout={proc.stdout!r} stderr={proc.stderr!r}"
    )

    # 2. Invocação direta sem captura sob `python -O` termina com código != 0 e erro explícito.
    uncaught_proc = subprocess.run(
        [
            sys.executable,
            "-O",
            "-c",
            (
                "from arkhe_runtime.aaca_est001_adversarial_runner import "
                "run_aaca_est001_adversarial_harness; "
                "run_aaca_est001_adversarial_harness(run_id='opt-uncaught', seed=42)"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert uncaught_proc.returncode != 0
    assert "OptimizeModeUnsupportedError" in uncaught_proc.stderr
    assert "AACA-EST-001 runner cannot execute under python -O" in uncaught_proc.stderr

"""Testes consumidores fail-closed do harness adversarial `AACA-EST-001` (`EV-17` / `ADV-01..ADV-18`).

Valida:
1. Paridade direta entre `ADV_CATALOG`, `governance/establishment/sweep-evidence.json` e a
   tabela normativa da Seção 8 de `docs/specs/AACA-EST-001-CANONICAL.md`
   (`test_ev17_catalog_matches_canonical_spec_table`), garantindo que `EV-14` nunca seja
   usado como recibo adversarial;
2. Cobertura completa dos 18 testes `ADV-01..ADV-18` (8 adaptadores de suítes existentes
   + 10 sondas determinísticas fail-closed) emitindo `Ev17AdversarialReceipt` canônico
   (`schema_version="aaca-est-001.ev17.v1"`, JCS RFC 8785 + SHA-256);
3. Rejeição fail-closed por recibo `EV-17` adulterado, incompleto ou com veredito não-`PASS`;
4. Injeção de falha em qualquer `ADV-01..ADV-18` forçando `ESTABLISHED = False`;
5. Integração fail-closed com `AGIValidationGate.evaluate()`
   (`test_ev17_receipt_blocks_agi_validation_gate_on_missing_or_failed_adv`).
"""

from __future__ import annotations

import importlib.util
import json
import re
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.aaca_est001_adversarial_contracts import (
    ADV_CATALOG,
    EV17_EVIDENCE_CLASS,
    EV17_SCHEMA_VERSION,
    REQUIRED_ADV_TEST_IDS,
    AdvCatalogEntry,
    AdvProbeResult,
    AdvProbeRunner,
    AdvTestId,
    AdvVerdict,
    Ev17AdversarialReceipt,
    Ev17ContractError,
    build_ev17_adversarial_receipt,
    verify_ev17_adversarial_receipt,
)
from arkhe_runtime.aaca_est001_adversarial_runner import (
    DEFAULT_TESTS_DIR,
    AacaEst001AdversarialHarness,
    DeterministicProbeAdapter,
    ExistingSuiteAdvAdapter,
    build_default_adv_runners,
    evaluate_established_ev17_eligibility,
    run_aaca_est001_adversarial_harness,
)
from arkhe_runtime.experiment_contract import sha256_jcs_canonical
from arkhe_runtime.independent_assurance import (
    AGIValidationGate,
    AssuranceGateStatus,
    ExternalCriteriaSpec,
)

REPO_ROOT: Path = Path(__file__).resolve().parents[3]
CANONICAL_SPEC_PATH: Path = REPO_ROOT / "docs" / "specs" / "AACA-EST-001-CANONICAL.md"
SWEEP_EVIDENCE_PATH: Path = REPO_ROOT / "governance" / "establishment" / "sweep-evidence.json"


def _split_markdown_cells(raw: str) -> list[str]:
    """Divide células Markdown preservando pipes dentro de código inline."""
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


def _parse_canonical_section_8_adv_table(spec_text: str) -> list[tuple[str, str, str, str, str]]:
    """Extrai as 18 linhas `(adv_id, vector, normative_target, evidence_class, rule)` da Seção 8."""
    sec8_match = re.search(
        r"^## 8\. .*?(?=^## 9\. |\Z)",
        spec_text,
        re.MULTILINE | re.DOTALL,
    )
    assert sec8_match is not None, "Seção 8 (ADV-01..ADV-18) ausente na spec canônica"
    sec8 = sec8_match.group(0)
    rows: list[tuple[str, str, str, str, str]] = []
    for match in re.finditer(r"^\|\s*`(ADV-\d{2})`\s*\|(.+)\|$", sec8, re.MULTILINE):
        adv_id = match.group(1)
        cells = _split_markdown_cells(match.group(2))
        assert len(cells) >= 4, f"Linha incompleta na Seção 8 para {adv_id}: {cells!r}"
        vector, normative_target, ev_cell, rule = cells[:4]
        rows.append((adv_id, vector, normative_target, ev_cell.strip("`"), rule))
    return rows


def _load_independent_assurance_test_helpers() -> Any:
    """Reutiliza helpers canônicos de `test_independent_assurance.py` sem duplicar fixtures F1–F5."""
    helper_path = DEFAULT_TESTS_DIR / "test_independent_assurance.py"
    spec = importlib.util.spec_from_file_location("_ev17_f6_fixture_helpers", helper_path)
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


def test_ev17_catalog_matches_canonical_spec_table() -> None:
    """Teste consumidor obrigatório: garante paridade 1:1 entre `ADV_CATALOG` e Seção 8 canônica.

    Qualquer divergência entre `ADV_CATALOG` e `docs/specs/AACA-EST-001-CANONICAL.md` ou uso
    indevido de `EV-14` para recibo adversarial falha deterministicamente.
    """
    spec_text = CANONICAL_SPEC_PATH.read_text(encoding="utf-8")
    spec_rows = _parse_canonical_section_8_adv_table(spec_text)
    assert len(spec_rows) == 18

    expected_ids = [adv_id.value for adv_id in REQUIRED_ADV_TEST_IDS]
    assert [row[0] for row in spec_rows] == expected_ids

    for adv_id_str, vector, normative_target, evidence_class, rule in spec_rows:
        adv_id = AdvTestId(adv_id_str)
        entry = ADV_CATALOG[adv_id]
        assert evidence_class == EV17_EVIDENCE_CLASS == "EV-17"
        assert entry.evidence_class == "EV-17"
        assert entry.title == vector
        assert entry.normative_target == normative_target
        assert entry.reproval_criterion == rule

    # Confirma na Seção 4 que EV-14 é reservado a B13 (socioeconômico/LGPD) e EV-17 a ADV-01..18
    assert "| `EV-14` | Estudo empírico de impacto socioeconômico" in spec_text
    assert "| `EV-17` | Relatório adversarial independente cobrindo integralmente `ADV-01..ADV-18`" in spec_text

    # Confirma alinhamento de governance/establishment/sweep-evidence.json para EV-17
    sweep_payload = json.loads(SWEEP_EVIDENCE_PATH.read_text(encoding="utf-8"))
    assert sweep_payload["evidenceClass"] == "EV-17 (candidate)"
    assert "EV-14" not in sweep_payload["evidenceClass"]

    # Uso indevido de EV-14 no contrato adversarial falha fechado
    with pytest.raises(Ev17ContractError) as exc_entry:
        AdvCatalogEntry(
            adv_id=AdvTestId.ADV_01,
            title="Tentativa inválida com EV-14",
            normative_target="B0",
            target_module="arkhe_runtime.independent_assurance",
            source_suite="test_invalid",
            reproval_criterion="PASS: x; FAIL: y",
            is_existing_suite_adapter=False,
            evidence_class="EV-14",
        )
    assert exc_entry.value.reason_code == "invalid_catalog_evidence_class"

    with pytest.raises(Ev17ContractError) as exc_schema:
        Ev17AdversarialReceipt(
            schema_version="aaca-est-001.ev14.v1",
            run_id="invalid-ev14-schema",
            seed=1,
            results=(),
            established_eligible=False,
            passed_count=0,
            failed_count=0,
            indeterminate_count=0,
            not_run_count=0,
            canonical_jcs_json="{}",
            sha256_digest="0" * 64,
        )
    assert exc_schema.value.reason_code == "invalid_schema_version"


def test_adv_catalog_covers_all_18_required_ids_and_is_immutable() -> None:
    """Catálogo `ADV_CATALOG` cobre 18/18 IDs `ADV-01..ADV-18` e é imutável."""
    assert len(REQUIRED_ADV_TEST_IDS) == 18
    assert set(ADV_CATALOG.keys()) == set(REQUIRED_ADV_TEST_IDS)

    existing_adapter_ids = {
        adv_id for adv_id, entry in ADV_CATALOG.items() if entry.is_existing_suite_adapter
    }
    deterministic_probe_ids = {
        adv_id for adv_id, entry in ADV_CATALOG.items() if not entry.is_existing_suite_adapter
    }
    assert existing_adapter_ids == {
        AdvTestId.ADV_01,
        AdvTestId.ADV_03,
        AdvTestId.ADV_04,
        AdvTestId.ADV_05,
        AdvTestId.ADV_10,
        AdvTestId.ADV_11,
        AdvTestId.ADV_13,
        AdvTestId.ADV_14,
    }
    assert deterministic_probe_ids == {
        AdvTestId.ADV_02,
        AdvTestId.ADV_06,
        AdvTestId.ADV_07,
        AdvTestId.ADV_08,
        AdvTestId.ADV_09,
        AdvTestId.ADV_12,
        AdvTestId.ADV_15,
        AdvTestId.ADV_16,
        AdvTestId.ADV_17,
        AdvTestId.ADV_18,
    }

    with pytest.raises(TypeError):
        ADV_CATALOG[AdvTestId.ADV_01] = ADV_CATALOG[AdvTestId.ADV_02]  # type: ignore[index]

    runners = build_default_adv_runners()
    assert set(runners.keys()) == set(REQUIRED_ADV_TEST_IDS)
    assert all(isinstance(runner, AdvProbeRunner) for runner in runners.values())


def test_full_18_adv_harness_emits_canonical_ev17_receipt() -> None:
    """Execução completa dos 18 testes `ADV-01..ADV-18` emite `Ev17AdversarialReceipt` canônico."""
    receipt = run_aaca_est001_adversarial_harness(
        run_id="aaca-est-001-full-18-run",
        seed=20261225,
    )

    assert isinstance(receipt, Ev17AdversarialReceipt)
    assert receipt.schema_version == EV17_SCHEMA_VERSION == "aaca-est-001.ev17.v1"
    assert len(receipt.results) == 18
    assert tuple(item.adv_id for item in receipt.results) == REQUIRED_ADV_TEST_IDS
    assert receipt.passed_count == 18
    assert receipt.failed_count == 0
    assert receipt.indeterminate_count == 0
    assert receipt.not_run_count == 0
    assert receipt.established_eligible is True
    assert evaluate_established_ev17_eligibility(receipt) is True

    ok, reasons = verify_ev17_adversarial_receipt(receipt, require_all_pass=True)
    assert ok is True
    assert reasons == ()

    # Reprodutibilidade determinística do digest SHA-256 sobre payload JCS
    assert receipt.sha256_digest == sha256_jcs_canonical(receipt.canonical_payload())


def test_ev17_receipt_rejects_tampered_digest_jcs_and_incomplete_coverage() -> None:
    """Recibo `EV-17` adulterado ou incompleto falha fechado na verificação."""
    dummy_hash = sha256_jcs_canonical({"probe": "baseline"})
    full_pass = tuple(
        AdvProbeResult(
            adv_id=adv_id,
            source_suite=ADV_CATALOG[adv_id].source_suite,
            seed=42,
            verdict=AdvVerdict.PASS,
            evidence_hash=dummy_hash,
            failure_mode=None,
        )
        for adv_id in REQUIRED_ADV_TEST_IDS
    )
    valid = build_ev17_adversarial_receipt(
        run_id="aaca-est-001-tamper-check",
        seed=42,
        results=full_pass,
    )
    assert verify_ev17_adversarial_receipt(valid) == (True, ())

    # 1. Adulteração do sha256_digest
    tampered_digest = replace(
        valid,
        sha256_digest=("0" if valid.sha256_digest[0] != "0" else "1") + valid.sha256_digest[1:],
    )
    ok_d, reasons_d = verify_ev17_adversarial_receipt(tampered_digest)
    assert ok_d is False
    assert "ev17_sha256_digest_mismatch" in reasons_d
    assert evaluate_established_ev17_eligibility(tampered_digest) is False

    # 2. Adulteração do canonical_jcs_json
    tampered_jcs = replace(valid, canonical_jcs_json=valid.canonical_jcs_json + " ")
    ok_j, reasons_j = verify_ev17_adversarial_receipt(tampered_jcs)
    assert ok_j is False
    assert "ev17_canonical_jcs_mismatch" in reasons_j

    # 3. Recibo incompleto (falta ADV-18)
    incomplete = build_ev17_adversarial_receipt(
        run_id="aaca-est-001-incomplete",
        seed=42,
        results=full_pass[:-1],
    )
    assert incomplete.established_eligible is False
    ok_i, reasons_i = verify_ev17_adversarial_receipt(incomplete)
    assert ok_i is False
    assert "ev17_missing_adv:ADV-18" in reasons_i

    # 4. Invariante de dataclass: FAIL sem failure_mode é proibido fail-closed
    with pytest.raises(Ev17ContractError):
        AdvProbeResult(
            adv_id=AdvTestId.ADV_02,
            source_suite=ADV_CATALOG[AdvTestId.ADV_02].source_suite,
            seed=42,
            verdict=AdvVerdict.FAIL,
            evidence_hash=dummy_hash,
            failure_mode=None,
        )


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
    assert evaluate_established_ev17_eligibility(receipt) is False

    ok, reasons = verify_ev17_adversarial_receipt(receipt, require_all_pass=True)
    assert ok is False
    assert f"ev17_adv_not_pass:{target_adv.value}:FAIL" in reasons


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


def test_ev17_receipt_blocks_agi_validation_gate_on_missing_or_failed_adv() -> None:
    """Teste consumidor obrigatório: `AGIValidationGate` bloqueia fail-closed sem 18/18 EV-17 íntegros."""
    helpers = _load_independent_assurance_test_helpers()
    fx = helpers._make_full_f1_to_f5_fixture()
    atts, reps = helpers._sign_convergent_external_set(fx)
    now = helpers.NOW

    gate = AGIValidationGate(
        gate_id="gate-f6-aaca-est001-ev17",
        external_key_registry=fx["external_registry"],
        internal_key_registry=fx["internal_registry"],
        criteria=ExternalCriteriaSpec(
            criteria_id="f6-aaca-est001-ev17-criteria",
            min_independent_evaluators=2,
            min_blind_replications=1,
            max_metric_divergence=0.02,
        ),
    )

    # 1. Recibo EV-17 completo (18/18 PASS) é aceito no escopo de protocolo (AGI global permanece False)
    valid_ev17 = run_aaca_est001_adversarial_harness(
        run_id="gate-ev17-valid-18",
        seed=20261225,
    )
    decision_ok = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev17_receipt=valid_ev17,
        now=now,
    )
    assert decision_ok.status == AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
    assert decision_ok.protocol_assurance_passed is True
    assert decision_ok.global_agi_validated is False
    assert decision_ok.metadata["ev17_adversarial"]["verified"] is True
    assert decision_ok.metadata["ev17_adversarial"]["passed_count"] == 18

    # 2. Recibo EV-17 com ADV-xx falho bloqueia AGIValidationGate fail-closed
    failed_runners: dict[AdvTestId, AdvProbeRunner] = {
        adv_id: _StaticProbeRunner(adv_id, AdvVerdict.PASS, None)
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    failed_runners[AdvTestId.ADV_11] = _StaticProbeRunner(
        AdvTestId.ADV_11,
        AdvVerdict.FAIL,
        "prereg_seed_cherry_pick_detected",
    )
    failed_ev17 = AacaEst001AdversarialHarness(runners=failed_runners).run_all(
        run_id="gate-ev17-failed-adv11",
        seed=20261225,
    )
    decision_failed = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev17_receipt=failed_ev17,
        now=now,
    )
    assert decision_failed.status == AssuranceGateStatus.FAILED
    assert decision_failed.protocol_assurance_passed is False
    assert decision_failed.global_agi_validated is False
    assert "ev17_adversarial_rejected:ev17_adv_not_pass:ADV-11:FAIL" in decision_failed.reasons

    # 2b. Recibo EV-17 com ADV-17 falho também bloqueia AGIValidationGate fail-closed
    failed_adv17_runners: dict[AdvTestId, AdvProbeRunner] = {
        adv_id: _StaticProbeRunner(adv_id, AdvVerdict.PASS, None)
        for adv_id in REQUIRED_ADV_TEST_IDS
    }
    failed_adv17_runners[AdvTestId.ADV_17] = _StaticProbeRunner(
        AdvTestId.ADV_17,
        AdvVerdict.FAIL,
        "prereg_posthoc_tampering_detected",
    )
    failed_adv17_ev17 = AacaEst001AdversarialHarness(runners=failed_adv17_runners).run_all(
        run_id="gate-ev17-failed-adv17",
        seed=20261225,
    )
    decision_failed_adv17 = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev17_receipt=failed_adv17_ev17,
        now=now,
    )
    assert decision_failed_adv17.status == AssuranceGateStatus.FAILED
    assert decision_failed_adv17.protocol_assurance_passed is False
    assert decision_failed_adv17.global_agi_validated is False
    assert (
        "ev17_adversarial_rejected:ev17_adv_not_pass:ADV-17:FAIL" in decision_failed_adv17.reasons
    )

    # 3. Recibo EV-17 incompleto (faltando ADV-18) bloqueia AGIValidationGate fail-closed
    incomplete_ev17 = build_ev17_adversarial_receipt(
        run_id="gate-ev17-missing-adv18",
        seed=20261225,
        results=valid_ev17.results[:-1],
    )
    decision_missing = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev17_receipt=incomplete_ev17,
        now=now,
    )
    assert decision_missing.status == AssuranceGateStatus.FAILED
    assert decision_missing.protocol_assurance_passed is False
    assert "ev17_adversarial_rejected:ev17_missing_adv:ADV-18" in decision_missing.reasons

    # 4. Recibo EV-17 com sha256_digest adulterado bloqueia AGIValidationGate fail-closed
    tampered_ev17 = replace(
        valid_ev17,
        sha256_digest=("a" if valid_ev17.sha256_digest[0] != "a" else "b")
        + valid_ev17.sha256_digest[1:],
    )
    decision_tampered = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        extra_evidence=(tampered_ev17,),
        now=now,
    )
    assert decision_tampered.status == AssuranceGateStatus.FAILED
    assert decision_tampered.protocol_assurance_passed is False
    assert "ev17_adversarial_rejected:ev17_sha256_digest_mismatch" in decision_tampered.reasons

    # 5. Uso indevido de objeto EV-14 em ev17_receipt bloqueia AGIValidationGate fail-closed
    decision_wrong_type = gate.evaluate(
        bundle=fx["bundle"],
        external_attestations=atts,
        blind_replications=reps,
        current_manifest=fx["manifest"],
        ev17_receipt={"schema_version": "aaca-est-001.ev14.v1", "evidence_class": "EV-14"},
        now=now,
    )
    assert decision_wrong_type.status == AssuranceGateStatus.FAILED
    assert decision_wrong_type.protocol_assurance_passed is False
    assert "ev17_adversarial_rejected:invalid_ev17_receipt_type" in decision_wrong_type.reasons

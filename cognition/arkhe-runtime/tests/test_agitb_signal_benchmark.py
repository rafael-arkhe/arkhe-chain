"""Testes consumidores fail-first para o benchmark de sinal AGITB (`E-01` — 12 sinais).

Valida:
1. Execução completa e determinística dos 12 sinais AGITB (`AGITB-S01`..`AGITB-S12`),
   com métricas objetivas, limiares de aprovação e verificação de falsificação/degradação;
2. Teste negativo parametrizado nos 12 sinais: remover qualquer sinal ou adulterar
   métrica/falsificação faz o verificador falhar fechado imediatamente;
3. Separação estrita `V-02` (`verifier_id != producer_id`), rejeitando igualdade,
   equivalência após normalização/espaços ou identificadores vazios;
4. Schema fechado (`additionalProperties: false`) na raiz e nos 12 resultados de sinal;
5. Digest determinístico RFC 8785 (JCS) + SHA-256 e detecção de adulteração;
6. Parsing estrito JSON F0.1 rejeitando `NaN`, `Infinity`, `-Infinity` e chaves duplicadas;
7. Zero instruções `assert` em código de produção (execução íntegra sob `python3 -O`);
8. Exposição limpa na superfície pública de `arkhe_runtime` e `arkhe_runtime.eval_harness`.
"""

from __future__ import annotations

import ast
import copy
import json
from pathlib import Path

import pytest
from arkhe_runtime.agitb_signal_benchmark import (
    AGITB_CHECKLIST_ITEM_ID,
    AGITB_SCHEMA_VERSION,
    AGITB_SIGNAL_COUNT,
    AGITB_SIGNAL_IDS,
    AGITB_SIGNAL_SPECS,
    DEFAULT_AGITB_BASE_SEED,
    AgitbBenchmarkError,
    AgitbErrorCode,
    AgitbSignalId,
    AgitbVerdict,
    compute_agitb_report_jcs_digest,
    load_agitb_report_from_json,
    run_agitb_signal_benchmark,
    serialize_agitb_report_jcs,
    verify_agitb_signal_report,
)


def test_agitb_signal_catalog_has_12_unique_signals() -> None:
    """Garante exatamente 12 sinais AGITB distintos e estáveis no catálogo canônico."""
    assert len(AGITB_SIGNAL_IDS) == AGITB_SIGNAL_COUNT == 12
    assert len(AGITB_SIGNAL_SPECS) == 12
    assert len({spec.signal_id for spec in AGITB_SIGNAL_SPECS}) == 12
    assert len({spec.name for spec in AGITB_SIGNAL_SPECS}) == 12
    assert len({spec.seed_offset for spec in AGITB_SIGNAL_SPECS}) == 12


def test_run_agitb_signal_benchmark_passes_all_12_signals_deterministically() -> None:
    """Executa os 12 testes AGITB e valida aprovação, falsificação e reprodutibilidade JCS."""
    report_a = run_agitb_signal_benchmark(
        producer_id="arkhe-runtime-producer-v1",
        verifier_id="arkhe-independent-verifier-v1",
        base_seed=DEFAULT_AGITB_BASE_SEED,
    )
    report_b = run_agitb_signal_benchmark(
        producer_id="arkhe-runtime-producer-v1",
        verifier_id="arkhe-independent-verifier-v1",
        base_seed=DEFAULT_AGITB_BASE_SEED,
    )

    assert report_a.schema_version == AGITB_SCHEMA_VERSION
    assert report_a.checklist_item_id == AGITB_CHECKLIST_ITEM_ID == "E-01"
    assert report_a.total_signals == 12
    assert report_a.passed_signals == 12
    assert report_a.falsification_verified_signals == 12
    assert report_a.all_passed is True
    assert report_a.verdict is AgitbVerdict.PASS
    assert len(report_a.signals) == 12
    assert len(report_a.report_jcs_digest) == 64

    # Reprodutibilidade bit-a-bit entre execuções independentes com mesma semente
    assert report_a.report_jcs_digest == report_b.report_jcs_digest
    assert serialize_agitb_report_jcs(report_a) == serialize_agitb_report_jcs(report_b)

    for signal in report_a.signals:
        assert signal.passed is True
        assert signal.falsification_verified is True
        assert signal.baseline_metric >= signal.pass_threshold
        assert signal.degradation_delta >= signal.min_degradation_delta
        assert signal.baseline_metric > signal.perturbed_metric
        assert len(signal.input_digest) == 64
        assert len(signal.perturbed_input_digest) == 64
        assert signal.input_digest != signal.perturbed_input_digest

    # Roundtrip JCS + verificação independente
    raw_jcs = serialize_agitb_report_jcs(report_a)
    reloaded = load_agitb_report_from_json(
        raw_jcs,
        expected_verifier_id="arkhe-independent-verifier-v1",
    )
    assert reloaded == report_a


@pytest.mark.parametrize("removed_signal_id", AGITB_SIGNAL_IDS)
def test_removing_any_of_12_signals_fails_closed(removed_signal_id: AgitbSignalId) -> None:
    """Teste negativo: remover qualquer um dos 12 sinais falha fechado na execução e verificação."""
    reduced_specs = tuple(
        spec for spec in AGITB_SIGNAL_SPECS if spec.signal_id is not removed_signal_id
    )
    with pytest.raises(AgitbBenchmarkError) as run_exc:
        run_agitb_signal_benchmark(
            producer_id="producer-a",
            verifier_id="verifier-b",
            signal_specs=reduced_specs,
        )
    assert run_exc.value.code is AgitbErrorCode.SIGNAL_COVERAGE_INCOMPLETE

    # Também falha fechado se um relatório pré-gerado tiver um sinal removido e digest recalculado
    valid_report = run_agitb_signal_benchmark(
        producer_id="producer-a",
        verifier_id="verifier-b",
    )
    tampered = valid_report.to_payload_without_digest()
    tampered["signals"] = [
        item for item in tampered["signals"] if item["signal_id"] != removed_signal_id.value
    ]
    tampered["total_signals"] = len(tampered["signals"])
    tampered["passed_signals"] = len(tampered["signals"])
    tampered["falsification_verified_signals"] = len(tampered["signals"])
    tampered["report_jcs_digest"] = compute_agitb_report_jcs_digest(
        {k: v for k, v in tampered.items() if k != "report_jcs_digest"}
    )

    with pytest.raises(AgitbBenchmarkError) as verify_exc:
        verify_agitb_signal_report(tampered)
    assert verify_exc.value.code is AgitbErrorCode.SIGNAL_COVERAGE_INCOMPLETE


@pytest.mark.parametrize("tampered_signal_id", AGITB_SIGNAL_IDS)
def test_tampering_any_signal_metric_or_falsification_fails_closed(
    tampered_signal_id: AgitbSignalId,
) -> None:
    """Teste negativo: adulterar métrica ou falsificação de qualquer sinal falha fechado."""
    valid_report = run_agitb_signal_benchmark(
        producer_id="producer-a",
        verifier_id="verifier-b",
    )
    payload = copy.deepcopy(valid_report.to_canonical_dict())
    for item in payload["signals"]:
        if item["signal_id"] == tampered_signal_id.value:
            # Simula adulteração sem recalcular digest
            item["baseline_metric"] = 0.01
            break

    with pytest.raises(AgitbBenchmarkError) as digest_exc:
        verify_agitb_signal_report(payload)
    assert digest_exc.value.code is AgitbErrorCode.DIGEST_MISMATCH

    # Mesmo recalculando o digest, inconsistência entre baseline_metric=0.01 e passed=True falha fechado
    payload_no_digest = {k: v for k, v in payload.items() if k != "report_jcs_digest"}
    payload["report_jcs_digest"] = compute_agitb_report_jcs_digest(payload_no_digest)
    with pytest.raises(AgitbBenchmarkError) as consistency_exc:
        verify_agitb_signal_report(payload)
    assert consistency_exc.value.code is AgitbErrorCode.METRIC_CONSISTENCY_VIOLATION


@pytest.mark.parametrize(
    ("producer_id", "verifier_id", "expected_code"),
    [
        ("same-actor", "same-actor", AgitbErrorCode.V02_SEPARATION_VIOLATION),
        (" same-actor ", "same-actor", AgitbErrorCode.V02_SEPARATION_VIOLATION),
        ("cafe\u0301", "caf\u00e9", AgitbErrorCode.V02_SEPARATION_VIOLATION),
        ("", "verifier-1", AgitbErrorCode.INVALID_IDENTIFIER),
        ("   ", "verifier-1", AgitbErrorCode.INVALID_IDENTIFIER),
        ("producer-1", "", AgitbErrorCode.INVALID_IDENTIFIER),
        ("producer-1", "   ", AgitbErrorCode.INVALID_IDENTIFIER),
    ],
)
def test_v02_strict_producer_verifier_separation_fails_closed(
    producer_id: str,
    verifier_id: str,
    expected_code: AgitbErrorCode,
) -> None:
    """Garante separação estrita V-02 na execução e na verificação de recibos."""
    with pytest.raises(AgitbBenchmarkError) as exc:
        run_agitb_signal_benchmark(
            producer_id=producer_id,
            verifier_id=verifier_id,
        )
    assert exc.value.code is expected_code


def test_v02_separation_enforced_during_report_verification() -> None:
    """Recibo forjado com producer_id == verifier_id e digest válido ainda falha fechado."""
    valid_report = run_agitb_signal_benchmark(
        producer_id="producer-a",
        verifier_id="verifier-b",
    )
    forged = valid_report.to_payload_without_digest()
    forged["verifier_id"] = forged["producer_id"]
    forged["report_jcs_digest"] = compute_agitb_report_jcs_digest(forged)

    with pytest.raises(AgitbBenchmarkError) as exc:
        verify_agitb_signal_report(forged)
    assert exc.value.code is AgitbErrorCode.V02_SEPARATION_VIOLATION


def test_closed_schema_rejects_unknown_fields_at_root_and_signal_level() -> None:
    """Schema fechado (`additionalProperties: false`) rejeita campos desconhecidos."""
    valid_report = run_agitb_signal_benchmark(
        producer_id="producer-a",
        verifier_id="verifier-b",
    )

    with_extra_root = valid_report.to_canonical_dict()
    with_extra_root["unexpected_field"] = "forbidden"
    with pytest.raises(AgitbBenchmarkError) as root_exc:
        verify_agitb_signal_report(with_extra_root)
    assert root_exc.value.code is AgitbErrorCode.CLOSED_SCHEMA_VIOLATION

    with_extra_signal = copy.deepcopy(valid_report.to_canonical_dict())
    with_extra_signal["signals"][0]["extra_signal_prop"] = 123
    with pytest.raises(AgitbBenchmarkError) as signal_exc:
        verify_agitb_signal_report(with_extra_signal)
    assert signal_exc.value.code is AgitbErrorCode.CLOSED_SCHEMA_VIOLATION


@pytest.mark.parametrize("bad_literal", ["NaN", "Infinity", "-Infinity"])
def test_strict_json_parsing_rejects_non_finite_numbers(bad_literal: str) -> None:
    """Parsing estrito JSON F0.1 rejeita NaN, Infinity e -Infinity."""
    valid_report = run_agitb_signal_benchmark(
        producer_id="producer-a",
        verifier_id="verifier-b",
    )
    raw = serialize_agitb_report_jcs(valid_report)
    first_metric = str(valid_report.signals[0].baseline_metric)
    corrupted = raw.replace(
        f'"baseline_metric":{first_metric}', f'"baseline_metric":{bad_literal}', 1
    )

    with pytest.raises(AgitbBenchmarkError) as exc:
        load_agitb_report_from_json(corrupted)
    assert exc.value.code is AgitbErrorCode.STRICT_JSON_ERROR


def test_strict_json_parsing_rejects_duplicate_keys() -> None:
    """Parsing estrito JSON F0.1 rejeita chaves duplicadas."""
    raw = '{"producer_id":"a","producer_id":"b"}'
    with pytest.raises(AgitbBenchmarkError) as exc:
        load_agitb_report_from_json(raw)
    assert exc.value.code is AgitbErrorCode.STRICT_JSON_ERROR


def test_invalid_seed_types_and_negative_values_fail_closed() -> None:
    """Sementes booleanas, negativas ou não inteiras falham fechado."""
    for bad_seed in (True, False, -1, 1.5, "20260101"):
        with pytest.raises((AgitbBenchmarkError, TypeError)):
            run_agitb_signal_benchmark(
                producer_id="producer-a",
                verifier_id="verifier-b",
                base_seed=bad_seed,  # type: ignore[arg-type]
            )


def test_expected_verifier_id_mismatch_fails_closed() -> None:
    """Falha fechado quando o verificador esperado difere do recibo."""
    report = run_agitb_signal_benchmark(
        producer_id="producer-a",
        verifier_id="verifier-b",
    )
    with pytest.raises(AgitbBenchmarkError) as exc:
        verify_agitb_signal_report(report, expected_verifier_id="verifier-other")
    assert exc.value.code is AgitbErrorCode.VERIFIER_MISMATCH


def test_production_module_contains_zero_assert_statements() -> None:
    """Garante zero `assert` em código de produção (100% seguro sob `python3 -O`)."""
    module_path = (
        Path(__file__).resolve().parent.parent / "arkhe_runtime" / "agitb_signal_benchmark.py"
    )
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == [], f"Encontradas instruções assert proibidas: {assert_nodes}"


def test_public_integration_exports_in_arkhe_runtime_and_eval_harness() -> None:
    """Verifica exposição limpa de E-01 em `arkhe_runtime` e `arkhe_runtime.eval_harness`."""
    import arkhe_runtime
    from arkhe_runtime import eval_harness

    assert hasattr(arkhe_runtime, "run_agitb_signal_benchmark")
    assert hasattr(arkhe_runtime, "verify_agitb_signal_report")
    assert hasattr(eval_harness, "run_agitb_signal_benchmark")
    assert hasattr(eval_harness, "verify_agitb_signal_report")
    assert hasattr(eval_harness, "AGITB_SIGNAL_IDS")

    report = eval_harness.run_agitb_signal_benchmark(
        producer_id="harness-producer",
        verifier_id="harness-verifier",
    )
    verified = arkhe_runtime.verify_agitb_signal_report(
        json.loads(serialize_agitb_report_jcs(report)),
        expected_verifier_id="harness-verifier",
    )
    assert verified.verdict is AgitbVerdict.PASS
    assert verified.total_signals == 12


@pytest.mark.parametrize(
    "bad_hex",
    [
        "aa" + (" " * 60) + "bb",
        "aa" + ("\t" * 60) + "bb",
        "aa" + ("\n" * 60) + "bb",
        "0xaa" + (" " * 60) + "bb",
        "A" * 64,
    ],
)
def test_agitb_require_sha256_hex_rejects_whitespace_and_uppercase(bad_hex: str) -> None:
    """Validador SHA-256 de agitb_signal_benchmark deve rejeitar whitespace interno e hex maiúsculo."""
    from arkhe_runtime.agitb_signal_benchmark import AgitbBenchmarkError, _require_sha256_hex

    with pytest.raises(AgitbBenchmarkError):
        _require_sha256_hex(bad_hex, "digest")

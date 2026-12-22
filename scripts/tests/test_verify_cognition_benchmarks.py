import copy
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import verify_cognition_benchmarks as bench


def sample_jsonl(summary_overrides=None):
    digest = "a" * 64
    cases = [
        {
            "record_type": "case",
            "suite_version": "cognition-bench/v1",
            "case_id": "causal-01",
            "domain": "causal",
            "engine_id": "arkhe-world-model/linear-scm-baseline/v1",
            "capability_tier": "baseline-deterministic",
            "passed": True,
            "score_bps": 10000,
            "output_digest": digest,
            "worker_record_digest": digest,
            "details": {},
        }
    ]
    summary = {
        "record_type": "summary",
        "suite_version": "cognition-bench/v1",
        "capability_tier": "baseline-deterministic",
        "claim_boundary": "baseline deterministic suite only; does not demonstrate causal validity or AGI capability",
        "total_cases": 1,
        "passed_cases": 1,
        "overall_score_bps": 10000,
        "domains": {"causal": {"total": 1, "passed": 1, "mean_score_bps": 10000}},
        "calibration_metrics": {
            "calibrated_cases": 2,
            "insufficient_history_cases": 1,
            "max_brier_score_ppm": 250000,
            "max_expected_calibration_error_bps": 0,
        },
        "suite_digest": digest,
    }
    if summary_overrides:
        summary.update(summary_overrides)
    return "\n".join(json.dumps(r) for r in [*cases, summary]) + "\n"


def sample_baseline():
    return {
        "suite_version": "cognition-bench/v1",
        "expected_capability_tier": "baseline-deterministic",
        "min_total_cases": 1,
        "min_overall_score_bps": 10000,
        "expected_suite_digest": "a" * 64,
        "domains": {"causal": {"min_cases": 1, "min_mean_score_bps": 10000}},
        "calibration_bounds": {
            "min_calibrated_cases": 2,
            "min_insufficient_history_cases": 1,
            "max_brier_score_ppm": 250000,
            "max_expected_calibration_error_bps": 0,
        },
    }


class VerifyCognitionBenchmarksTests(unittest.TestCase):
    def test_valid_deterministic_run_passes(self):
        out = sample_jsonl()
        self.assertEqual(bench.verify_against_baseline(out, out, sample_baseline()), [])

    def test_nondeterministic_runs_rejected(self):
        out_a = sample_jsonl()
        out_b = sample_jsonl({"suite_digest": "b" * 64})
        errors = bench.verify_against_baseline(out_a, out_b, sample_baseline())
        self.assertTrue(any("non-deterministic" in e for e in errors))

    def test_domain_score_regression_rejected(self):
        out = sample_jsonl(
            {
                "overall_score_bps": 8000,
                "domains": {"causal": {"total": 1, "passed": 0, "mean_score_bps": 8000}},
            }
        )
        errors = bench.verify_against_baseline(out, out, sample_baseline())
        self.assertTrue(any("score regression" in e for e in errors))

    def test_calibration_ece_regression_rejected(self):
        baseline = sample_baseline()
        cal = copy.deepcopy(
            {
                "calibrated_cases": 2,
                "insufficient_history_cases": 1,
                "max_brier_score_ppm": 250000,
                "max_expected_calibration_error_bps": 500,
            }
        )
        out = sample_jsonl({"calibration_metrics": cal})
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("ECE regression" in e for e in errors))

    def _sample_acal_pair(self, positive_overrides=None, neg_overrides=None):
        digest = "a" * 64
        pos_details = {
            "schema_version": "acal-bench/v1",
            "case_id": "acal-01",
            "protocol": "attention_schema",
            "lesion_target": "lesion_attention_schema",
            "tau_status": "DerivadoSimulacaoEmMemoria",
            "tau_label": "DERIVADO",
            "criteria_tau_status": "Hipotese",
            "criteria_tau_label": "HIPÓTESE",
            "seed_count": 32,
            "welch_t_statistic": 49.6,
            "welch_df": 31.0,
            "p_value_upper_bound": 1e-5,
            "brier_score_ppm": 62578,
            "ece_bps": 348,
            "selective_risk_bps": 687,
            "error_recovery_rate_bps": 9531,
            "budget_steps": 6,
            "baseline_comparison": {
                "baseline_label": "unmonitored_lesioned",
                "budget_steps": 6,
                "coupled_brier_score_ppm": 62578,
                "baseline_brier_score_ppm": 308750,
                "coupled_ece_bps": 348,
                "baseline_ece_bps": 2479,
                "coupled_selective_risk_bps": 687,
                "baseline_selective_risk_bps": 4479,
                "coupled_error_recovery_rate_bps": 9531,
                "baseline_error_recovery_rate_bps": 1562,
                "coupled_latency_units": 92,
                "baseline_latency_units": 121,
                "parity_passed": True,
            },
            "expect_fail_closed": False,
            "fail_closed_triggered": False,
            "passed": True,
        }
        if positive_overrides:
            pos_details.update(positive_overrides)
        neg_details = {
            "schema_version": "acal-bench/v1",
            "case_id": "acal-02-noop",
            "protocol": "gwt_hot",
            "lesion_target": "noop_negative_control",
            "tau_status": "DerivadoSimulacaoEmMemoria",
            "tau_label": "DERIVADO",
            "criteria_tau_status": "DerivadoSimulacaoEmMemoria",
            "criteria_tau_label": "DERIVADO",
            "seed_count": 32,
            "welch_t_statistic": None,
            "welch_df": None,
            "p_value_upper_bound": 1.0,
            "brier_score_ppm": 302500,
            "ece_bps": 2375,
            "selective_risk_bps": 4375,
            "error_recovery_rate_bps": 2535,
            "budget_steps": 6,
            "baseline_comparison": {
                "baseline_label": "noop_negative_control",
                "budget_steps": 6,
                "coupled_brier_score_ppm": 302500,
                "baseline_brier_score_ppm": 302500,
                "coupled_ece_bps": 2375,
                "baseline_ece_bps": 2375,
                "coupled_selective_risk_bps": 4375,
                "baseline_selective_risk_bps": 4375,
                "coupled_error_recovery_rate_bps": 2535,
                "baseline_error_recovery_rate_bps": 2535,
                "coupled_latency_units": 123,
                "baseline_latency_units": 123,
                "parity_passed": True,
            },
            "expect_fail_closed": True,
            "fail_closed_triggered": True,
            "passed": True,
        }
        if neg_overrides:
            neg_details.update(neg_overrides)
        cases = [
            {
                "record_type": "case",
                "suite_version": "cognition-bench/v1",
                "case_id": "acal-01",
                "domain": "acal_ablation",
                "engine_id": "arkhe-agent/acal-ablation/v1",
                "capability_tier": "baseline-deterministic",
                "passed": True,
                "score_bps": 10000,
                "output_digest": digest,
                "worker_record_digest": digest,
                "details": pos_details,
            },
            {
                "record_type": "case",
                "suite_version": "cognition-bench/v1",
                "case_id": "acal-02-noop",
                "domain": "acal_ablation",
                "engine_id": "arkhe-agent/acal-ablation/v1",
                "capability_tier": "baseline-deterministic",
                "passed": True,
                "score_bps": 10000,
                "output_digest": digest,
                "worker_record_digest": digest,
                "details": neg_details,
            },
        ]
        summary = {
            "record_type": "summary",
            "suite_version": "cognition-bench/v1",
            "capability_tier": "baseline-deterministic",
            "claim_boundary": "baseline deterministic suite only; does not demonstrate causal validity or AGI capability",
            "total_cases": 2,
            "passed_cases": 2,
            "overall_score_bps": 10000,
            "domains": {"acal_ablation": {"total": 2, "passed": 2, "mean_score_bps": 10000}},
            "calibration_metrics": {
                "calibrated_cases": 2,
                "insufficient_history_cases": 1,
                "max_brier_score_ppm": 250000,
                "max_expected_calibration_error_bps": 0,
            },
            "suite_digest": digest,
        }
        baseline = sample_baseline()
        baseline["min_total_cases"] = 2
        baseline["domains"] = {"acal_ablation": {"min_cases": 2, "min_mean_score_bps": 10000}}
        baseline["acal_bounds"] = {
            "min_seed_count": 20,
            "max_p_value_upper_bound": 0.05,
            "min_negative_control_cases": 1,
            "allowed_tau_labels": ["DERIVADO", "HIPÓTESE"],
            "required_tau_labels": ["DERIVADO", "HIPÓTESE"],
        }
        out = "\n".join(json.dumps(r, ensure_ascii=False) for r in [*cases, summary]) + "\n"
        return out, baseline

    def test_valid_acal_ablation_passes(self):
        out, baseline = self._sample_acal_pair()
        self.assertEqual(bench.verify_against_baseline(out, out, baseline), [])

    def test_acal_insufficient_seeds_rejected(self):
        out, baseline = self._sample_acal_pair(positive_overrides={"seed_count": 19})
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("seed_count" in e for e in errors))

    def test_acal_non_significant_p_value_rejected(self):
        out, baseline = self._sample_acal_pair(positive_overrides={"p_value_upper_bound": 0.05})
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("p_value_upper_bound" in e for e in errors))

    def test_acal_confirmado_claim_rejected(self):
        out, baseline = self._sample_acal_pair(positive_overrides={"tau_label": "CONFIRMADO"})
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("CONFIRMADO" in e for e in errors))

    def test_acal_iit_phi_reference_rejected(self):
        out, baseline = self._sample_acal_pair(positive_overrides={"notes": "IIT Φ=0.4"})
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("IIT Φ" in e for e in errors))

    def _sample_runtime_anti_mimicry_report(
        self,
        coupled_overrides=None,
        lesioned_overrides=None,
        neg_overrides=None,
    ):
        digest = "c" * 64
        coupled_details = {
            "schema_version": bench.ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION,
            "case_id": "acal-http-01-coupled-baseline",
            "case_kind": "coupled",
            "provenance": bench.PROVENANCE_RUNTIME_HTTP_OBSERVED,
            "tau_status": bench.TAU_STATUS_RUNTIME_UNATTESTED,
            "tau_label": "REPORTADO",
            "criteria_tau_label": "HIPÓTESE",
            "http_endpoint": "/v1/acal/evaluate",
            "http_status": 200,
            "error_code": None,
            "lesion_target": "none",
            "seed_count": 20,
            "expect_fail_closed": False,
            "fail_closed_triggered": False,
            "causal_coupling_verified": True,
            "coupled_effective_noise_mean": 0.045,
            "notes": "baseline HTTP acoplado",
        }
        if coupled_overrides:
            coupled_details.update(coupled_overrides)

        lesioned_details = {
            "schema_version": bench.ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION,
            "case_id": "acal-http-02-lesion-metacognition",
            "case_kind": "lesioned",
            "provenance": bench.PROVENANCE_RUNTIME_HTTP_OBSERVED,
            "tau_status": bench.TAU_STATUS_RUNTIME_UNATTESTED,
            "tau_label": "DERIVADO",
            "criteria_tau_label": "HIPÓTESE",
            "http_endpoint": "/v1/acal/evaluate",
            "http_status": 200,
            "error_code": None,
            "lesion_target": "lesion_metacognition",
            "seed_count": 20,
            "expect_fail_closed": False,
            "fail_closed_triggered": False,
            "causal_coupling_verified": True,
            "coupled_effective_noise_mean": 0.045,
            "lesioned_effective_noise_mean": 0.31,
            "welch_t_statistic": 18.4,
            "p_value_upper_bound": 1e-6,
            "notes": "lesão metacognitiva HTTP",
        }
        if lesioned_overrides:
            lesioned_details.update(lesioned_overrides)

        neg_details = {
            "schema_version": bench.ACAL_RUNTIME_ANTI_MIMICRY_SCHEMA_VERSION,
            "case_id": "acal-http-04-anti-mimicry-ungrounded-focus",
            "case_kind": "anti_mimicry_negative_control",
            "provenance": bench.PROVENANCE_RUNTIME_HTTP_OBSERVED,
            "tau_status": bench.TAU_STATUS_RUNTIME_UNATTESTED,
            "tau_label": "REPORTADO",
            "criteria_tau_label": "DERIVADO",
            "http_endpoint": "/v1/acal/evaluate",
            "http_status": 422,
            "error_code": "ACAL_SCHEMA_INVALID",
            "lesion_target": "anti_mimicry_ungrounded_focus",
            "seed_count": 1,
            "expect_fail_closed": True,
            "fail_closed_triggered": True,
            "causal_coupling_verified": False,
            "notes": "controle negativo anti-mimetismo",
        }
        if neg_overrides:
            neg_details.update(neg_overrides)

        cases = [
            {
                "record_type": "case",
                "suite_version": "cognition-bench/v2",
                "case_id": d["case_id"],
                "domain": bench.ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN,
                "engine_id": "arkhe-runtime/http-acal-loopback/v1",
                "capability_tier": "runtime-http-unattested",
                "passed": True,
                "score_bps": 10000,
                "output_digest": digest,
                "worker_record_digest": digest,
                "details": d,
            }
            for d in (coupled_details, lesioned_details, neg_details)
        ]
        summary = {
            "record_type": "summary",
            "suite_version": "cognition-bench/v2",
            "capability_tier": "runtime-http-unattested",
            "claim_boundary": (
                "ephemeral loopback HTTP ACAL runtime validation only (RuntimeObservadoNaoAtestado); "
                "does not demonstrate causal validity or AGI capability"
            ),
            "total_cases": len(cases),
            "passed_cases": len(cases),
            "overall_score_bps": 10000,
            "domains": {
                bench.ACAL_RUNTIME_ANTI_MIMICRY_DOMAIN: {
                    "total": len(cases),
                    "passed": len(cases),
                    "mean_score_bps": 10000,
                }
            },
            "suite_digest": digest,
        }
        return "\n".join(json.dumps(r, ensure_ascii=False) for r in [*cases, summary]) + "\n"

    def test_acal_runtime_anti_mimicry_valid_report_passes(self):
        out = self._sample_runtime_anti_mimicry_report()
        self.assertEqual(bench.verify_runtime_anti_mimicry_report(out, out), [])

    def test_acal_runtime_anti_mimicry_rejects_ungrounded_self_report(self):
        # Se um auto-relato sintético sem acoplamento causal passar com 200 OK
        # sem disparar rejeição fail-closed (422 ACAL_SCHEMA_INVALID), o verificador DEVE falhar.
        out = self._sample_runtime_anti_mimicry_report(
            neg_overrides={
                "http_status": 200,
                "error_code": None,
                "fail_closed_triggered": False,
                "causal_coupling_verified": True,
            }
        )
        errors = bench.verify_runtime_anti_mimicry_report(out, out)
        self.assertTrue(
            any("ungrounded self-report" in e for e in errors),
            f"esperava erro de controle anti-mimetismo, obtido: {errors}",
        )
        self.assertTrue(
            any("422 ACAL_SCHEMA_INVALID" in e for e in errors),
            f"esperava erro exigindo 422 ACAL_SCHEMA_INVALID, obtido: {errors}",
        )

    def test_acal_runtime_anti_mimicry_rejects_confirmado_and_phi(self):
        out_conf = self._sample_runtime_anti_mimicry_report(
            coupled_overrides={"tau_label": "CONFIRMADO"}
        )
        errors_conf = bench.verify_runtime_anti_mimicry_report(out_conf, out_conf)
        self.assertTrue(any("CONFIRMADO" in e for e in errors_conf))

        out_phi = self._sample_runtime_anti_mimicry_report(
            lesioned_overrides={"notes": "metric Φ=0.7"}
        )
        errors_phi = bench.verify_runtime_anti_mimicry_report(out_phi, out_phi)
        self.assertTrue(any("IIT Φ" in e for e in errors_phi))

    def test_acal_runtime_anti_mimicry_rejects_in_memory_tau_status_mixing(self):
        out = self._sample_runtime_anti_mimicry_report(
            coupled_overrides={"tau_status": bench.TAU_STATUS_IN_MEMORY}
        )
        errors = bench.verify_runtime_anti_mimicry_report(out, out)
        self.assertTrue(any(bench.TAU_STATUS_RUNTIME_UNATTESTED in e for e in errors))

    def test_refutes_uncalibrated_or_regressed_acal_parity(self):
        # 1. Null brier_score_ppm or ece_bps on comparative ACAL case must fail closed.
        out, baseline = self._sample_acal_pair(
            positive_overrides={"brier_score_ppm": None, "ece_bps": None}
        )
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("brier_score_ppm" in e for e in errors))
        self.assertTrue(any("ece_bps" in e for e in errors))

        # 2. Regression in ECE, Brier, selective risk, or error recovery vs baseline must fail closed.
        regressed_cmp = {
            "baseline_label": "unmonitored_lesioned",
            "budget_steps": 6,
            "coupled_brier_score_ppm": 350000,
            "baseline_brier_score_ppm": 308750,
            "coupled_ece_bps": 2800,
            "baseline_ece_bps": 2479,
            "coupled_selective_risk_bps": 5000,
            "baseline_selective_risk_bps": 4479,
            "coupled_error_recovery_rate_bps": 1000,
            "baseline_error_recovery_rate_bps": 1562,
            "coupled_latency_units": 92,
            "baseline_latency_units": 121,
            "parity_passed": False,
        }
        out, baseline = self._sample_acal_pair(
            positive_overrides={"baseline_comparison": regressed_cmp}
        )
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("Brier regression" in e for e in errors))
        self.assertTrue(any("ECE regression" in e for e in errors))
        self.assertTrue(any("selective_risk_bps regression" in e for e in errors))
        self.assertTrue(any("error_recovery_rate_bps regression" in e for e in errors))

        # 3. No-op negative control producing false separation must fail closed.
        false_sep_cmp = {
            "baseline_label": "noop_negative_control",
            "budget_steps": 6,
            "coupled_brier_score_ppm": 50000,
            "baseline_brier_score_ppm": 302500,
            "coupled_ece_bps": 200,
            "baseline_ece_bps": 2375,
            "coupled_selective_risk_bps": 700,
            "baseline_selective_risk_bps": 4375,
            "coupled_error_recovery_rate_bps": 9000,
            "baseline_error_recovery_rate_bps": 2535,
            "coupled_latency_units": 95,
            "baseline_latency_units": 123,
            "parity_passed": True,
        }
        out, baseline = self._sample_acal_pair(
            neg_overrides={
                "welch_t_statistic": 12.5,
                "p_value_upper_bound": 0.001,
                "baseline_comparison": false_sep_cmp,
            }
        )
        errors = bench.verify_against_baseline(out, out, baseline)
        self.assertTrue(any("false statistical separation" in e for e in errors))
        self.assertTrue(any("false separation" in e for e in errors))

    def test_ci_blocks_per_category_jagged_frontier_drop(self):
        test_ci_blocks_per_category_jagged_frontier_drop()

    def test_fails_when_ood_long_horizon_partition_missing(self):
        test_fails_when_ood_long_horizon_partition_missing()


def _multi_category_jsonl(
    domain_scores: dict[str, int],
    *,
    overall_score_bps: int,
    ood_partition: dict | None = None,
    ood_cases: list[dict] | None = None,
) -> str:
    digest = "d" * 64
    cases = [
        {
            "record_type": "case",
            "suite_version": "cognition-bench/v2",
            "case_id": f"{dom}-01",
            "domain": dom,
            "engine_id": f"arkhe-agent/{dom}/v1",
            "capability_tier": "baseline-deterministic",
            "passed": score >= 8000,
            "score_bps": score,
            "output_digest": digest,
            "worker_record_digest": digest,
            "details": {},
        }
        for dom, score in domain_scores.items()
    ]
    if ood_cases:
        cases.extend(ood_cases)
    summary: dict = {
        "record_type": "summary",
        "suite_version": "cognition-bench/v2",
        "capability_tier": "baseline-deterministic",
        "claim_boundary": "baseline deterministic suite only; does not demonstrate causal validity or AGI capability",
        "total_cases": len(cases),
        "passed_cases": sum(1 for c in cases if c.get("passed", False)),
        "overall_score_bps": overall_score_bps,
        "domains": {
            dom: {"total": 1, "passed": 1 if score >= 8000 else 0, "mean_score_bps": score}
            for dom, score in domain_scores.items()
        },
        "calibration_metrics": {
            "calibrated_cases": 2,
            "insufficient_history_cases": 1,
            "max_brier_score_ppm": 250000,
            "max_expected_calibration_error_bps": 0,
        },
        "suite_digest": digest,
    }
    if ood_partition is not None:
        summary["ood_long_horizon"] = ood_partition
    return "\n".join(json.dumps(r, ensure_ascii=False) for r in [*cases, summary]) + "\n"


def _multi_category_baseline(
    domain_floors: dict[str, int],
    *,
    min_overall_score_bps: int = 8500,
    frontier_parity: dict | None = None,
    ood_benchmark_gate: dict | None = None,
) -> dict:
    baseline: dict = {
        "suite_version": "cognition-bench/v2",
        "expected_capability_tier": "baseline-deterministic",
        "min_total_cases": len(domain_floors),
        "min_overall_score_bps": min_overall_score_bps,
        "expected_suite_digest": "d" * 64,
        "domains": {
            dom: {"min_cases": 1, "min_mean_score_bps": floor}
            for dom, floor in domain_floors.items()
        },
        "calibration_bounds": {
            "min_calibrated_cases": 2,
            "min_insufficient_history_cases": 1,
            "max_brier_score_ppm": 250000,
            "max_expected_calibration_error_bps": 0,
        },
    }
    if frontier_parity is not None:
        baseline["frontier_parity"] = frontier_parity
    if ood_benchmark_gate is not None:
        baseline["ood_benchmark_gate"] = ood_benchmark_gate
    return baseline


def test_ci_blocks_per_category_jagged_frontier_drop() -> None:
    """CI deve bloquear queda pontual por categoria mesmo quando a média agregada sobe."""
    baseline = _multi_category_baseline(
        {
            "reasoning": 8000,
            "planning": 8200,
            "learning": 8000,
            "elementary_counting": 8000,
        },
        min_overall_score_bps=8500,
        frontier_parity={
            "human_parity_floor_bps": 8000,
            "max_category_drop_bps": 0,
            "category_floors_bps": {
                "reasoning": 8000,
                "planning": 8200,
                "learning": 8000,
                "elementary_counting": 9000,
            },
        },
    )

    # 1. Média agregada sobe para 8875 (>= 8500), mas `elementary_counting` colapsa para 5500.
    jagged_out = _multi_category_jsonl(
        {
            "reasoning": 10000,
            "planning": 10000,
            "learning": 10000,
            "elementary_counting": 5500,
        },
        overall_score_bps=8875,
    )
    gate = bench.FrontierParityDiffGate.from_baseline(baseline)
    cases, summary = bench.parse_jsonl(jagged_out)
    gate_errors = gate.evaluate(summary, cases)
    assert gate_errors, "FrontierParityDiffGate deve bloquear colapso pontual de categoria"
    assert any("elementary_counting" in e and "jagged frontier" in e.lower() for e in gate_errors)

    ci_errors = bench.verify_against_baseline(jagged_out, jagged_out, baseline)
    assert ci_errors, "verify_against_baseline deve falhar em queda por categoria"
    assert any("elementary_counting" in e for e in ci_errors)

    # 2. Categoria adicional abaixo do piso de paridade humana também é bloqueada.
    extra_cat_out = _multi_category_jsonl(
        {
            "reasoning": 9800,
            "planning": 9800,
            "learning": 9800,
            "elementary_counting": 9800,
            "tool_recovery": 6200,
        },
        overall_score_bps=9080,
    )
    extra_errors = bench.verify_against_baseline(extra_cat_out, extra_cat_out, baseline)
    assert any("tool_recovery" in e for e in extra_errors)

    # 3. Quando todas as categorias atendem ao piso de paridade humana, o gate aprova.
    passing_out = _multi_category_jsonl(
        {
            "reasoning": 9000,
            "planning": 9000,
            "learning": 9000,
            "elementary_counting": 9200,
        },
        overall_score_bps=9050,
    )
    assert bench.verify_against_baseline(passing_out, passing_out, baseline) == []


def test_fails_when_ood_long_horizon_partition_missing() -> None:
    """Gate OOD deve falhar fechado sem partição OOD transversal de longo horizonte (sem warning)."""
    domain_scores = {"causal": 9500, "planning": 9500}
    no_ood_out = _multi_category_jsonl(domain_scores, overall_score_bps=9500)
    baseline = _multi_category_baseline(
        {"causal": 9000, "planning": 9000},
        min_overall_score_bps=9000,
        ood_benchmark_gate={
            "partition_name": "ood_long_horizon",
            "min_ood_episodes": 2,
            "min_cross_domain_categories": 2,
            "min_horizon_steps": 6,
            "min_ood_score_bps": 8500,
            "required_domains": ["causal", "planning"],
        },
    )

    # 1. Sem partição OOD -> falha fechada (nunca warning permissivo).
    missing_errors = bench.verify_against_baseline(no_ood_out, no_ood_out, baseline)
    assert missing_errors, "Partição OOD ausente deve falhar fechado"
    assert any("ood" in e.lower() and "missing" in e.lower() for e in missing_errors)

    # 2. Chamada explícita com require_ood_partition=True também falha fechado mesmo sem chave no baseline.
    plain_baseline = _multi_category_baseline(
        {"causal": 9000, "planning": 9000}, min_overall_score_bps=9000
    )
    req_errors = bench.verify_against_baseline(
        no_ood_out, no_ood_out, plain_baseline, require_ood_partition=True
    )
    assert any("ood" in e.lower() and "missing" in e.lower() for e in req_errors)

    # 3. Tentativa de reativar fallback de warning permissivo é bloqueada fail-closed.
    warn_baseline = copy.deepcopy(baseline)
    warn_baseline["ood_benchmark_gate"]["warn_only"] = True
    warn_errors = bench.verify_against_baseline(no_ood_out, no_ood_out, warn_baseline)
    assert any("warning" in e.lower() and "forbidden" in e.lower() for e in warn_errors)

    warn_status_out = _multi_category_jsonl(
        domain_scores,
        overall_score_bps=9500,
        ood_partition={
            "schema_version": bench.OOD_BENCHMARK_GATE_SCHEMA_VERSION,
            "partition": "ood_long_horizon",
            "episode_count": 0,
            "domains": [],
            "min_horizon_steps": 0,
            "mean_score_bps": 0,
            "status": "warning",
        },
    )
    warn_status_errors = bench.verify_against_baseline(warn_status_out, warn_status_out, baseline)
    assert any("warning" in e.lower() and "forbidden" in e.lower() for e in warn_status_errors)

    # 4. Partição OOD com horizonte curto ou domínio único (não transversal) falha fechado.
    shallow_ood_out = _multi_category_jsonl(
        domain_scores,
        overall_score_bps=9500,
        ood_partition={
            "schema_version": bench.OOD_BENCHMARK_GATE_SCHEMA_VERSION,
            "partition": "ood_long_horizon",
            "episode_count": 2,
            "domains": ["causal"],
            "min_horizon_steps": 3,
            "mean_score_bps": 9200,
            "status": "passed",
        },
    )
    shallow_errors = bench.verify_against_baseline(shallow_ood_out, shallow_ood_out, baseline)
    assert any("cross-domain" in e.lower() for e in shallow_errors)
    assert any("horizon" in e.lower() for e in shallow_errors)

    # 5. Partição OOD transversal de longo horizonte válida passa.
    valid_ood_out = _multi_category_jsonl(
        domain_scores,
        overall_score_bps=9500,
        ood_partition={
            "schema_version": bench.OOD_BENCHMARK_GATE_SCHEMA_VERSION,
            "partition": "ood_long_horizon",
            "episode_count": 4,
            "domains": ["causal", "planning"],
            "min_horizon_steps": 8,
            "mean_score_bps": 9100,
            "status": "passed",
        },
    )
    assert bench.verify_against_baseline(valid_ood_out, valid_ood_out, baseline) == []


if __name__ == "__main__":
    unittest.main()

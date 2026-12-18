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


if __name__ == "__main__":
    unittest.main()

//! Consumer-failing integration test for the `acal_ablation` domain in
//! `arkhe-eval-worker` (cognition-bench/v1).
//!
//! Fails if:
//! - `arkhe-eval-worker` drops `BroadcastToMetacognition`, `NoiseThresholdCalibrator`,
//!   `AttentionSchemaSelfModel`, or `AstDissociationReport` calls;
//! - any `lesion_*` hook becomes a no-op (failing to achieve `p < 0.05` separation);
//! - a no-op negative control or `n < 20` seed count is not rejected fail-closed;
//! - output becomes non-deterministic or emits prohibited `CONFIRMADO` / IIT `Φ` claims.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn run_eval_worker(dataset_jsonl: &str, tag: &str) -> String {
    let tmp_dir =
        std::env::temp_dir().join(format!("arkhe-acal-eval-test-{}-{tag}", std::process::id()));
    let _ = fs::create_dir_all(&tmp_dir);
    let dataset_path: PathBuf = tmp_dir.join("dataset.jsonl");
    let output_path: PathBuf = tmp_dir.join("output.jsonl");
    fs::write(&dataset_path, dataset_jsonl).expect("write temp dataset");

    let status = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
        .arg("--suite")
        .arg("--dataset")
        .arg(&dataset_path)
        .arg("--output")
        .arg(&output_path)
        .status()
        .expect("spawn arkhe-eval-worker");
    assert!(status.success(), "arkhe-eval-worker exited with {status}");

    let out = fs::read_to_string(&output_path).expect("read worker output");
    let _ = fs::remove_dir_all(&tmp_dir);
    out
}

#[test]
fn eval_worker_acal_domain_fails_on_noop_lesion() {
    // 1. Guardrail: ensure arkhe-eval-worker invokes canonical ACAL trait contracts.
    let worker_src = include_str!("../src/bin/arkhe-eval-worker.rs");
    for required_symbol in [
        "BroadcastToMetacognition",
        "broadcast_plan_to_metacognition",
        "NoiseThresholdCalibrator",
        "derive_baseline",
        "AttentionSchemaSelfModel",
        "execute_attention_process_step",
        "AstDissociationReport",
    ] {
        assert!(
            worker_src.contains(required_symbol),
            "arkhe-eval-worker.rs dropped required ACAL contract symbol: {required_symbol}"
        );
    }

    // 2. Build a deterministic test dataset containing:
    //    - all 5 positive coupled/lesioned ACAL cases (n = 32),
    //    - GWT+HOT and AST no-op negative controls with expect_fail_closed = false (MUST fail),
    //    - an insufficient-seed case (n = 19 < 20) with expect_fail_closed = false (MUST fail).
    let cases = [
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "pos-01-coupled",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "none",
            "seed_count": 32,
            "initial_seed": 1,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "pos-02-lesion-meta",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "lesion_metacognition",
            "seed_count": 32,
            "initial_seed": 1,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "pos-03-lesion-broadcast",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "lesion_broadcast",
            "seed_count": 32,
            "initial_seed": 1,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "pos-04-lesion-ast",
            "domain": "acal_ablation",
            "protocol": "attention_schema",
            "lesion_target": "lesion_attention_schema",
            "seed_count": 32,
            "initial_seed": 101,
            "steps_per_seed": 24,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "pos-05-lesion-pm",
            "domain": "acal_ablation",
            "protocol": "attention_schema",
            "lesion_target": "lesion_process_self_model",
            "seed_count": 32,
            "initial_seed": 101,
            "steps_per_seed": 24,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "neg-01-gwt-hot-noop-must-fail",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "noop_negative_control",
            "seed_count": 32,
            "initial_seed": 1,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "neg-02-ast-noop-must-fail",
            "domain": "acal_ablation",
            "protocol": "attention_schema",
            "lesion_target": "noop_negative_control",
            "seed_count": 32,
            "initial_seed": 101,
            "steps_per_seed": 24,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v1",
            "case_id": "neg-03-insufficient-seeds-must-fail",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "lesion_metacognition",
            "seed_count": 19,
            "initial_seed": 1,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
    ];
    let dataset = cases
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    let run_a = run_eval_worker(&dataset, "a");
    let run_b = run_eval_worker(&dataset, "b");
    assert_eq!(
        run_a, run_b,
        "arkhe-eval-worker ACAL output must be deterministic"
    );

    // Epistemic discipline: zero CONFIRMADO runtime claims and zero IIT Φ references.
    assert!(
        !run_a.to_lowercase().contains("confirmado"),
        "benchmark output must never emit CONFIRMADO runtime claims"
    );
    assert!(
        !run_a.contains('Φ') && !run_a.to_lowercase().contains("integrated information"),
        "benchmark output must never emit IIT Φ references"
    );

    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    for line in run_a.lines() {
        let rec: Value = serde_json::from_str(line).expect("valid JSONL record");
        if rec["record_type"] == "case" {
            let cid = rec["case_id"].as_str().expect("case_id").to_owned();
            by_id.insert(cid, rec);
        }
    }

    for pos_id in [
        "pos-01-coupled",
        "pos-02-lesion-meta",
        "pos-03-lesion-broadcast",
        "pos-04-lesion-ast",
        "pos-05-lesion-pm",
    ] {
        let rec = by_id
            .get(pos_id)
            .unwrap_or_else(|| panic!("missing {pos_id}"));
        assert_eq!(
            rec["passed"],
            json!(true),
            "positive ACAL case {pos_id} failed (lesion_* hook may be a no-op): {rec}"
        );
        assert_eq!(rec["score_bps"], json!(10_000));
        let details = &rec["details"];
        assert!(details["seed_count"].as_u64().unwrap_or(0) >= 20);
        assert!(details["welch_t_statistic"].as_f64().unwrap_or(0.0) > 0.0);
        assert!(details["p_value_upper_bound"].as_f64().unwrap_or(1.0) < 0.05);
        assert_eq!(details["tau_status"], json!("DerivadoSimulacaoEmMemoria"));
        assert_eq!(details["tau_label"], json!("DERIVADO"));
        assert_eq!(details["fail_closed_triggered"], json!(false));
    }

    // Provisional AST thresholds must be tagged HIPÓTESE.
    for ast_id in ["pos-04-lesion-ast", "pos-05-lesion-pm"] {
        let details = &by_id[ast_id]["details"];
        assert_eq!(details["criteria_tau_status"], json!("Hipotese"));
        assert_eq!(details["criteria_tau_label"], json!("HIPÓTESE"));
    }

    // No-op negative controls and n < 20 MUST fail closed when expect_fail_closed is false.
    for neg_id in [
        "neg-01-gwt-hot-noop-must-fail",
        "neg-02-ast-noop-must-fail",
        "neg-03-insufficient-seeds-must-fail",
    ] {
        let rec = by_id
            .get(neg_id)
            .unwrap_or_else(|| panic!("missing {neg_id}"));
        assert_eq!(
            rec["passed"],
            json!(false),
            "negative control {neg_id} MUST fail when expect_fail_closed=false: {rec}"
        );
        assert_eq!(rec["score_bps"], json!(0));
        assert_eq!(rec["details"]["fail_closed_triggered"], json!(true));
    }
}

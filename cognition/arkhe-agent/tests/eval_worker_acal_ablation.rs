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
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn run_eval_worker_from_path(dataset_path: &Path, tag: &str) -> String {
    let tmp_dir =
        std::env::temp_dir().join(format!("arkhe-acal-eval-test-{}-{tag}", std::process::id()));
    let _ = fs::create_dir_all(&tmp_dir);
    let output_path: PathBuf = tmp_dir.join("output.jsonl");

    let status = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
        .arg("--suite")
        .arg("--dataset")
        .arg(dataset_path)
        .arg("--output")
        .arg(&output_path)
        .status()
        .expect("spawn arkhe-eval-worker");
    assert!(status.success(), "arkhe-eval-worker exited with {status}");

    let out = fs::read_to_string(&output_path).expect("read worker output");
    let _ = fs::remove_dir_all(&tmp_dir);
    out
}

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
    for (idx, line) in worker_src.lines().enumerate() {
        let trimmed = line.trim();
        assert!(
            !(trimmed.starts_with("let _ =") && trimmed.contains("lesion_")),
            "arkhe-eval-worker.rs:{} silently discards a LesionReport via `let _ =`: {trimmed}",
            idx + 1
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

    // No-op controls MUST fail closed inside calibration/error-recovery when LesionReport
    // does not confirm the requested lesion, before producing baseline_comparison metrics.
    for (neg_id, expected_lesion) in [
        ("neg-01-gwt-hot-noop-must-fail", "lesion_metacognition"),
        ("neg-02-ast-noop-must-fail", "lesion_attention_schema"),
    ] {
        let details = &by_id[neg_id]["details"];
        assert!(
            details["baseline_comparison"].is_null(),
            "{neg_id}: unconfirmed LesionReport must fail closed before emitting baseline_comparison: {details}"
        );
        let notes = details["notes"].as_str().unwrap_or("");
        assert!(
            notes.contains("calibration/error-recovery evaluation failed")
                && notes.contains(expected_lesion),
            "{neg_id}: expected fail-closed LesionReport rejection for {expected_lesion}, got notes: {notes}"
        );
    }
}

#[test]
fn acal_ablation_reports_calibration_and_error_recovery_vs_baseline() {
    let cases = [
        json!({
            "suite_version": "cognition-bench/v2",
            "case_id": "rec-01-gwt-hot-tool-recovery",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "lesion_metacognition",
            "seed_count": 32,
            "initial_seed": 201,
            "budget_steps": 8,
            "error_recovery_scenario": true,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v2",
            "case_id": "rec-02-ast-tool-recovery",
            "domain": "acal_ablation",
            "protocol": "attention_schema",
            "lesion_target": "lesion_attention_schema",
            "seed_count": 32,
            "initial_seed": 301,
            "steps_per_seed": 24,
            "budget_steps": 8,
            "error_recovery_scenario": true,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
            "suite_version": "cognition-bench/v2",
            "case_id": "rec-03-noop-negative-control",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "noop_negative_control",
            "seed_count": 32,
            "initial_seed": 201,
            "budget_steps": 8,
            "error_recovery_scenario": true,
            "expect_fail_closed": true,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
    ];
    let dataset = cases
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    let output = run_eval_worker(&dataset, "cal-recovery");
    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut summary: Option<Value> = None;
    for line in output.lines() {
        let rec: Value = serde_json::from_str(line).expect("valid JSONL record");
        if rec["record_type"] == "case" {
            let cid = rec["case_id"].as_str().expect("case_id").to_owned();
            by_id.insert(cid, rec);
        } else if rec["record_type"] == "summary" {
            summary = Some(rec);
        }
    }

    // Summary calibration_metrics MUST aggregate non-null ACAL calibration results.
    let sum = summary.expect("missing summary record");
    assert_eq!(sum["calibration_metrics"]["calibrated_cases"], json!(2));
    assert!(sum["calibration_metrics"]["max_brier_score_ppm"].is_u64());
    assert!(sum["calibration_metrics"]["max_expected_calibration_error_bps"].is_u64());

    // Positive comparative scenarios MUST report non-null calibration, selective risk,
    // error recovery, budget, tau_label, and beat the unmonitored baseline under identical budget.
    for cid in ["rec-01-gwt-hot-tool-recovery", "rec-02-ast-tool-recovery"] {
        let rec = &by_id[cid];
        assert_eq!(rec["passed"], json!(true), "case {cid} failed: {rec}");
        let d = &rec["details"];
        assert_eq!(d["tau_label"], json!("DERIVADO"));
        assert_eq!(d["budget_steps"], json!(8));

        let brier = d["brier_score_ppm"].as_u64().expect("brier_score_ppm");
        let ece = d["ece_bps"].as_u64().expect("ece_bps");
        let sel_risk = d["selective_risk_bps"]
            .as_u64()
            .expect("selective_risk_bps");
        let err_rec = d["error_recovery_rate_bps"]
            .as_u64()
            .expect("error_recovery_rate_bps");

        let cmp = &d["baseline_comparison"];
        assert_eq!(cmp["budget_steps"], json!(8));
        assert_eq!(cmp["parity_passed"], json!(true));
        assert_eq!(cmp["coupled_brier_score_ppm"], json!(brier));
        assert_eq!(cmp["coupled_ece_bps"], json!(ece));
        assert_eq!(cmp["coupled_selective_risk_bps"], json!(sel_risk));
        assert_eq!(cmp["coupled_error_recovery_rate_bps"], json!(err_rec));

        assert!(
            brier < cmp["baseline_brier_score_ppm"].as_u64().unwrap(),
            "{cid}: coupled Brier must improve over unmonitored baseline"
        );
        assert!(
            ece < cmp["baseline_ece_bps"].as_u64().unwrap(),
            "{cid}: coupled ECE must improve over unmonitored baseline"
        );
        assert!(
            sel_risk < cmp["baseline_selective_risk_bps"].as_u64().unwrap(),
            "{cid}: coupled selective_risk_bps must improve over unmonitored baseline"
        );
        assert!(
            err_rec > cmp["baseline_error_recovery_rate_bps"].as_u64().unwrap(),
            "{cid}: coupled error_recovery_rate_bps must exceed unmonitored baseline"
        );
    }

    // No-op negative control MUST fail closed and produce zero false separation.
    let noop = &by_id["rec-03-noop-negative-control"];
    assert_eq!(noop["passed"], json!(true));
    assert_eq!(noop["details"]["fail_closed_triggered"], json!(true));
    assert!(
        noop["details"]["baseline_comparison"].is_null(),
        "no-op LesionReport must fail closed before emitting baseline_comparison: {noop}"
    );
    assert!(
        noop["details"]["brier_score_ppm"].is_null(),
        "no-op LesionReport must fail closed before emitting brier_score_ppm: {noop}"
    );
    let noop_notes = noop["details"]["notes"].as_str().unwrap_or("");
    assert!(
        noop_notes.contains("calibration/error-recovery evaluation failed")
            && noop_notes.contains("lesion_metacognition"),
        "no-op LesionReport must fail closed with explicit rejection notes, got: {noop_notes}"
    );
    let noop_cmp = &noop["details"]["baseline_comparison"];
    assert_eq!(
        noop_cmp["coupled_brier_score_ppm"],
        noop_cmp["baseline_brier_score_ppm"]
    );
    assert_eq!(noop_cmp["coupled_ece_bps"], noop_cmp["baseline_ece_bps"]);
    assert_eq!(
        noop_cmp["coupled_selective_risk_bps"],
        noop_cmp["baseline_selective_risk_bps"]
    );
    assert_eq!(
        noop_cmp["coupled_error_recovery_rate_bps"],
        noop_cmp["baseline_error_recovery_rate_bps"]
    );
}

#[test]
fn eval_worker_v2_suite_digest_matches_baseline_json() {
    // Contrato de paridade consumidor: exige igualdade exata entre o `suite_digest`
    // emitido por `arkhe-eval-worker` sobre `cognition/benchmarks/v2/suite.jsonl`
    // e o `expected_suite_digest` fixado em `cognition/benchmarks/v2/baseline.json`.
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("diretório cognition")
        .parent()
        .expect("raiz do repositório");
    let baseline_path = repo_root.join("cognition/benchmarks/v2/baseline.json");
    let baseline_raw = fs::read_to_string(&baseline_path)
        .unwrap_or_else(|e| panic!("falha ao ler {}: {e}", baseline_path.display()));
    let baseline: Value =
        serde_json::from_str(&baseline_raw).expect("baseline.json deve ser JSON válido");

    let dataset_rel = baseline["dataset"]
        .as_str()
        .expect("baseline.json deve definir dataset");
    let dataset_path = repo_root.join(dataset_rel);
    let expected_digest = baseline["expected_suite_digest"]
        .as_str()
        .expect("baseline.json deve definir expected_suite_digest");
    assert!(
        expected_digest.len() == 64
            && expected_digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "expected_suite_digest inválido em baseline.json: {expected_digest}"
    );

    let run_a = run_eval_worker_from_path(&dataset_path, "v2-baseline-a");
    let run_b = run_eval_worker_from_path(&dataset_path, "v2-baseline-b");
    assert_eq!(
        run_a, run_b,
        "saída JSONL de cognition-bench/v2 deve ser determinística entre execuções"
    );

    // Disciplina epistêmica: zero alegações de CONFIRMADO em runtime e zero referências a IIT Φ.
    assert!(
        !run_a.to_lowercase().contains("confirmado"),
        "saída JSONL de cognition-bench/v2 não pode conter alegação CONFIRMADO"
    );
    assert!(
        !run_a.contains('Φ') && !run_a.to_lowercase().contains("integrated information"),
        "saída JSONL de cognition-bench/v2 não pode conter referências a IIT Φ"
    );

    let mut summaries = Vec::new();
    for line in run_a.lines() {
        let rec: Value = serde_json::from_str(line).expect("registro JSONL válido");
        if rec["record_type"] == "summary" {
            summaries.push(rec);
        }
    }
    assert_eq!(
        summaries.len(),
        1,
        "cognition-bench/v2 deve emitir exatamente 1 registro summary"
    );
    let summary = &summaries[0];

    assert_eq!(
        summary["suite_version"], baseline["suite_version"],
        "suite_version divergente do baseline.json"
    );
    let total_cases = summary["total_cases"].as_u64().expect("total_cases");
    let passed_cases = summary["passed_cases"].as_u64().expect("passed_cases");
    let min_total_cases = baseline["min_total_cases"]
        .as_u64()
        .expect("min_total_cases");
    assert_eq!(
        passed_cases, total_cases,
        "todos os casos de cognition-bench/v2 devem passar ({passed_cases}/{total_cases})"
    );
    assert!(
        total_cases >= min_total_cases,
        "total_cases ({total_cases}) < min_total_cases ({min_total_cases})"
    );
    let overall_score_bps = summary["overall_score_bps"]
        .as_u64()
        .expect("overall_score_bps");
    let min_overall_score_bps = baseline["min_overall_score_bps"]
        .as_u64()
        .expect("min_overall_score_bps");
    assert!(
        overall_score_bps >= min_overall_score_bps,
        "overall_score_bps ({overall_score_bps}) < min_overall_score_bps ({min_overall_score_bps})"
    );

    let actual_digest = summary["suite_digest"]
        .as_str()
        .expect("summary deve conter suite_digest");
    assert_eq!(
        actual_digest, expected_digest,
        "suite_digest emitido por arkhe-eval-worker divergiu de cognition/benchmarks/v2/baseline.json"
    );
}

#[test]
fn eval_worker_rejects_unknown_fields_duplicate_keys_and_nfc_collisions() {
    let bin = env!("CARGO_BIN_EXE_arkhe-eval-worker");

    // 1. `--single-seed --case-json` com campo extra desconhecido deve falhar fail-closed.
    let case_extra_field = r#"{"case_id":"strict-extra","protocol":"gwt_hot","lesion_target":"none","seed_count":32,"initial_seed":1,"expect_fail_closed":false,"tau_status":"DerivadoSimulacaoEmMemoria","unexpected_field":true}"#;
    let out_extra = Command::new(bin)
        .args([
            "--single-seed",
            "--seed-index",
            "0",
            "--case-json",
            case_extra_field,
        ])
        .output()
        .expect("executar arkhe-eval-worker --case-json com campo extra");
    assert!(
        !out_extra.status.success(),
        "--case-json com campo extra desconhecido deve retornar saída não-zero"
    );

    // 2. `--single-seed --case-json` com chave duplicada deve falhar fail-closed.
    let case_dup_key = r#"{"case_id":"strict-dup","protocol":"gwt_hot","lesion_target":"none","seed_count":32,"seed_count":19,"initial_seed":1,"expect_fail_closed":false,"tau_status":"DerivadoSimulacaoEmMemoria"}"#;
    let out_dup = Command::new(bin)
        .args([
            "--single-seed",
            "--seed-index",
            "0",
            "--case-json",
            case_dup_key,
        ])
        .output()
        .expect("executar arkhe-eval-worker --case-json com chave duplicada");
    assert!(
        !out_dup.status.success(),
        "--case-json com chave duplicada deve retornar saída não-zero"
    );
    let stderr_dup = String::from_utf8_lossy(&out_dup.stderr);
    assert!(
        stderr_dup.contains("chave JSON duplicada"),
        "erro esperado de chave duplicada em --case-json, obteve: {stderr_dup}"
    );

    // 3. `--single-seed --case-json` com colisão Unicode NFC (`caf\u{00e9}` vs `cafe\u{0301}`)
    //    deve falhar fail-closed por chave duplicada antes da desserialização tipada.
    let case_nfc = "{\"case_id\":\"strict-nfc\",\"protocol\":\"gwt_hot\",\"lesion_target\":\"none\",\"seed_count\":32,\"initial_seed\":1,\"expect_fail_closed\":false,\"tau_status\":\"DerivadoSimulacaoEmMemoria\",\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
    let out_nfc = Command::new(bin)
        .args([
            "--single-seed",
            "--seed-index",
            "0",
            "--case-json",
            case_nfc,
        ])
        .output()
        .expect("executar arkhe-eval-worker --case-json com colisão NFC");
    assert!(
        !out_nfc.status.success(),
        "--case-json com colisão NFC deve retornar saída não-zero"
    );
    let stderr_nfc = String::from_utf8_lossy(&out_nfc.stderr);
    assert!(
        stderr_nfc.contains("chave JSON duplicada"),
        "erro esperado de colisão NFC em --case-json, obteve: {stderr_nfc}"
    );

    // 4. Modo interativo (stdin) com chave duplicada e com colisão NFC deve falhar fail-closed.
    for (label, payload) in [
        (
            "stdin-duplicate-key",
            "{\"id\":\"req-1\",\"id\":\"req-2\",\"task\":{\"kind\":\"arithmetic_expression\",\"expression\":\"1 + 1\"},\"observations\":[]}\n",
        ),
        (
            "stdin-nfc-collision",
            "{\"id\":\"req-nfc\",\"task\":{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2},\"observations\":[]}\n",
        ),
    ] {
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("falha ao iniciar worker interativo ({label}): {e}"));
        {
            let mut stdin = child.stdin.take().expect("stdin do worker");
            stdin
                .write_all(payload.as_bytes())
                .unwrap_or_else(|e| panic!("falha ao gravar stdin ({label}): {e}"));
        }
        let output = child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("falha ao aguardar worker ({label}): {e}"));
        assert!(
            !output.status.success(),
            "stdin ({label}) deve encerrar com saída não-zero fail-closed"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("chave JSON duplicada"),
            "stdin ({label}) deve reportar chave JSON duplicada, obteve: {stderr}"
        );
    }
}

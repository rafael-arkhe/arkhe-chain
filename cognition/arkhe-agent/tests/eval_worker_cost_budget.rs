//! Teste consumidor/integração para contabilidade externa de recursos por seed
//! em `arkhe-eval-worker` (`--suite --isolated-seeds` + `--single-seed`).
//!
//! Falha caso:
//! - qualquer seed executada no runner multi-seed não possua registro válido de
//!   `wall_time_ms`, `cpu_time_ms` e `peak_rss_kib` em `SeedComputeAccounting`;
//! - o resumo consolidado `compute_accounting` divirja dos registros por seed;
//! - o modo CLI `--single-seed` deixe de executar uma seed isolada;
//! - o interior de `run_acal_ast_episode` seja instrumentado diretamente com
//!   `Instant::now` ou leitura direta de `/proc/`.

use arkhe_agent::{ComputeAccountingSummary, SeedComputeAccounting};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn run_eval_worker_isolated(dataset_jsonl: &str, tag: &str) -> String {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-eval-cost-budget-{}-{tag}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&tmp_dir);
    let dataset_path: PathBuf = tmp_dir.join("dataset.jsonl");
    let output_path: PathBuf = tmp_dir.join("output.jsonl");
    fs::write(&dataset_path, dataset_jsonl).expect("write temp dataset");

    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
        .arg("--suite")
        .arg("--isolated-seeds")
        .arg("--dataset")
        .arg(&dataset_path)
        .arg("--output")
        .arg(&output_path)
        .output()
        .expect("spawn arkhe-eval-worker --suite --isolated-seeds");
    assert!(
        output.status.success(),
        "arkhe-eval-worker --isolated-seeds failed with {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let out = fs::read_to_string(&output_path).expect("read isolated worker output");
    let _ = fs::remove_dir_all(&tmp_dir);
    out
}

#[test]
fn records_cpu_memory_and_wall_time_per_seed() {
    // 1. Guardrail estrutural: o interior de `run_acal_ast_episode` não deve ser
    //    instrumentado com `Instant::now` nem leituras diretas de `/proc/`.
    let worker_src = include_str!("../src/bin/arkhe-eval-worker.rs");
    let episode_start = worker_src
        .find("fn run_acal_ast_episode<")
        .expect("run_acal_ast_episode must exist in arkhe-eval-worker.rs");
    let episode_end = worker_src[episode_start..]
        .find("struct AcalCalibrationOutcome")
        .expect("AcalCalibrationOutcome boundary after run_acal_ast_episode");
    let episode_body = &worker_src[episode_start..episode_start + episode_end];
    assert!(
        !episode_body.contains("Instant::now") && !episode_body.contains("/proc/"),
        "run_acal_ast_episode não deve conter instrumentação interna de tempo ou /proc"
    );

    // 2. Verifica execução isolada multi-seed em ambos os protocolos ACAL (n = 20 seeds cada).
    let gwt_case = json!({
        "suite_version": "cognition-bench/v2",
        "case_id": "cost-01-gwt-hot-lesion-meta",
        "domain": "acal_ablation",
        "protocol": "gwt_hot",
        "lesion_target": "lesion_metacognition",
        "seed_count": 20,
        "initial_seed": 1,
        "expect_fail_closed": false,
        "tau_status": "DerivadoSimulacaoEmMemoria"
    });
    let ast_case = json!({
        "suite_version": "cognition-bench/v2",
        "case_id": "cost-02-ast-lesion-schema",
        "domain": "acal_ablation",
        "protocol": "attention_schema",
        "lesion_target": "lesion_attention_schema",
        "seed_count": 20,
        "initial_seed": 101,
        "steps_per_seed": 24,
        "expect_fail_closed": false,
        "tau_status": "DerivadoSimulacaoEmMemoria"
    });
    let dataset = format!("{gwt_case}\n{ast_case}\n");

    let raw_output = run_eval_worker_isolated(&dataset, "multi-seed");

    // Disciplina epistêmica: zero alegações CONFIRMADO ou referências IIT Φ.
    assert!(
        !raw_output.to_lowercase().contains("confirmado"),
        "saída do benchmark nunca deve emitir alegações CONFIRMADO"
    );
    assert!(
        !raw_output.contains('Φ') && !raw_output.to_lowercase().contains("integrated information"),
        "saída do benchmark nunca deve emitir referências IIT Φ"
    );

    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut summary: Option<Value> = None;
    for line in raw_output.lines() {
        let rec: Value = serde_json::from_str(line).expect("valid JSONL record");
        match rec["record_type"].as_str() {
            Some("case") => {
                let cid = rec["case_id"].as_str().expect("case_id").to_owned();
                by_id.insert(cid, rec);
            }
            Some("summary") => summary = Some(rec),
            other => panic!("unexpected record_type: {other:?}"),
        }
    }

    let expected_cases = [
        ("cost-01-gwt-hot-lesion-meta", 1u64, 20usize),
        ("cost-02-ast-lesion-schema", 101u64, 20usize),
    ];
    let mut all_records: Vec<SeedComputeAccounting> = Vec::new();

    for (case_id, initial_seed, seed_count) in expected_cases {
        let rec = by_id
            .get(case_id)
            .unwrap_or_else(|| panic!("missing case record {case_id}"));
        assert_eq!(
            rec["passed"],
            json!(true),
            "isolated multi-seed case {case_id} failed: {rec}"
        );
        assert_eq!(rec["score_bps"], json!(10_000));

        let accounting_val = rec["details"]
            .get("seed_compute_accounting")
            .unwrap_or_else(|| panic!("missing seed_compute_accounting in {case_id}"));
        let records: Vec<SeedComputeAccounting> = serde_json::from_value(accounting_val.clone())
            .expect("deserialize Vec<SeedComputeAccounting>");
        assert_eq!(
            records.len(),
            seed_count,
            "{case_id}: expected {seed_count} SeedComputeAccounting entries, got {}",
            records.len()
        );

        let mut seen_seeds = BTreeSet::new();
        for entry in &records {
            assert!(
                seen_seeds.insert(entry.seed),
                "{case_id}: duplicate SeedComputeAccounting entry for seed {}",
                entry.seed
            );
            assert!(
                entry.wall_time_ms.is_finite() && entry.wall_time_ms > 0.0,
                "{case_id}: invalid wall_time_ms={} for seed {}",
                entry.wall_time_ms,
                entry.seed
            );
            assert!(
                entry.cpu_time_ms.is_finite() && entry.cpu_time_ms > 0.0,
                "{case_id}: invalid cpu_time_ms={} for seed {}",
                entry.cpu_time_ms,
                entry.seed
            );
            assert!(
                entry.peak_rss_kib > 0,
                "{case_id}: invalid peak_rss_kib={} for seed {}",
                entry.peak_rss_kib,
                entry.seed
            );
            assert!(
                entry.is_valid(),
                "{case_id}: SeedComputeAccounting::is_valid() returned false for seed {}",
                entry.seed
            );
        }

        let expected_seeds: BTreeSet<u64> =
            (initial_seed..initial_seed + seed_count as u64).collect();
        assert_eq!(
            seen_seeds, expected_seeds,
            "{case_id}: recorded seeds do not match expected deterministic seed range"
        );

        all_records.extend(records);
    }

    // 3. Verifica consolidação no registro `summary`.
    let sum = summary.expect("missing summary record");
    let sum_acc: ComputeAccountingSummary = serde_json::from_value(
        sum.get("compute_accounting")
            .expect("missing compute_accounting in summary")
            .clone(),
    )
    .expect("deserialize ComputeAccountingSummary");
    let recomputed = ComputeAccountingSummary::from_records(&all_records)
        .expect("recompute ComputeAccountingSummary");
    assert_eq!(sum_acc.measured_seeds, 40);
    assert_eq!(sum_acc.max_peak_rss_kib, recomputed.max_peak_rss_kib);
    assert!(sum_acc.max_peak_rss_kib > 0);
    assert!((sum_acc.total_wall_time_ms - recomputed.total_wall_time_ms).abs() < 1e-9);
    assert!((sum_acc.total_cpu_time_ms - recomputed.total_cpu_time_ms).abs() < 1e-9);

    // 4. Verifica invocação direta do modo CLI `--single-seed`.
    let single_out = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
        .arg("--single-seed")
        .arg("--seed-index")
        .arg("0")
        .arg("--case-json")
        .arg(ast_case.to_string())
        .output()
        .expect("spawn arkhe-eval-worker --single-seed");
    assert!(
        single_out.status.success(),
        "--single-seed exited with {}: {}",
        single_out.status,
        String::from_utf8_lossy(&single_out.stderr)
    );
    let single_json: Value =
        serde_json::from_slice(&single_out.stdout).expect("valid JSON response from --single-seed");
    assert_eq!(single_json["seed"], json!(101));
    assert!(
        single_json["outcome"]["Ok"].is_object(),
        "expected Ok outcome from --single-seed, got {single_json}"
    );
}

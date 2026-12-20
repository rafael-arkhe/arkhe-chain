//! Teste consumidor/integração para contabilização de recursos por seed
//! em `arkhe-eval-worker` tanto em subprocessos isolados (`--suite --isolated-seeds` +
//! `--single-seed`) quanto em modo `--benchmark` (`ComputeCostRecorder`).
//!
//! Falha caso:
//! - qualquer seed executada no runner multi-seed não possua registro válido de
//!   `wall_time_ms`, `cpu_time_ms` e `peak_rss_kib` em `SeedComputeAccounting`;
//! - o resumo consolidado `compute_accounting` divirja dos registros por seed;
//! - o modo CLI `--single-seed` deixe de executar uma seed isolada;
//! - o interior de `run_acal_ast_episode` seja instrumentado diretamente com
//!   `Instant::now` ou leitura direta de `/proc/`;
//! - `arkhe-eval-worker` remover `#![forbid(unsafe_code)]` ou deixar de usar `ComputeCostRecorder`;
//! - a telemetria de host em `--benchmark` contaminar `output_digest`, `worker_record_digest`,
//!   `suite_digest` ou `details` funcionais do caso.

use arkhe_agent::{
    ComputeAccountingSummary, ComputeBudgetStatus, SeedComputeAccounting,
    SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION,
};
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

fn run_eval_worker_with_mode(dataset_jsonl: &str, mode_flag: &str, tag: &str) -> String {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-eval-cost-budget-{}-{tag}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&tmp_dir);
    let dataset_path: PathBuf = tmp_dir.join("dataset.jsonl");
    let output_path: PathBuf = tmp_dir.join("output.jsonl");
    fs::write(&dataset_path, dataset_jsonl).expect("gravar dataset temporário");

    let status = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
        .arg(mode_flag)
        .arg("--dataset")
        .arg(&dataset_path)
        .arg("--output")
        .arg(&output_path)
        .status()
        .expect("executar binário arkhe-eval-worker");
    assert!(status.success(), "arkhe-eval-worker falhou com {status}");

    let out = fs::read_to_string(&output_path).expect("ler saída do worker");
    let _ = fs::remove_dir_all(&tmp_dir);
    out
}

fn parse_cases_and_summary(jsonl: &str) -> (BTreeMap<String, Value>, Value) {
    let mut cases = BTreeMap::new();
    let mut summary = None;
    for line in jsonl.lines() {
        let rec: Value = serde_json::from_str(line).expect("registro JSONL válido");
        match rec["record_type"].as_str() {
            Some("case") => {
                let cid = rec["case_id"].as_str().expect("case_id").to_owned();
                cases.insert(cid, rec);
            }
            Some("summary") => {
                summary = Some(rec);
            }
            other => panic!("record_type inesperado: {other:?}"),
        }
    }
    (cases, summary.expect("registro summary ausente"))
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

#[test]
fn records_in_process_benchmark_compute_cost_without_digest_contamination() {
    // 1. Guardrail estrutural: 100% safe Rust e coletor único ComputeCostRecorder.
    let worker_src = include_str!("../src/bin/arkhe-eval-worker.rs");
    for required in [
        "#![forbid(unsafe_code)]",
        "ComputeCostRecorder",
        "record_seed",
    ] {
        assert!(
            worker_src.contains(required),
            "arkhe-eval-worker.rs deve manter {required}"
        );
    }

    // 2. Dataset multi-seed cobrindo os protocolos GWT+HOT e AST.
    let cases = [
        json!({
            "suite_version": "cognition-bench/v2",
            "case_id": "cost-01-gwt-hot-lesion-meta",
            "domain": "acal_ablation",
            "protocol": "gwt_hot",
            "lesion_target": "lesion_metacognition",
            "seed_count": 20,
            "initial_seed": 11,
            "expect_fail_closed": false,
            "tau_status": "DerivadoSimulacaoEmMemoria"
        }),
        json!({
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
        }),
    ];
    let dataset = cases
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    // Executa duas rodadas em modo --benchmark (com telemetria de host)
    // e uma rodada em modo --suite (sem telemetria de host).
    let bench_a_raw = run_eval_worker_with_mode(&dataset, "--benchmark", "bench-a");
    let bench_b_raw = run_eval_worker_with_mode(&dataset, "--benchmark", "bench-b");
    let suite_raw = run_eval_worker_with_mode(&dataset, "--suite", "suite-det");

    let (bench_a_cases, bench_a_summary) = parse_cases_and_summary(&bench_a_raw);
    let (bench_b_cases, bench_b_summary) = parse_cases_and_summary(&bench_b_raw);
    let (suite_cases, suite_summary) = parse_cases_and_summary(&suite_raw);

    // 3. Isolamento criptográfico: suite_digest não pode ser contaminado pela telemetria.
    assert_eq!(
        bench_a_summary["suite_digest"], suite_summary["suite_digest"],
        "suite_digest em --benchmark foi contaminado pela telemetria de host"
    );
    assert_eq!(
        bench_b_summary["suite_digest"], suite_summary["suite_digest"],
        "suite_digest divergiu entre execuções repetidas com telemetria de host"
    );

    let expected_specs = [
        ("cost-01-gwt-hot-lesion-meta", 20usize, 11u64),
        ("cost-02-ast-lesion-schema", 20usize, 101u64),
    ];

    for (case_id, expected_seeds, initial_seed) in expected_specs {
        let rec_a = bench_a_cases
            .get(case_id)
            .unwrap_or_else(|| panic!("caso {case_id} ausente em bench-a"));
        let rec_b = bench_b_cases
            .get(case_id)
            .unwrap_or_else(|| panic!("caso {case_id} ausente em bench-b"));
        let rec_suite = suite_cases
            .get(case_id)
            .unwrap_or_else(|| panic!("caso {case_id} ausente em suite"));

        assert_eq!(rec_a["passed"], json!(true), "caso {case_id} falhou");
        assert!(
            rec_suite.get("seed_compute_accounting").is_none(),
            "modo --suite padrão não deve emitir telemetria de host no JSONL determinístico"
        );

        // Isolamento dos digests funcionais e detalhes determinísticos por caso.
        assert_eq!(
            rec_a["output_digest"], rec_suite["output_digest"],
            "output_digest de {case_id} contaminado por seed_compute_accounting"
        );
        assert_eq!(
            rec_b["output_digest"], rec_suite["output_digest"],
            "output_digest de {case_id} variou entre execuções"
        );
        assert_eq!(
            rec_a["worker_record_digest"], rec_suite["worker_record_digest"],
            "worker_record_digest de {case_id} contaminado por seed_compute_accounting"
        );
        assert_eq!(
            rec_b["worker_record_digest"], rec_suite["worker_record_digest"],
            "worker_record_digest de {case_id} variou entre execuções"
        );
        assert_eq!(
            rec_a["details"], rec_suite["details"],
            "details determinístico de {case_id} não deve conter telemetria de host"
        );

        // Valida presença, contrato versionado e monotonicidade de seed_compute_accounting.
        for (label, rec) in [("bench-a", rec_a), ("bench-b", rec_b)] {
            let accounting_val = rec
                .get("seed_compute_accounting")
                .unwrap_or_else(|| panic!("{label}/{case_id}: seed_compute_accounting ausente"));
            let raw_entries = accounting_val.as_array().unwrap_or_else(|| {
                panic!("{label}/{case_id}: seed_compute_accounting não é array")
            });
            assert_eq!(
                raw_entries.len(),
                expected_seeds,
                "{label}/{case_id}: esperado {expected_seeds} registros por seed"
            );

            let mut prev_seed: Option<u64> = None;
            let mut prev_peak_rss_kib: u64 = 0;

            for (idx, raw_entry) in raw_entries.iter().enumerate() {
                assert!(
                    raw_entry
                        .get("cpu_time_ms")
                        .and_then(Value::as_f64)
                        .is_some(),
                    "{label}/{case_id}[{idx}]: campo cpu_time_ms ausente ou inválido"
                );
                let entry: SeedComputeAccounting = serde_json::from_value(raw_entry.clone())
                    .unwrap_or_else(|e| {
                        panic!("{label}/{case_id}[{idx}]: falha ao desserializar SeedComputeAccounting: {e}")
                    });

                assert_eq!(
                    entry.schema_version, SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION,
                    "{label}/{case_id}[{idx}]: schema_version inesperado"
                );
                assert_eq!(
                    entry.seed,
                    initial_seed + idx as u64,
                    "{label}/{case_id}[{idx}]: seed fora da sequência determinística"
                );
                if let Some(prev) = prev_seed {
                    assert!(
                        entry.seed > prev,
                        "{label}/{case_id}[{idx}]: seeds devem ser estritamente crescentes"
                    );
                }
                prev_seed = Some(entry.seed);

                assert!(
                    entry.wall_time_ms.is_finite() && entry.wall_time_ms > 0.0,
                    "{label}/{case_id}[{idx}]: wall_time_ms deve ser > 0"
                );
                assert!(
                    entry.peak_rss_kib >= prev_peak_rss_kib,
                    "{label}/{case_id}[{idx}]: peak_rss_kib deve ser monotonicamente não-decrescente ({} < {})",
                    entry.peak_rss_kib,
                    prev_peak_rss_kib
                );
                prev_peak_rss_kib = entry.peak_rss_kib;

                #[cfg(target_os = "linux")]
                {
                    assert!(
                        entry.peak_rss_kib > 0,
                        "{label}/{case_id}[{idx}]: peak_rss_kib deve ser > 0 em Linux"
                    );
                    assert_eq!(
                        entry.budget_status,
                        ComputeBudgetStatus::WithinBudget,
                        "{label}/{case_id}[{idx}]: status de orçamento inesperado em Linux"
                    );
                }
            }
        }
    }
}

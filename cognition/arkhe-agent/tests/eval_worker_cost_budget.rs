//! Teste consumidor/integração para contabilização de custo computacional por seed
//! (`SeedComputeAccounting` + `ComputeCostRecorder`) em `arkhe-eval-worker`.
//!
//! Falha se:
//! - `arkhe-eval-worker` remover `#![forbid(unsafe_code)]` ou deixar de usar `ComputeCostRecorder`;
//! - `seed_compute_accounting` não for emitido para cada seed executada em modo `--benchmark`;
//! - `wall_time_ms` não for `> 0`, `cpu_time_ms` estiver ausente ou `peak_rss_kib` deixar de ser
//!   `> 0` (em Linux) e monotonicamente não-decrescente entre seeds;
//! - a telemetria de host contaminar `output_digest`, `worker_record_digest`, `suite_digest` ou
//!   `details` funcionais do caso.

use arkhe_agent::{
    ComputeBudgetStatus, SeedComputeAccounting, SEED_COMPUTE_ACCOUNTING_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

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
                        .and_then(Value::as_u64)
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
                    entry.wall_time_ms > 0,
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

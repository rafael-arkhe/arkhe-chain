//! Teste de integração fail-closed para `WorkerResourceEnvelope` em `arkhe-eval-worker`.
//!
//! Verifica que exceder `max_rss_bytes`, `max_case_duration_ms` ou `max_suite_duration_ms`
//! aborta o worker com código de saída não-zero e erro estruturado `RESOURCE_ENVELOPE_EXCEEDED`,
//! sem emitir veredito `PASS` nem gravar artefato de saída parcial.

use arkhe_agent::resource_envelope::{
    INVALID_RESOURCE_ENVELOPE_CODE, RESOURCE_ENVELOPE_EXCEEDED_CODE,
};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

struct TempWorkspace {
    dir: PathBuf,
    dataset_path: PathBuf,
    output_path: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str, dataset_jsonl: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-eval-worker-envelope-{}-{tag}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("criar diretório temporário de teste");
        let dataset_path = dir.join("dataset.jsonl");
        let output_path = dir.join("output.jsonl");
        fs::write(&dataset_path, dataset_jsonl).expect("gravar dataset temporário");
        Self {
            dir,
            dataset_path,
            output_path,
        }
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn invoke_worker(ws: &TempWorkspace, extra_args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"));
    cmd.arg("--suite")
        .arg("--dataset")
        .arg(&ws.dataset_path)
        .arg("--output")
        .arg(&ws.output_path);
    for arg in extra_args {
        cmd.arg(arg);
    }
    cmd.output().expect("executar binário arkhe-eval-worker")
}

fn parse_structured_stderr(stderr: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stderr);
    let line = text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or_else(|| panic!("stderr vazio; esperado JSON estruturado"));
    serde_json::from_str::<Value>(line)
        .unwrap_or_else(|e| panic!("stderr não contém JSON estruturado válido ({e}): {text}"))
}

fn assert_no_pass_verdict(ws: &TempWorkspace, output: &Output) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stdout.trim().is_empty(),
        "abortamento fail-closed não deve emitir saída em stdout: {stdout}"
    );
    assert!(
        !stdout.contains("PASS") && !stderr.contains("\"verdict\":\"PASS\""),
        "abortamento fail-closed nunca deve emitir veredito PASS"
    );
    assert!(
        !ws.output_path.exists(),
        "arquivo --output não deve ser gravado após abortamento fail-closed"
    );
}

#[test]
fn eval_worker_aborts_fail_closed_when_rss_or_deadline_exceeded() {
    // 1. Violação estrita de RSS (--max-rss-bytes 1): qualquer processo Linux tem RSS >> 1 byte.
    let minimal_case = json!({
        "suite_version": "cognition-bench/v2",
        "case_id": "rss-envelope-probe",
        "domain": "causal",
        "nodes": ["x", "y"],
        "edges": [{"from": "x", "to": "y", "weight_bps": 10000}],
        "initial_values_bps": {"x": 5000, "y": 0},
        "interventions": [],
        "target_variable": "y",
        "expected_value_bps": 5000
    });
    let ws_rss = TempWorkspace::new("rss", &format!("{minimal_case}\n"));
    let rss_out = invoke_worker(
        &ws_rss,
        &[
            "--max-rss-bytes",
            "1",
            "--max-case-duration-ms",
            "30000",
            "--max-suite-duration-ms",
            "300000",
        ],
    );

    assert!(
        !rss_out.status.success(),
        "worker deveria abortar com código não-zero ao exceder max_rss_bytes"
    );
    assert_no_pass_verdict(&ws_rss, &rss_out);
    let rss_diag = parse_structured_stderr(&rss_out.stderr);
    assert_eq!(
        rss_diag["error_code"],
        json!(RESOURCE_ENVELOPE_EXCEEDED_CODE)
    );
    assert_eq!(rss_diag["fail_closed"], json!(true));
    assert_eq!(rss_diag["verdict"], json!("ABORT_FAIL_CLOSED"));
    assert_eq!(rss_diag["detail"]["kind"], json!("rss_exceeded"));
    assert!(
        rss_diag["detail"]["observed_rss_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 1,
        "diagnóstico de RSS deve reportar observed_rss_bytes > 1: {rss_diag}"
    );
    assert_eq!(rss_diag["detail"]["max_rss_bytes"], json!(1));

    // 2. Violação estrita de deadline por caso (--max-case-duration-ms 1):
    //    caso ACAL AttentionSchema com 64 seeds x 256 passos excede deterministicamente 1 ms.
    let heavy_case = json!({
        "suite_version": "cognition-bench/v2",
        "case_id": "deadline-envelope-probe",
        "domain": "acal_ablation",
        "protocol": "attention_schema",
        "lesion_target": "lesion_attention_schema",
        "seed_count": 64,
        "initial_seed": 101,
        "steps_per_seed": 256,
        "expect_fail_closed": false,
        "tau_status": "DerivadoSimulacaoEmMemoria"
    });
    let ws_deadline = TempWorkspace::new("case-deadline", &format!("{heavy_case}\n"));
    let deadline_out = invoke_worker(
        &ws_deadline,
        &[
            "--max-rss-bytes",
            "1073741824",
            "--max-case-duration-ms",
            "1",
            "--max-suite-duration-ms",
            "300000",
        ],
    );

    assert!(
        !deadline_out.status.success(),
        "worker deveria abortar com código não-zero ao exceder max_case_duration_ms"
    );
    assert_no_pass_verdict(&ws_deadline, &deadline_out);
    let deadline_diag = parse_structured_stderr(&deadline_out.stderr);
    assert_eq!(
        deadline_diag["error_code"],
        json!(RESOURCE_ENVELOPE_EXCEEDED_CODE)
    );
    assert_eq!(deadline_diag["fail_closed"], json!(true));
    assert_eq!(deadline_diag["verdict"], json!("ABORT_FAIL_CLOSED"));
    assert_eq!(
        deadline_diag["detail"]["kind"],
        json!("case_deadline_exceeded")
    );
    assert_eq!(
        deadline_diag["detail"]["case_id"],
        json!("deadline-envelope-probe")
    );
    assert_eq!(deadline_diag["detail"]["max_case_duration_ms"], json!(1));
    assert!(
        deadline_diag["detail"]["elapsed_ms"].as_u64().unwrap_or(0) > 1,
        "diagnóstico de deadline deve reportar elapsed_ms > 1: {deadline_diag}"
    );
}

#[test]
fn eval_worker_aborts_fail_closed_when_suite_deadline_exceeded() {
    let heavy_case = json!({
        "suite_version": "cognition-bench/v2",
        "case_id": "suite-deadline-probe",
        "domain": "acal_ablation",
        "protocol": "attention_schema",
        "lesion_target": "lesion_attention_schema",
        "seed_count": 64,
        "initial_seed": 101,
        "steps_per_seed": 256,
        "expect_fail_closed": false,
        "tau_status": "DerivadoSimulacaoEmMemoria"
    });
    let ws = TempWorkspace::new("suite-deadline", &format!("{heavy_case}\n"));
    let out = invoke_worker(
        &ws,
        &[
            "--max-rss-bytes=1073741824",
            "--max-case-duration-ms=30000",
            "--max-suite-duration-ms=1",
        ],
    );

    assert!(
        !out.status.success(),
        "worker deveria abortar com código não-zero ao exceder max_suite_duration_ms"
    );
    assert_no_pass_verdict(&ws, &out);
    let diag = parse_structured_stderr(&out.stderr);
    assert_eq!(diag["error_code"], json!(RESOURCE_ENVELOPE_EXCEEDED_CODE));
    assert_eq!(diag["detail"]["kind"], json!("suite_deadline_exceeded"));
    assert_eq!(diag["detail"]["max_suite_duration_ms"], json!(1));
}

#[test]
fn eval_worker_rejects_zero_limits_and_succeeds_within_envelope() {
    let minimal_case = json!({
        "suite_version": "cognition-bench/v2",
        "case_id": "valid-envelope-case",
        "domain": "causal",
        "nodes": ["x", "y"],
        "edges": [{"from": "x", "to": "y", "weight_bps": 10000}],
        "initial_values_bps": {"x": 5000, "y": 0},
        "interventions": [],
        "target_variable": "y",
        "expected_value_bps": 5000
    });
    let ws_zero = TempWorkspace::new("zero-limit", &format!("{minimal_case}\n"));
    let zero_out = invoke_worker(&ws_zero, &["--max-rss-bytes", "0"]);
    assert!(!zero_out.status.success());
    assert_no_pass_verdict(&ws_zero, &zero_out);
    let zero_diag = parse_structured_stderr(&zero_out.stderr);
    assert_eq!(
        zero_diag["error_code"],
        json!(INVALID_RESOURCE_ENVELOPE_CODE)
    );
    assert_eq!(zero_diag["detail"]["kind"], json!("invalid_limit"));

    let ws_ok = TempWorkspace::new("valid-ok", &format!("{minimal_case}\n"));
    let ok_out = invoke_worker(
        &ws_ok,
        &[
            "--max-rss-bytes",
            "1073741824",
            "--max-case-duration-ms",
            "30000",
            "--max-suite-duration-ms",
            "300000",
        ],
    );
    assert!(
        ok_out.status.success(),
        "execução dentro do envelope deveria passar: stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let content = fs::read_to_string(&ws_ok.output_path).expect("ler saída válida");
    assert!(content.contains("\"record_type\":\"summary\""));
    assert!(content.contains("\"passed_cases\":1"));
}

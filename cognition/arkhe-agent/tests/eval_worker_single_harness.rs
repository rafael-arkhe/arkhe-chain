//! Teste de integração do harness único genérico em `arkhe-eval-worker`.
//!
//! Falha se:
//! - `arkhe-eval-worker.rs` reintroduzir branches hardcoded por nome de domínio/benchmark
//!   (`"reasoning"`, `"planning"`, `"causal"`, `"perception"`, `"learning"`, `"tools"`,
//!   `"verify_affine"`, `"verify_plan"`, `match domain.as_str()`, `match task["domain"].as_str()`);
//! - o contrato genérico (`GenericEvalTask` / `EvalTaskEnvelope`, `TaskExecutionOutcome`,
//!   `EvalTaskExecutor`) for removido;
//! - o binário deixar de executar tarefas com nomes de domínio arbitrários/inéditos (ou sem
//!   campo `domain`) de forma determinística e fail-closed em modo `--suite` e interativo JSONL.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn run_suite_dataset(dataset_jsonl: &str, tag: &str) -> (bool, String, String) {
    let tmp_dir = std::env::temp_dir().join(format!(
        "arkhe-single-harness-test-{}-{tag}",
        std::process::id()
    ));
    let _ = fs::create_dir_all(&tmp_dir);
    let dataset_path: PathBuf = tmp_dir.join("dataset.jsonl");
    let output_path: PathBuf = tmp_dir.join("output.jsonl");
    fs::write(&dataset_path, dataset_jsonl).expect("write temp dataset");

    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
        .arg("--suite")
        .arg("--dataset")
        .arg(&dataset_path)
        .arg("--output")
        .arg(&output_path)
        .output()
        .expect("spawn arkhe-eval-worker");

    let stdout_or_file = if output_path.exists() {
        fs::read_to_string(&output_path).expect("read worker output")
    } else {
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::remove_dir_all(&tmp_dir);
    (output.status.success(), stdout_or_file, stderr)
}

fn run_interactive_session(requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-eval-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arkhe-eval-worker interactive");

    let mut stdin = child.stdin.take().expect("worker stdin");
    let stdout = child.stdout.take().expect("worker stdout");
    let mut reader = BufReader::new(stdout);

    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read interactive ready handshake");
    let ready: Value = serde_json::from_str(&ready_line).expect("parse ready JSON");
    assert_eq!(ready["ready"], json!("arkhe-eval-worker/v2"));

    let mut responses = Vec::with_capacity(requests.len());
    for req in requests {
        writeln!(stdin, "{req}").expect("write interactive request");
        stdin.flush().expect("flush interactive stdin");
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .expect("read interactive response");
        let parsed: Value = serde_json::from_str(&resp_line).expect("parse interactive response");
        responses.push(parsed);
    }

    drop(stdin);
    let status = child.wait().expect("wait interactive worker");
    assert!(
        status.success(),
        "interactive worker exited with non-zero status: {status}"
    );
    responses
}

#[test]
fn worker_executes_generic_task_contract_without_benchmark_branches() {
    // 1. Guardrail estrutural: contrato genérico presente e zero branches hardcoded de benchmark.
    let worker_src = include_str!("../src/bin/arkhe-eval-worker.rs");
    for required_symbol in [
        "GenericEvalTask",
        "EvalTaskEnvelope",
        "TaskExecutionOutcome",
        "trait EvalTaskExecutor",
        "trait TaskExecutor",
    ] {
        assert!(
            worker_src.contains(required_symbol),
            "arkhe-eval-worker.rs perdeu símbolo obrigatório do contrato genérico: {required_symbol}"
        );
    }

    for forbidden_branch in [
        "match task[\"domain\"].as_str()",
        "match domain.as_str()",
        "Some(\"reasoning\")",
        "Some(\"planning\")",
        "Some(\"causal\")",
        "Some(\"perception\")",
        "Some(\"learning\")",
        "Some(\"tools\")",
        "Some(\"verify_affine\")",
        "Some(\"verify_plan\")",
        "\"causal\" =>",
        "\"rag\" =>",
        "\"planning\" =>",
        "\"calibration\" =>",
        "\"perception\" =>",
        "\"shadow_rsi\" =>",
        "\"learning\" =>",
        "\"reasoning\" =>",
        "\"acal_ablation\" =>",
    ] {
        assert!(
            !worker_src.contains(forbidden_branch),
            "arkhe-eval-worker.rs ainda contém branch hardcoded de benchmark: {forbidden_branch}"
        );
    }

    // 2. Modo --suite: executa tarefas com nomes de domínio inéditos ou omitidos sem acoplamento.
    let suite_cases = [
        json!({
            "suite_version": "generic-harness/v1",
            "case_id": "gen-01-expr-unseen-domain",
            "domain": "unseen_benchmark_alpha",
            "expression": {"op": "mul", "a": {"op": "add", "a": 4, "b": 6}, "b": 3},
            "expected_answer": 30
        }),
        json!({
            "suite_version": "generic-harness/v1",
            "case_id": "gen-02-dag-no-domain",
            "nodes": ["deploy", "build", "test"],
            "edges": [["build", "test"], ["test", "deploy"]],
            "protected_nodes": ["deploy"],
            "expected_order": ["build", "test", "deploy"],
            "expect_error": false
        }),
        json!({
            "suite_version": "generic-harness/v1",
            "case_id": "gen-03-causal-custom-domain",
            "domain": "custom_eval_beta",
            "nodes": ["x", "y"],
            "edges": [{"from": "x", "to": "y", "weight_bps": 7500}],
            "initial_values_bps": {"x": 10000},
            "interventions": [],
            "target_variable": "y",
            "expected_value_bps": 7500,
            "expect_error": false
        }),
        json!({
            "suite_version": "generic-harness/v1",
            "case_id": "gen-04-perception-custom-domain",
            "domain": "custom_eval_gamma",
            "payload": "arkhe generic executor",
            "expected_tokens": 3,
            "expected_ascii_printable_bps": 10000,
            "expect_nonzero_entropy": true
        }),
        json!({
            "suite_version": "generic-harness/v1",
            "case_id": "gen-05-affine-custom-domain",
            "domain": "custom_eval_delta",
            "examples": [[1, 4], [2, 7], [4, 13]],
            "query": 6,
            "expected_answer": 19
        }),
    ];
    let dataset = suite_cases
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    let (ok_a, run_a, err_a) = run_suite_dataset(&dataset, "suite-a");
    assert!(ok_a, "suite run A failed: {err_a}");
    let (ok_b, run_b, err_b) = run_suite_dataset(&dataset, "suite-b");
    assert!(ok_b, "suite run B failed: {err_b}");
    assert_eq!(
        run_a, run_b,
        "execução genérica em modo --suite deve ser determinística bit-a-bit"
    );

    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut summary: Option<Value> = None;
    for line in run_a.lines() {
        let rec: Value = serde_json::from_str(line).expect("valid JSONL output");
        if rec["record_type"] == "case" {
            let cid = rec["case_id"].as_str().expect("case_id").to_owned();
            by_id.insert(cid, rec);
        } else if rec["record_type"] == "summary" {
            summary = Some(rec);
        }
    }

    for cid in [
        "gen-01-expr-unseen-domain",
        "gen-02-dag-no-domain",
        "gen-03-causal-custom-domain",
        "gen-04-perception-custom-domain",
        "gen-05-affine-custom-domain",
    ] {
        let rec = by_id
            .get(cid)
            .unwrap_or_else(|| panic!("caso genérico ausente na saída: {cid}"));
        assert_eq!(rec["passed"], json!(true), "caso {cid} falhou: {rec}");
        assert_eq!(rec["score_bps"], json!(10_000));
    }
    assert_eq!(by_id["gen-02-dag-no-domain"]["domain"], json!("generic"));
    let sum = summary.expect("summary record present");
    assert_eq!(sum["passed_cases"], json!(5));
    assert_eq!(sum["total_cases"], json!(5));

    // Payload desconhecido em modo --suite deve falhar em modo fail-closed.
    let unknown_dataset = format!(
        "{}\n",
        json!({
            "suite_version": "generic-harness/v1",
            "case_id": "gen-99-unsupported",
            "domain": "unseen_unknown",
            "arbitrary_blob": 123
        })
    );
    let (ok_unknown, _, err_unknown) = run_suite_dataset(&unknown_dataset, "suite-unknown");
    assert!(
        !ok_unknown,
        "payload não suportado deve falhar em modo fail-closed"
    );
    assert!(
        err_unknown.contains("unsupported generic task payload"),
        "mensagem inesperada de falha fail-closed: {err_unknown}"
    );

    // 3. Modo interativo JSONL: executa tarefas genéricas sem campo `domain` e com domínio inédito.
    let interactive_requests = [
        json!({
            "id": "i-1",
            "task": {
                "domain": "totally_unseen_interactive_suite",
                "expression": {"op": "add", "a": 19, "b": 23}
            },
            "observations": []
        }),
        json!({
            "id": "i-2",
            "task": {
                "nodes": ["ship", "check"],
                "edges": [["check", "ship"]]
            },
            "observations": []
        }),
        json!({
            "id": "i-3",
            "task": {
                "keys": ["k1", "k2"],
                "operation": "sum"
            },
            "observations": [{"result": 10}, {"result": 15}]
        }),
        json!({
            "id": "i-4",
            "task": {
                "candidate_json": "{\"answer\":17,\"confidence_bps\":9000}",
                "a": 3,
                "b": 2,
                "x": 5
            },
            "observations": []
        }),
        json!({
            "id": "i-5",
            "task": {
                "domain": "reasoning",
                "unrecognized_only": true
            },
            "observations": []
        }),
    ];

    let responses = run_interactive_session(&interactive_requests);
    assert_eq!(responses.len(), interactive_requests.len());
    assert_eq!(responses[0]["id"], json!("i-1"));
    assert_eq!(responses[0]["response"]["answer"], json!(42));
    assert_eq!(responses[1]["response"]["answer"], json!(["check", "ship"]));
    assert_eq!(responses[2]["response"]["tool"], json!("calculate"));
    assert_eq!(responses[2]["response"]["values"], json!([10, 15]));
    assert_eq!(responses[3]["response"]["verified"], json!(true));
    assert_eq!(responses[3]["response"]["format_valid"], json!(true));
    assert_eq!(responses[4]["response"]["abstain"], json!(true));
}

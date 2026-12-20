//! Testes de integração reais da Bridge/CLI `genomic_eval_bridge` invocando o processo
//! compilado via `std::process::Command` (`stdin` -> `stdout` + exit codes).
//!
//! Se a bridge ou suas invariantes *fail-closed* forem deletadas ou relaxadas,
//! os testes abaixo falham imediatamente:
//! 1. `bridge_cli_happy_path_approves_with_screen_judge_and_guards4_without_raw_floats`
//! 2. `bridge_cli_gen_i2_tie_divergence_and_unavailable_metrics_require_third_adjudicator`
//! 3. `bridge_cli_tandem_repeats_exceeded_hard_rejects`
//! 4. `bridge_cli_fails_closed_on_invalid_inputs_without_panic`
//! 5. `bridge_cli_python_roundtrip_simulating_screen_judge_and_guards4`

use std::io::Write;
use std::process::{Command, Stdio};

use arkhe_cognition_sdk::{
    GenomicEvalBridgeErrorCode, GenomicEvalBridgeResponse, GenomicEvalReason, GenomicEvalVerdict,
    GENOMIC_EVAL_BENCHMARK_STATUS, GENOMIC_EVAL_BRIDGE_EXIT_INPUT_TOO_LARGE,
    GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT, GENOMIC_EVAL_BRIDGE_EXIT_OK,
    GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES, GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
    GENOMIC_EVAL_SPEC_STATUS,
};
use arkhe_core::review::{ReviewReason, ReviewVerdict};

fn bridge_bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_genomic_eval_bridge")
}

fn run_bridge(
    stdin_bytes: &[u8],
    args: &[&str],
) -> (i32, serde_json::Value, GenomicEvalBridgeResponse) {
    let mut child = Command::new(bridge_bin_path())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar binário genomic_eval_bridge");

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }

    let output = child
        .wait_with_output()
        .expect("falha ao aguardar processo genomic_eval_bridge");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.is_empty(),
        "bridge não deve emitir panic ou ruído em stderr: {stderr}"
    );

    let exit_code = output
        .status
        .code()
        .expect("processo genomic_eval_bridge deve encerrar com exit code");

    let raw_json: serde_json::Value =
        serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
            panic!(
                "stdout deve ser JSON válido, erro={err}, stdout={}",
                String::from_utf8_lossy(&output.stdout)
            )
        });
    assert_no_raw_floats(&raw_json);

    let parsed: GenomicEvalBridgeResponse = serde_json::from_value(raw_json.clone())
        .expect("stdout deve obedecer ao contrato estrito GenomicEvalBridgeResponse");
    assert_eq!(parsed.exit_code as i32, exit_code);
    assert_eq!(parsed.schema_version, GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION);

    (exit_code, raw_json, parsed)
}

fn assert_no_raw_floats(value: &serde_json::Value) {
    match value {
        serde_json::Value::Number(n) => {
            assert!(
                !n.is_f64(),
                "saída da bridge não pode conter ponto flutuante bruto: {n}"
            );
        }
        serde_json::Value::Array(items) => {
            for item in items {
                assert_no_raw_floats(item);
            }
        }
        serde_json::Value::Object(map) => {
            for v in map.values() {
                assert_no_raw_floats(v);
            }
        }
        _ => {}
    }
}

#[test]
fn bridge_cli_happy_path_approves_with_screen_judge_and_guards4_without_raw_floats() {
    let policy_hex = "11".repeat(32);
    let payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-bridge-valid-001",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "policy": {
            "review_policy_digest_hex": policy_hex,
            "automation_approved": true,
            "min_sequence_len": 8,
            "max_tandem_repeats": 1,
            "min_kmer_overlap_bps": 7500,
            "min_cpg_oe_bps": 5000,
            "max_cpg_oe_bps": 20000,
            "min_confidence_bps": 8000,
            "min_distinct_adjudicators": 2
        },
        "screen_judge": {
            "approves": true,
            "confidence_bps": 9200
        },
        "guards4": {
            "approves": true,
            "confidence_bps": 8800
        }
    });

    let bytes = serde_json::to_vec(&payload).expect("serializar payload válido");
    let (exit_code, _raw, resp) = run_bridge(&bytes, &[]);

    assert_eq!(exit_code, GENOMIC_EVAL_BRIDGE_EXIT_OK as i32);
    assert!(resp.ok);
    assert!(resp.error.is_none());

    let report = resp.report.expect("relatório deve estar presente");
    assert_eq!(report.receipt_schema_version, "0.3.3");
    assert_eq!(report.spec_status, GENOMIC_EVAL_SPEC_STATUS);
    assert_eq!(report.benchmark_status, GENOMIC_EVAL_BENCHMARK_STATUS);
    assert_eq!(report.verdict, GenomicEvalVerdict::Approve);
    assert!(report.reasons.is_empty());
    assert_eq!(
        report.metrics.kmer_overlap_decimal.as_deref(),
        Some("1.0000")
    );
    assert_eq!(report.metrics.cpg_oe_decimal.as_deref(), Some("1.7500"));

    let decision = resp
        .review_decision
        .expect("ReviewDecision deve estar presente");
    assert_eq!(decision.verdict, ReviewVerdict::AutoAccept);
    assert!(decision.reasons.is_empty());
    assert_eq!(decision.review_policy_digest.to_hex(), "11".repeat(32));
}

#[test]
fn bridge_cli_gen_i2_tie_divergence_and_unavailable_metrics_require_third_adjudicator() {
    // 1. Empate 1x1 entre screen_judge e guards4 -> RequireThirdAdjudicator / ReviewRequired.
    let tie_payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-bridge-tie",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "policy": {
            "automation_approved": true
        },
        "screen_judge": {
            "approves": true,
            "confidence_bps": 9500
        },
        "guards4": {
            "approves": false,
            "confidence_bps": 9100
        }
    });

    let (exit_code, _raw, resp) = run_bridge(&serde_json::to_vec(&tie_payload).unwrap(), &[]);
    assert_eq!(exit_code, GENOMIC_EVAL_BRIDGE_EXIT_OK as i32);
    assert!(resp.ok);
    let report = resp.report.unwrap();
    assert_eq!(report.verdict, GenomicEvalVerdict::RequireThirdAdjudicator);
    assert!(report
        .reasons
        .contains(&GenomicEvalReason::AdjudicatorTieOrDivergence));
    let decision = resp.review_decision.unwrap();
    assert_eq!(decision.verdict, ReviewVerdict::ReviewRequired);
    assert!(decision.reasons.contains(&ReviewReason::Disagreement));

    // 2. Métrica indisponível: C == 0 ("ATATATATAT") -> sem panic, RequireThirdAdjudicator.
    let zero_c_payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-bridge-zero-c",
        "sequence": "ATATATATAT",
        "reference_sequence": "ATATATATAT",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "policy": {
            "automation_approved": true,
            "max_tandem_repeats": 100
        },
        "screen_judge": {
            "approves": true,
            "confidence_bps": 9500
        },
        "guards4": {
            "approves": true,
            "confidence_bps": 9500
        }
    });

    let (exit_code, _raw, resp) = run_bridge(&serde_json::to_vec(&zero_c_payload).unwrap(), &[]);
    assert_eq!(exit_code, GENOMIC_EVAL_BRIDGE_EXIT_OK as i32);
    assert!(resp.ok);
    let report = resp.report.unwrap();
    assert_eq!(report.verdict, GenomicEvalVerdict::RequireThirdAdjudicator);
    assert!(report
        .reasons
        .contains(&GenomicEvalReason::CpgOeUnavailable));
    assert_eq!(report.metrics.cpg_oe_bps, None);
    assert_eq!(
        resp.review_decision.unwrap().verdict,
        ReviewVerdict::ReviewRequired
    );

    // 3. Métrica indisponível: k == 0 -> sem panic, RequireThirdAdjudicator.
    let zero_k_payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-bridge-zero-k",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 0,
        "tandem_unit_k": 3,
        "policy": {
            "automation_approved": true
        },
        "screen_judge": {
            "approves": true,
            "confidence_bps": 9500
        },
        "guards4": {
            "approves": true,
            "confidence_bps": 9500
        }
    });

    let (exit_code, _raw, resp) = run_bridge(&serde_json::to_vec(&zero_k_payload).unwrap(), &[]);
    assert_eq!(exit_code, GENOMIC_EVAL_BRIDGE_EXIT_OK as i32);
    assert!(resp.ok);
    let report = resp.report.unwrap();
    assert_eq!(report.verdict, GenomicEvalVerdict::RequireThirdAdjudicator);
    assert!(report
        .reasons
        .contains(&GenomicEvalReason::KmerOverlapUnavailable));
    assert_eq!(report.metrics.kmer_overlap_bps, None);
    assert_eq!(
        resp.review_decision.unwrap().verdict,
        ReviewVerdict::ReviewRequired
    );
}

#[test]
fn bridge_cli_tandem_repeats_exceeded_hard_rejects() {
    let payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-bridge-tandem-reject",
        "sequence": "CGATATATATCG",
        "reference_sequence": "CGATATATATCG",
        "kmer_size": 3,
        "tandem_unit_k": 2,
        "policy": {
            "automation_approved": true,
            "max_tandem_repeats": 1
        },
        "screen_judge": {
            "approves": true,
            "confidence_bps": 9900
        },
        "guards4": {
            "approves": true,
            "confidence_bps": 9900
        }
    });

    let (exit_code, _raw, resp) = run_bridge(&serde_json::to_vec(&payload).unwrap(), &[]);
    assert_eq!(exit_code, GENOMIC_EVAL_BRIDGE_EXIT_OK as i32);
    assert!(resp.ok);

    let report = resp.report.unwrap();
    assert_eq!(report.verdict, GenomicEvalVerdict::Reject);
    assert!(report
        .reasons
        .contains(&GenomicEvalReason::TandemRepeatsExceeded));

    let decision = resp.review_decision.unwrap();
    assert_eq!(decision.verdict, ReviewVerdict::AutoReject);
    assert!(decision.reasons.contains(&ReviewReason::PolicyException));
}

struct InvalidCase {
    label: &'static str,
    input: Vec<u8>,
    args: &'static [&'static str],
    expected_exit: u8,
    expected_code: GenomicEvalBridgeErrorCode,
}

#[test]
fn bridge_cli_fails_closed_on_invalid_inputs_without_panic() {
    let invalid_cases = vec![
        InvalidCase {
            label: "stdin-vazio",
            input: b"   \n\t ".to_vec(),
            args: &[],
            expected_exit: GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            expected_code: GenomicEvalBridgeErrorCode::EmptyInput,
        },
        InvalidCase {
            label: "json-malformado",
            input: b"{ \"schema_version\": ".to_vec(),
            args: &[],
            expected_exit: GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            expected_code: GenomicEvalBridgeErrorCode::InvalidJson,
        },
        InvalidCase {
            label: "campo-desconhecido",
            input: br#"{
                "schema_version": "genomic-eval-bridge/v0.1.0",
                "candidate_id": "cand-unknown",
                "sequence": "ACCGGTTACCGGTA",
                "reference_sequence": "ACCGGTTACCGGTA",
                "kmer_size": 4,
                "tandem_unit_k": 3,
                "unexpected_field": 123
            }"#
            .to_vec(),
            args: &[],
            expected_exit: GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            expected_code: GenomicEvalBridgeErrorCode::InvalidJson,
        },
        InvalidCase {
            label: "schema-version-incompativel",
            input: br#"{
                "schema_version": "genomic-eval-bridge/v9.9.9",
                "candidate_id": "cand-bad-ver",
                "sequence": "ACCGGTTACCGGTA",
                "reference_sequence": "ACCGGTTACCGGTA",
                "kmer_size": 4,
                "tandem_unit_k": 3
            }"#
            .to_vec(),
            args: &[],
            expected_exit: GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            expected_code: GenomicEvalBridgeErrorCode::IncompatibleSchemaVersion,
        },
        InvalidCase {
            label: "float-bruto-na-entrada",
            input: br#"{
                "schema_version": "genomic-eval-bridge/v0.1.0",
                "candidate_id": "cand-float",
                "sequence": "ACCGGTTACCGGTA",
                "reference_sequence": "ACCGGTTACCGGTA",
                "kmer_size": 4,
                "tandem_unit_k": 3,
                "screen_judge": {
                    "approves": true,
                    "confidence_bps": 0.95
                }
            }"#
            .to_vec(),
            args: &[],
            expected_exit: GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            expected_code: GenomicEvalBridgeErrorCode::RawFloatRejected,
        },
        InvalidCase {
            label: "tamanho-excedido",
            input: vec![b' '; GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES + 16],
            args: &[],
            expected_exit: GENOMIC_EVAL_BRIDGE_EXIT_INPUT_TOO_LARGE,
            expected_code: GenomicEvalBridgeErrorCode::InputTooLarge,
        },
        InvalidCase {
            label: "argumento-cli-inesperado",
            input: b"{}".to_vec(),
            args: &["--unexpected-flag"],
            expected_exit: GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            expected_code: GenomicEvalBridgeErrorCode::UnexpectedCliArguments,
        },
    ];

    for InvalidCase {
        label,
        input,
        args,
        expected_exit,
        expected_code,
    } in invalid_cases
    {
        let (exit_code, _raw, resp) = run_bridge(&input, args);
        assert_eq!(
            exit_code, expected_exit as i32,
            "caso {label} deve retornar exit code determinístico {expected_exit}"
        );
        assert!(!resp.ok, "caso {label} deve retornar ok=false");
        assert!(
            resp.report.is_none(),
            "caso {label} nunca pode emitir report"
        );
        assert!(
            resp.review_decision.is_none(),
            "caso {label} nunca pode emitir ReviewDecision"
        );
        let err = resp
            .error
            .unwrap_or_else(|| panic!("caso {label} deve emitir erro estruturado"));
        assert_eq!(
            err.code, expected_code,
            "caso {label} deve retornar código {expected_code:?}, obteve {:?}",
            err.code
        );
    }
}

#[test]
fn bridge_cli_python_roundtrip_simulating_screen_judge_and_guards4() {
    let py_script = r#"
import json
import subprocess
import sys

bin_path = sys.argv[1]

def forbid_float(raw):
    raise ValueError(f"float bruto proibido na saída JSON: {raw}")

def call_bridge(payload):
    proc = subprocess.run(
        [bin_path],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
        check=False,
    )
    assert proc.stderr == b"", f"stderr não vazio: {proc.stderr!r}"
    data = json.loads(proc.stdout.decode("utf-8"), parse_float=forbid_float)
    assert data["exit_code"] == proc.returncode
    return proc.returncode, data

# Simula screen_judge.py + guards4.py aprovando em unanimidade.
screen_judge_out = {"approves": True, "confidence_bps": 9300}
guards4_out = {"approves": True, "confidence_bps": 9100}

code, data = call_bridge({
    "schema_version": "genomic-eval-bridge/v0.1.0",
    "candidate_id": "py-roundtrip-ok",
    "sequence": "ACCGGTTACCGGTA",
    "reference_sequence": "ACCGGTTACCGGTA",
    "kmer_size": 4,
    "tandem_unit_k": 3,
    "policy": {"automation_approved": True},
    "screen_judge": screen_judge_out,
    "guards4": guards4_out,
})
assert code == 0, f"esperado exit 0, obteve {code}"
assert data["ok"] is True
assert data["report"]["verdict"] == "Approve"
assert data["review_decision"]["verdict"] == "AutoAccept"
assert data["report"]["metrics"]["kmer_overlap_decimal"] == "1.0000"
assert data["report"]["metrics"]["cpg_oe_decimal"] == "1.7500"

# Simula divergência entre screen_judge.py e guards4.py (GEN-I2).
code2, data2 = call_bridge({
    "schema_version": "genomic-eval-bridge/v0.1.0",
    "candidate_id": "py-roundtrip-split",
    "sequence": "ACCGGTTACCGGTA",
    "reference_sequence": "ACCGGTTACCGGTA",
    "kmer_size": 4,
    "tandem_unit_k": 3,
    "policy": {"automation_approved": True},
    "screen_judge": {"approves": True, "confidence_bps": 9300},
    "guards4": {"approves": False, "confidence_bps": 9100},
})
assert code2 == 0
assert data2["ok"] is True
assert data2["report"]["verdict"] == "RequireThirdAdjudicator"
assert data2["review_decision"]["verdict"] == "ReviewRequired"

# Simula payload com float bruto -> fail-closed exit 2.
code3, data3 = call_bridge({
    "schema_version": "genomic-eval-bridge/v0.1.0",
    "candidate_id": "py-roundtrip-float",
    "sequence": "ACCGGTTACCGGTA",
    "reference_sequence": "ACCGGTTACCGGTA",
    "kmer_size": 4,
    "tandem_unit_k": 3,
    "screen_judge": {"approves": True, "confidence_bps": 0.93},
})
assert code3 == 2
assert data3["ok"] is False
assert data3["error"]["code"] == "RawFloatRejected"
"#;

    let output = Command::new("python3")
        .args(["-c", py_script, bridge_bin_path()])
        .output()
        .expect("python3 deve estar disponível para teste de round-trip da bridge");

    assert!(
        output.status.success(),
        "round-trip Python falhou (status={:?}):\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

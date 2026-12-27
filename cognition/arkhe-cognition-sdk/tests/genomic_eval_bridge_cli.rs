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
    evaluate_genomic_bridge_json_with_policy, Digest32, GenomicEvalBridgeErrorCode,
    GenomicEvalBridgeResponse, GenomicEvalPolicy, GenomicEvalReason, GenomicEvalVerdict,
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
    let payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-bridge-valid-001",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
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

    // 1. Bridge CLI padrão permanece fail-closed (`automation_approved = false`)
    //    e deriva o digest canônico de `GenomicEvalPolicy::default()`.
    let (exit_code, _raw, resp) = run_bridge(&bytes, &[]);

    assert_eq!(exit_code, GENOMIC_EVAL_BRIDGE_EXIT_OK as i32);
    assert!(resp.ok);
    assert!(resp.error.is_none());

    let default_digest = GenomicEvalPolicy::default().digest();
    let report = resp.report.expect("relatório deve estar presente");
    assert_eq!(report.receipt_schema_version, "0.3.3");
    assert_eq!(report.spec_status, GENOMIC_EVAL_SPEC_STATUS);
    assert_eq!(report.benchmark_status, GENOMIC_EVAL_BENCHMARK_STATUS);
    assert_eq!(report.verdict, GenomicEvalVerdict::RequireThirdAdjudicator);
    assert_eq!(
        report.reasons,
        vec![GenomicEvalReason::AutomationNotApproved]
    );
    assert_eq!(
        report.metrics.kmer_overlap_decimal.as_deref(),
        Some("1.0000")
    );
    assert_eq!(report.metrics.cpg_oe_decimal.as_deref(), Some("1.7500"));
    assert_eq!(report.review_policy_digest, default_digest);

    let decision = resp
        .review_decision
        .expect("ReviewDecision deve estar presente");
    assert_eq!(decision.verdict, ReviewVerdict::ReviewRequired);
    assert_eq!(decision.reasons, vec![ReviewReason::UncalibratedPolicy]);
    assert_eq!(decision.review_policy_digest, default_digest);

    // 2. Quando o host confiável fornece uma política com `automation_approved = true`
    //    fora do `stdin`, o mesmo payload é aprovado com digest canônico vinculado à política.
    let host_policy = GenomicEvalPolicy {
        automation_approved: true,
        min_sequence_len: 8,
        max_tandem_repeats: 1,
        min_kmer_overlap_bps: 7_500,
        min_cpg_oe_bps: 5_000,
        max_cpg_oe_bps: 20_000,
        min_confidence_bps: 8_000,
        min_distinct_adjudicators: 2,
        ..GenomicEvalPolicy::default()
    };
    let host_resp = evaluate_genomic_bridge_json_with_policy(&bytes, &host_policy);
    assert!(host_resp.ok);
    assert_eq!(host_resp.exit_code, GENOMIC_EVAL_BRIDGE_EXIT_OK);
    let host_report = host_resp
        .report
        .expect("relatório do host deve estar presente");
    assert_eq!(host_report.verdict, GenomicEvalVerdict::Approve);
    assert!(host_report.reasons.is_empty());
    assert_eq!(host_report.review_policy_digest, host_policy.digest());
    let host_decision = host_resp
        .review_decision
        .expect("ReviewDecision do host deve estar presente");
    assert_eq!(host_decision.verdict, ReviewVerdict::AutoAccept);
    assert!(host_decision.reasons.is_empty());
    assert_eq!(host_decision.review_policy_digest, host_policy.digest());
    assert_ne!(host_policy.digest(), default_digest);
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

# Simula screen_judge.py + guards4.py aprovando em unanimidade sob política padrão fail-closed.
screen_judge_out = {"approves": True, "confidence_bps": 9300}
guards4_out = {"approves": True, "confidence_bps": 9100}

code, data = call_bridge({
    "schema_version": "genomic-eval-bridge/v0.1.0",
    "candidate_id": "py-roundtrip-ok",
    "sequence": "ACCGGTTACCGGTA",
    "reference_sequence": "ACCGGTTACCGGTA",
    "kmer_size": 4,
    "tandem_unit_k": 3,
    "screen_judge": screen_judge_out,
    "guards4": guards4_out,
})
assert code == 0, f"esperado exit 0, obteve {code}"
assert data["ok"] is True
assert data["report"]["verdict"] == "RequireThirdAdjudicator"
assert "AutomationNotApproved" in data["report"]["reasons"]
assert data["review_decision"]["verdict"] == "ReviewRequired"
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
    "screen_judge": {"approves": True, "confidence_bps": 9300},
    "guards4": {"approves": False, "confidence_bps": 9100},
})
assert code2 == 0
assert data2["ok"] is True
assert data2["report"]["verdict"] == "RequireThirdAdjudicator"
assert data2["review_decision"]["verdict"] == "ReviewRequired"

# Simula tentativa de override de política via stdin -> fail-closed exit 2.
code_policy, data_policy = call_bridge({
    "schema_version": "genomic-eval-bridge/v0.1.0",
    "candidate_id": "py-roundtrip-spoof-policy",
    "sequence": "ACCGGTTACCGGTA",
    "reference_sequence": "ACCGGTTACCGGTA",
    "kmer_size": 4,
    "tandem_unit_k": 3,
    "policy": {"automation_approved": True},
    "screen_judge": screen_judge_out,
    "guards4": guards4_out,
})
assert code_policy == 2
assert data_policy["ok"] is False
assert data_policy["error"]["code"] == "UntrustedPolicyOverride"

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

#[test]
fn bridge_cli_rejects_spoofed_policy_digest_and_self_approved_automation() {
    let forged_digest_hex = "11".repeat(32);

    // 1. Payload stdin com `policy.automation_approved = true` e `review_policy_digest_hex` forjado
    //    deve ser rejeitado fail-closed com exit code GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT.
    let spoofed_payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-spoof-policy",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "policy": {
            "review_policy_digest_hex": forged_digest_hex,
            "automation_approved": true,
            "min_sequence_len": 1,
            "max_tandem_repeats": 999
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

    let (exit_code, _raw, resp) = run_bridge(&serde_json::to_vec(&spoofed_payload).unwrap(), &[]);
    assert_eq!(exit_code, GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT as i32);
    assert!(!resp.ok);
    assert!(resp.report.is_none());
    assert!(resp.review_decision.is_none());
    let err = resp
        .error
        .expect("override de política não confiável deve retornar erro estruturado");
    assert_eq!(
        err.code,
        GenomicEvalBridgeErrorCode::UntrustedPolicyOverride
    );

    // 2. Payload stdin tentando apenas relaxar limiares via `policy` também falha fechado.
    let relaxed_thresholds_payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-relax-thresholds",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "policy": {
            "min_sequence_len": 1,
            "max_tandem_repeats": 999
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
    let (exit_code_relax, _raw, resp_relax) = run_bridge(
        &serde_json::to_vec(&relaxed_thresholds_payload).unwrap(),
        &[],
    );
    assert_eq!(
        exit_code_relax,
        GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT as i32
    );
    assert!(!resp_relax.ok);
    assert_eq!(
        resp_relax.error.expect("erro esperado").code,
        GenomicEvalBridgeErrorCode::UntrustedPolicyOverride
    );

    // 3. Payload limpo sem `policy`: digest emitido nunca diverge de `GenomicEvalPolicy::digest()`
    //    e `automation_approved` permanece `false` na bridge CLI.
    let clean_payload = serde_json::json!({
        "schema_version": GENOMIC_EVAL_BRIDGE_SCHEMA_VERSION,
        "candidate_id": "cand-clean-canonical-digest",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "screen_judge": {
            "approves": true,
            "confidence_bps": 9500
        },
        "guards4": {
            "approves": true,
            "confidence_bps": 9500
        }
    });
    let clean_bytes = serde_json::to_vec(&clean_payload).unwrap();
    let (clean_exit, _raw, clean_resp) = run_bridge(&clean_bytes, &[]);
    assert_eq!(clean_exit, GENOMIC_EVAL_BRIDGE_EXIT_OK as i32);
    assert!(clean_resp.ok);

    let expected_default_digest = GenomicEvalPolicy::default().digest();
    let clean_report = clean_resp.report.expect("relatório esperado");
    let clean_decision = clean_resp.review_decision.expect("ReviewDecision esperado");
    assert_eq!(clean_report.review_policy_digest, expected_default_digest);
    assert_eq!(clean_decision.review_policy_digest, expected_default_digest);
    assert_ne!(
        clean_decision.review_policy_digest.to_hex(),
        forged_digest_hex
    );
    assert_eq!(
        clean_report.verdict,
        GenomicEvalVerdict::RequireThirdAdjudicator
    );
    assert!(clean_report
        .reasons
        .contains(&GenomicEvalReason::AutomationNotApproved));

    // 4. Mesmo quando uma política do host carrega `review_policy_digest` divergente,
    //    `evaluate_genomic_bridge_json_with_policy` emite exclusivamente `host_policy.digest()`.
    let forged_host_digest = Digest32::from_hex(&"22".repeat(32)).unwrap();
    let host_policy_with_forged_field = GenomicEvalPolicy {
        review_policy_digest: forged_host_digest,
        automation_approved: true,
        ..GenomicEvalPolicy::default()
    };
    let host_resp =
        evaluate_genomic_bridge_json_with_policy(&clean_bytes, &host_policy_with_forged_field);
    assert!(host_resp.ok);
    let host_decision = host_resp.review_decision.expect("ReviewDecision esperado");
    assert_eq!(
        host_decision.review_policy_digest,
        host_policy_with_forged_field.digest()
    );
    assert_ne!(host_decision.review_policy_digest, forged_host_digest);
}

#[test]
fn rejects_duplicate_and_nfc_colliding_json_keys() {
    let default_policy = GenomicEvalPolicy::default();

    // 1. Chave raiz "schema_version" duplicada (a segunda tentativa é válida e mascararia a primeira).
    let duplicate_schema_version = br#"{
        "schema_version": "genomic-eval-bridge/v9.9.9",
        "schema_version": "genomic-eval-bridge/v0.1.0",
        "candidate_id": "cand-dup-schema",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "adjudicator_votes": [
            {"adjudicator_family": "screen_judge", "approves": true, "confidence_bps": 9200},
            {"adjudicator_family": "guards4", "approves": true, "confidence_bps": 9100}
        ]
    }"#;

    let resp_dup_schema =
        evaluate_genomic_bridge_json_with_policy(duplicate_schema_version, &default_policy);
    assert!(!resp_dup_schema.ok);
    assert_eq!(
        resp_dup_schema.exit_code,
        GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT
    );
    assert!(resp_dup_schema.report.is_none());
    assert!(resp_dup_schema.review_decision.is_none());
    let err_dup_schema = resp_dup_schema
        .error
        .expect("chave raiz duplicada deve emitir erro estruturado");
    assert_eq!(err_dup_schema.code, GenomicEvalBridgeErrorCode::InvalidJson);
    assert!(
        err_dup_schema.message.contains("F0.1"),
        "mensagem deve apontar violação F0.1, obteve: {}",
        err_dup_schema.message
    );

    let (cli_exit, _raw, cli_resp) = run_bridge(duplicate_schema_version, &[]);
    assert_eq!(cli_exit, GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT as i32);
    assert!(!cli_resp.ok);
    assert_eq!(
        cli_resp.error.expect("erro CLI esperado").code,
        GenomicEvalBridgeErrorCode::InvalidJson
    );

    // 2. Chave aninhada "approves" duplicada em adjudicator_votes (last-write-wins mascararia veto).
    let duplicate_nested_approves = br#"{
        "schema_version": "genomic-eval-bridge/v0.1.0",
        "candidate_id": "cand-dup-approves",
        "sequence": "ACCGGTTACCGGTA",
        "reference_sequence": "ACCGGTTACCGGTA",
        "kmer_size": 4,
        "tandem_unit_k": 3,
        "adjudicator_votes": [
            {
                "adjudicator_family": "screen_judge",
                "approves": false,
                "approves": true,
                "confidence_bps": 9200
            },
            {
                "adjudicator_family": "guards4",
                "approves": true,
                "confidence_bps": 9100
            }
        ]
    }"#;

    let resp_dup_nested =
        evaluate_genomic_bridge_json_with_policy(duplicate_nested_approves, &default_policy);
    assert!(!resp_dup_nested.ok);
    assert_eq!(
        resp_dup_nested.exit_code,
        GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT
    );
    assert!(resp_dup_nested.report.is_none());
    assert!(resp_dup_nested.review_decision.is_none());
    let err_dup_nested = resp_dup_nested
        .error
        .expect("chave duplicada em adjudicator_votes deve emitir erro estruturado");
    assert_eq!(err_dup_nested.code, GenomicEvalBridgeErrorCode::InvalidJson);
    assert!(
        err_dup_nested.message.contains("F0.1"),
        "mensagem deve apontar violação F0.1, obteve: {}",
        err_dup_nested.message
    );

    // 3. Colisão Unicode NFC (caf\u{00e9} vs cafe\u{0301}) deve falhar fechado na varredura F0.1.
    let nfc_colliding_payload = concat!(
        r#"{"schema_version":"genomic-eval-bridge/v0.1.0","#,
        r#""candidate_id":"cand-nfc-collision","#,
        r#""sequence":"ACCGGTTACCGGTA","#,
        r#""reference_sequence":"ACCGGTTACCGGTA","#,
        r#""kmer_size":4,"tandem_unit_k":3,"#,
        "\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}"
    );
    let resp_nfc =
        evaluate_genomic_bridge_json_with_policy(nfc_colliding_payload.as_bytes(), &default_policy);
    assert!(!resp_nfc.ok);
    assert_eq!(resp_nfc.exit_code, GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT);
    assert!(resp_nfc.report.is_none());
    assert!(resp_nfc.review_decision.is_none());
    let err_nfc = resp_nfc
        .error
        .expect("colisão Unicode NFC deve emitir erro estruturado");
    assert_eq!(err_nfc.code, GenomicEvalBridgeErrorCode::InvalidJson);
    assert!(
        err_nfc.message.contains("NFC"),
        "mensagem deve apontar colisão NFC da varredura F0.1 (não unknown field), obteve: {}",
        err_nfc.message
    );
    assert!(
        arkhe_cognition_sdk::genomic_eval::scan_strict_f01_json_slice(
            nfc_colliding_payload.as_bytes()
        )
        .is_err(),
        "scan_strict_f01_json_slice deve rejeitar colisão Unicode NFC diretamente"
    );
}

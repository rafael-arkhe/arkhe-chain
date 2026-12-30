//! Binário host determinístico `arkhe-p9-wasmi` para execução da política P9 (`SPT-Txn`)
//! via `wasmi` com verificação obrigatória de SHA-256 e zero imports de host.
//!
//! Consumido por `quadratic-agi/packages/agi-core` e scripts de auditoria cross-language
//! via entrada/saída JSON estrita em stdin/stdout.

#![deny(unsafe_code)]

use arkhe_kernel::p9_policy_wasm::{P9PolicyWasmVerifier, PINNED_P9_POLICY_WASM_SHA256};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum RunnerCommand {
    PolicyDigest {
        policy_json: String,
    },
    Evaluate {
        request_json: String,
        context_json: String,
    },
    Verify {
        receipt_json: String,
        request_json: String,
        context_json: String,
    },
}

#[derive(Debug, Serialize)]
struct RunnerResponse {
    ok: bool,
    wasm_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    valid: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn parse_args() -> Result<(Option<PathBuf>, String), String> {
    let mut args = std::env::args().skip(1);
    let mut wasm_path: Option<PathBuf> = None;
    let mut expected_sha256 = PINNED_P9_POLICY_WASM_SHA256.to_string();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--wasm" => {
                let val = args
                    .next()
                    .ok_or_else(|| "FAIL_CLOSED: --wasm exige caminho de arquivo".to_string())?;
                wasm_path = Some(PathBuf::from(val));
            }
            "--expected-sha256" => {
                expected_sha256 = args.next().ok_or_else(|| {
                    "FAIL_CLOSED: --expected-sha256 exige hash hex de 64 caracteres".to_string()
                })?;
            }
            other => {
                return Err(format!("FAIL_CLOSED: argumento desconhecido: {other}"));
            }
        }
    }
    Ok((wasm_path, expected_sha256))
}

fn run() -> Result<RunnerResponse, String> {
    let (wasm_path, expected_sha256) = parse_args()?;
    let verifier = match wasm_path {
        Some(path) => {
            let bytes = std::fs::read(&path)
                .map_err(|e| format!("FAIL_CLOSED: falha ao ler WASM {}: {e}", path.display()))?;
            P9PolicyWasmVerifier::from_bytes(&bytes, &expected_sha256).map_err(|e| e.to_string())?
        }
        None => {
            let v = P9PolicyWasmVerifier::new_embedded().map_err(|e| e.to_string())?;
            if !v.wasm_sha256().eq_ignore_ascii_case(&expected_sha256) {
                return Err(format!(
                    "FAIL_CLOSED: SHA-256 embarcado {} diverge do esperado {}",
                    v.wasm_sha256(),
                    expected_sha256
                ));
            }
            v
        }
    };

    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| format!("FAIL_CLOSED: falha ao ler stdin: {e}"))?;
    let cmd: RunnerCommand = serde_json::from_str(&input)
        .map_err(|e| format!("FAIL_CLOSED: JSON de comando inválido: {e}"))?;

    let sha = verifier.wasm_sha256().to_string();
    match cmd {
        RunnerCommand::PolicyDigest { policy_json } => {
            let digest = verifier
                .compute_policy_digest_json(&policy_json)
                .map_err(|e| e.to_string())?;
            Ok(RunnerResponse {
                ok: true,
                wasm_sha256: sha,
                policy_digest: Some(digest),
                outcome_json: None,
                valid: None,
                error: None,
            })
        }
        RunnerCommand::Evaluate {
            request_json,
            context_json,
        } => {
            let outcome_json = verifier
                .evaluate_json(&request_json, &context_json)
                .map_err(|e| e.to_string())?;
            Ok(RunnerResponse {
                ok: true,
                wasm_sha256: sha,
                policy_digest: None,
                outcome_json: Some(outcome_json),
                valid: None,
                error: None,
            })
        }
        RunnerCommand::Verify {
            receipt_json,
            request_json,
            context_json,
        } => {
            let valid = verifier
                .verify_receipt_json(&receipt_json, &request_json, &context_json)
                .map_err(|e| e.to_string())?;
            Ok(RunnerResponse {
                ok: true,
                wasm_sha256: sha,
                policy_digest: None,
                outcome_json: None,
                valid: Some(valid),
                error: None,
            })
        }
    }
}

fn main() {
    match run() {
        Ok(resp) => {
            let encoded = serde_json::to_string(&resp).unwrap_or_else(|e| {
                format!("{{\"ok\":false,\"wasm_sha256\":\"\",\"error\":\"FAIL_CLOSED: {e}\"}}")
            });
            let _ = writeln!(io::stdout(), "{encoded}");
        }
        Err(err) => {
            let resp = RunnerResponse {
                ok: false,
                wasm_sha256: String::new(),
                policy_digest: None,
                outcome_json: None,
                valid: None,
                error: Some(err),
            };
            let encoded = serde_json::to_string(&resp).unwrap_or_else(|_| {
                "{\"ok\":false,\"wasm_sha256\":\"\",\"error\":\"FAIL_CLOSED: erro interno\"}"
                    .to_string()
            });
            let _ = writeln!(io::stderr(), "{encoded}");
            std::process::exit(1);
        }
    }
}

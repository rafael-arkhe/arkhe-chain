//! Bridge/CLI mínima (`stdin` -> `stdout` em JSON) conectando runners Python externos
//! (`screen_judge.py` / `guards4.py`) ao avaliador determinístico `genomic_eval`.
//!
//! Fronteira selada preservada:
//! - zero chaves criptográficas (`GENOMIC_EVAL_HOLDS_KEYS = false`);
//! - zero gravação de evidências (`GENOMIC_EVAL_WRITES_EVIDENCE = false`);
//! - zero liberação de efeitos (`GENOMIC_EVAL_RELEASES_EFFECT = false`);
//! - zero I/O de rede, zero escrita em disco, zero `unsafe`.
#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::process::ExitCode;

use arkhe_cognition_sdk::{
    evaluate_genomic_bridge_json_with_policy, GenomicEvalBridgeErrorCode,
    GenomicEvalBridgeResponse, GenomicEvalPolicy, GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
    GENOMIC_EVAL_BRIDGE_EXIT_IO_ERROR, GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES,
    GENOMIC_EVAL_HOLDS_KEYS, GENOMIC_EVAL_RELEASES_EFFECT, GENOMIC_EVAL_WRITES_EVIDENCE,
};

const _: () = {
    assert!(!GENOMIC_EVAL_HOLDS_KEYS);
    assert!(!GENOMIC_EVAL_WRITES_EVIDENCE);
    assert!(!GENOMIC_EVAL_RELEASES_EFFECT);
};

fn emit_response(response: &GenomicEvalBridgeResponse) -> ExitCode {
    let mut stdout = io::stdout().lock();
    if serde_json::to_writer(&mut stdout, response).is_err()
        || stdout.write_all(b"\n").is_err()
        || stdout.flush().is_err()
    {
        return ExitCode::from(GENOMIC_EVAL_BRIDGE_EXIT_IO_ERROR);
    }
    ExitCode::from(response.exit_code)
}

fn main() -> ExitCode {
    if std::env::args_os().len() > 1 {
        let response = GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_INVALID_INPUT,
            GenomicEvalBridgeErrorCode::UnexpectedCliArguments,
            "argumentos CLI não suportados; envie o envelope JSON via stdin",
        );
        return emit_response(&response);
    }

    let max_read = (GENOMIC_EVAL_BRIDGE_MAX_INPUT_BYTES as u64).saturating_add(1);
    let mut input = Vec::new();
    let stdin = io::stdin();
    if let Err(err) = stdin.lock().take(max_read).read_to_end(&mut input) {
        let response = GenomicEvalBridgeResponse::failure(
            GENOMIC_EVAL_BRIDGE_EXIT_IO_ERROR,
            GenomicEvalBridgeErrorCode::IoError,
            format!("erro ao ler stdin: {err}"),
        );
        return emit_response(&response);
    }

    // Política padrão estritamente fail-closed (`automation_approved = false`):
    // a bridge CLI nunca aceita overrides de política ou digest via stdin não confiável.
    let host_policy = GenomicEvalPolicy::default();
    let response = evaluate_genomic_bridge_json_with_policy(&input, &host_policy);
    emit_response(&response)
}

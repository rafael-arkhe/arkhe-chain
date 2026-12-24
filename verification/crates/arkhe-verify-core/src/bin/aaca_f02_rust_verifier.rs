//! Binário CLI independente do verificador Rust `AACA-F0.2`.
//!
//! Lê um lote JSON (`{"cases": [...]}`) de `stdin` e emite exatamente os bytes
//! canônicos JCS do relatório determinístico em `stdout` para comparação cruzada
//! byte-a-byte com o verificador de referência em Python.

use std::io::{self, Read, Write};

use arkhe_verify_core::aaca_f02_verifier::{verify_f02_batch, F02BatchInput};

fn main() {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        eprintln!("ERR_F02_RUST_STDIN: {err}");
        std::process::exit(2);
    }

    let batch: F02BatchInput = match serde_json::from_str(&input) {
        Ok(b) => b,
        Err(err) => {
            eprintln!("ERR_F02_RUST_PARSE_INPUT: {err}");
            std::process::exit(2);
        }
    };

    let report = match verify_f02_batch(&batch.cases) {
        Ok(r) => r,
        Err(code) => {
            eprintln!("{code}");
            std::process::exit(1);
        }
    };

    if let Err(err) = io::stdout().write_all(&report.canonical_report_bytes) {
        eprintln!("ERR_F02_RUST_STDOUT: {err}");
        std::process::exit(2);
    }
}

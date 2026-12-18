//! Runner binário Rust para avaliação comportamental offline via `stdin`/`stdout` JSON
//! em `arkhe-chain` (`arkhe-gate`).

use std::io::{self, Read, Write};
use std::process::ExitCode;

use arkhe_gate::behavioral_probe::{evaluate_probe, ProbeRequest};

fn main() -> ExitCode {
    let mut input = String::new();
    if let Err(err) = io::stdin().read_to_string(&mut input) {
        let _ = writeln!(io::stderr(), "FAIL_CLOSED: erro ao ler stdin: {err}");
        return ExitCode::from(2);
    }

    if input.trim().is_empty() {
        let _ = writeln!(io::stderr(), "FAIL_CLOSED: payload JSON vazio em stdin");
        return ExitCode::from(2);
    }

    let request: ProbeRequest = match serde_json::from_str(&input) {
        Ok(req) => req,
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "FAIL_CLOSED: erro de parse JSON em stdin: {err}"
            );
            return ExitCode::from(2);
        }
    };

    let verdict = evaluate_probe(&request);
    match serde_json::to_string(&verdict) {
        Ok(json) => {
            if let Err(err) = writeln!(io::stdout(), "{json}") {
                let _ = writeln!(io::stderr(), "FAIL_CLOSED: erro ao escrever stdout: {err}");
                return ExitCode::from(3);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let _ = writeln!(
                io::stderr(),
                "FAIL_CLOSED: erro ao serializar veredito JSON: {err}"
            );
            ExitCode::from(3)
        }
    }
}

//! Binário de auditoria determinística de conformidade da camada de percepção (`PC-1`..`PC-6`).

use arkhe_perception::audit::{
    run_conformance_audit_with_context, write_audit_artifacts, AuditContext,
};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out_dir = PathBuf::from("audits/humanoid");
    let mut ctx = AuditContext::detect();
    let mut require_all_pass = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => {
                let val = args
                    .next()
                    .ok_or("--out-dir requer um caminho de diretório")?;
                out_dir = PathBuf::from(val);
            }
            "--commit-sha" => {
                let val = args
                    .next()
                    .ok_or("--commit-sha requer um SHA-1 hex de 40 caracteres")?;
                ctx.commit_sha = val.trim().to_ascii_lowercase();
            }
            "--branch" => {
                let val = args.next().ok_or("--branch requer um nome de branch")?;
                ctx.branch = val.trim().to_string();
            }
            "--generated-at-utc" | "--timestamp" => {
                let val = args
                    .next()
                    .ok_or("--generated-at-utc/--timestamp requer um timestamp ISO-8601 UTC")?;
                ctx.generated_at_utc = val.trim().to_string();
            }
            "--require-all-pass" => {
                require_all_pass = true;
            }
            other if !other.starts_with("--") => {
                out_dir = PathBuf::from(other);
            }
            unknown => {
                return Err(format!("argumento desconhecido: {unknown}").into());
            }
        }
    }

    let report = run_conformance_audit_with_context(ctx);
    write_audit_artifacts(&report, &out_dir)?;
    let not_verified_count = report
        .invariants
        .iter()
        .filter(|inv| inv.status == "NOT_VERIFIED")
        .count();
    let failed_invariants: Vec<&str> = report
        .invariants
        .iter()
        .filter(|inv| inv.status == "FAIL")
        .map(|inv| inv.id.as_str())
        .collect();

    println!(
        "Auditoria de percepção concluída: {} (PASS={}/{}, NOT_VERIFIED={}, FAIL={}) commit={} em {}",
        report.overall_status,
        report.passed_invariants,
        report.total_invariants,
        not_verified_count,
        failed_invariants.len(),
        report.target.commit_sha,
        out_dir.display()
    );

    if !failed_invariants.is_empty() {
        return Err(format!(
            "uma ou mais invariantes PC-1..PC-6 falharam na auditoria: {}",
            failed_invariants.join(", ")
        )
        .into());
    }
    if require_all_pass && report.overall_status != "PASS" {
        return Err(format!(
            "auditoria exigiu PASS em todas as invariantes, mas retornou {}",
            report.overall_status
        )
        .into());
    }
    Ok(())
}

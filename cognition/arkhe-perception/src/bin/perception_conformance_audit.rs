//! Binário de auditoria determinística de conformidade da camada de percepção (`PC-1`..`PC-6`).

use arkhe_perception::audit::{
    run_conformance_audit_with_metadata, write_audit_artifacts, AuditMetadata,
};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out_dir = PathBuf::from("audits/humanoid");
    let mut metadata = AuditMetadata::from_env_or_git();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--commit-sha" => {
                let sha = args
                    .next()
                    .ok_or("argumento ausente após --commit-sha")?
                    .trim()
                    .to_ascii_lowercase();
                metadata.commit_sha = sha;
            }
            "--timestamp" => {
                metadata.generated_at_utc = args
                    .next()
                    .ok_or("argumento ausente após --timestamp")?
                    .trim()
                    .to_string();
            }
            "--branch" => {
                metadata.branch = args
                    .next()
                    .ok_or("argumento ausente após --branch")?
                    .trim()
                    .to_string();
            }
            other if !other.starts_with("--") => {
                out_dir = PathBuf::from(other);
            }
            other => {
                return Err(format!("opção desconhecida: {other}").into());
            }
        }
    }

    let report = run_conformance_audit_with_metadata(metadata);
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
        "Auditoria de percepção concluída: {} ({}/{} PASS, {} NOT_VERIFIED, commit={}) em {}",
        report.overall_status,
        report.passed_invariants,
        report.total_invariants,
        not_verified_count,
        report.target.commit_sha,
        out_dir.display()
    );
    if !failed_invariants.is_empty() {
        return Err(format!(
            "uma ou mais invariantes estruturais falharam na auditoria: {}",
            failed_invariants.join(", ")
        )
        .into());
    }
    Ok(())
}

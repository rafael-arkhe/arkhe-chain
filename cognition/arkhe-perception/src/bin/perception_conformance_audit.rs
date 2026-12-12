//! Binário de auditoria determinística de conformidade da camada de percepção (`PC-1`..`PC-6`).

use arkhe_perception::audit::{run_conformance_audit, write_audit_artifacts};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("audits/humanoid"));
    let report = run_conformance_audit();
    write_audit_artifacts(&report, &out_dir)?;
    println!(
        "Auditoria de percepção concluída: {} ({}/{}) em {}",
        report.overall_status,
        report.passed_invariants,
        report.total_invariants,
        out_dir.display()
    );
    if report.overall_status != "PASS" {
        return Err("uma ou mais invariantes PC-1..PC-6 falharam na auditoria".into());
    }
    Ok(())
}

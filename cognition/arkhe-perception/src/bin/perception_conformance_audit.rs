//! Binário de auditoria determinística de conformidade da camada de percepção (`PC-1`..`PC-6`).

use arkhe_perception::audit::{
    run_conformance_audit_with_options, write_audit_artifacts, AuditOptions,
};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out_dir = PathBuf::from("audits/humanoid");
    let mut options = AuditOptions::from_env();

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--output-dir" => {
                if let Some(val) = args.next() {
                    out_dir = PathBuf::from(val);
                }
            }
            "--commit-sha" => {
                options.commit_sha = args.next();
            }
            "--branch" => {
                options.branch = args.next();
            }
            "--hil-orin" => {
                options.hil_orin = true;
            }
            "--trt-engine" => {
                options.trt_engine_path = args.next().map(PathBuf::from);
            }
            "--stereo-dataset" => {
                options.stereo_dataset_dir = args.next().map(PathBuf::from);
            }
            "--worker-cmd" => {
                options.worker_command = args.next().map(PathBuf::from);
            }
            other if !other.starts_with("--") => {
                out_dir = PathBuf::from(other);
            }
            unknown => {
                return Err(format!("argumento desconhecido: {unknown}").into());
            }
        }
    }

    let report = run_conformance_audit_with_options(&options);
    write_audit_artifacts(&report, &out_dir)?;
    println!(
        "Auditoria de percepção concluída: {} ({}/{}, backend={}, hw_accel={}) em {}",
        report.overall_status,
        report.passed_invariants,
        report.total_invariants,
        report.vision_backend,
        report.hardware_accelerated,
        out_dir.display()
    );
    if report.overall_status != "PASS" {
        return Err("uma ou mais invariantes PC-1..PC-6 falharam na auditoria".into());
    }
    Ok(())
}

//! Binário de auditoria determinística de conformidade da camada de percepção (`PC-1`..`PC-6`).

use arkhe_perception::audit::{
    try_run_conformance_audit_with_options, write_audit_artifacts, AuditOptions, PacerProfile,
};
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut out_dir = PathBuf::from("audits/humanoid");
    let mut options = AuditOptions::from_env();
    let mut require_all_pass = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" | "--output-dir" => {
                let val = args
                    .next()
                    .ok_or("argumento ausente após --out-dir/--output-dir")?;
                out_dir = PathBuf::from(val);
            }
            "--commit-sha" => {
                let sha = args
                    .next()
                    .ok_or("argumento ausente após --commit-sha")?
                    .trim()
                    .to_ascii_lowercase();
                options.commit_sha = Some(sha);
            }
            "--generated-at-utc" | "--timestamp" => {
                let ts = args
                    .next()
                    .ok_or("argumento ausente após --generated-at-utc/--timestamp")?
                    .trim()
                    .to_string();
                options.generated_at_utc = Some(ts);
            }
            "--branch" => {
                let branch = args
                    .next()
                    .ok_or("argumento ausente após --branch")?
                    .trim()
                    .to_string();
                options.branch = Some(branch);
            }
            "--require-all-pass" => {
                require_all_pass = true;
            }
            "--hil-orin" => {
                options.hil_orin = true;
            }
            "--trt-engine" => {
                options.trt_engine_path = Some(PathBuf::from(
                    args.next().ok_or("argumento ausente após --trt-engine")?,
                ));
            }
            "--trt-engine-sha256" => {
                options.trt_engine_sha256 = Some(
                    args.next()
                        .ok_or("argumento ausente após --trt-engine-sha256")?
                        .trim()
                        .to_ascii_lowercase(),
                );
            }
            "--stereo-dataset" => {
                options.stereo_dataset_dir = Some(PathBuf::from(
                    args.next()
                        .ok_or("argumento ausente após --stereo-dataset")?,
                ));
            }
            "--worker-cmd" => {
                options.worker_command = Some(PathBuf::from(
                    args.next().ok_or("argumento ausente após --worker-cmd")?,
                ));
            }
            "--pacer-profile" => {
                let raw = args
                    .next()
                    .ok_or("argumento ausente após --pacer-profile")?;
                options.pacer_profile = PacerProfile::parse(&raw)?;
            }
            other if !other.starts_with("--") => {
                out_dir = PathBuf::from(other);
            }
            unknown => {
                return Err(format!("opção desconhecida: {unknown}").into());
            }
        }
    }

    let report = try_run_conformance_audit_with_options(&options)?;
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
        "Auditoria de percepção concluída: {} ({}/{} PASS, {} NOT_VERIFIED, {} FAIL, pacer_profile={}, backend={}, hw_accel={}, commit={}) em {}",
        report.overall_status,
        report.passed_invariants,
        report.total_invariants,
        not_verified_count,
        failed_invariants.len(),
        report.pacer_profile,
        report.vision_backend,
        report.hardware_accelerated,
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

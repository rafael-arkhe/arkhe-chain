use arkhe_os_test::pipeline::QualityPipeline;
use arkhe_os_test::policies::{
    FeatureFlagPolicy, FlagGuardrail, RollbackGuardrail, RollbackTarget,
};
use std::process::exit;

fn main() {
    println!("============================================================");
    println!("  Arkhe-Test: Testar Antes de Revisar (Quality Pipeline)");
    println!("============================================================");

    // 1. Guardrail checks
    println!("[*] Verificando guardrails de Feature Flags e Rollback...");
    let sample_flag = FeatureFlagPolicy {
        name: "network.experimental_transport".into(),
        controls_security_check: false,
        description: "Transporte alternativo".into(),
    };
    if let Err(e) = FlagGuardrail::validate_flag(&sample_flag) {
        eprintln!("ERRO: Violação de Feature Flag: {e}");
        exit(1);
    }
    if let Err(e) = RollbackGuardrail::validate_rollback_target(RollbackTarget::CodeBinary) {
        eprintln!("ERRO: Violação de Rollback: {e}");
        exit(1);
    }
    println!("[+] Guardrails normativos validados.");

    // 2. Quality Pipeline
    println!("[*] Executando pipeline completo de invariantes (I-01 a I-10)...");
    let report = QualityPipeline::run_full_suite("head");

    for r in &report.results {
        let status = if r.passed { "PASS" } else { "FAIL" };
        println!(
            "  [{}] {:<28} | Valid: {} | Falsifier Rejected: {} | {}",
            status,
            r.invariant.as_str(),
            r.valid_passed,
            r.falsifier_rejected,
            r.details
        );
    }

    println!("------------------------------------------------------------");
    println!("CID da Evidência: {}", report.cid);
    println!("Hash de Conteúdo: {}", hex::encode(report.content_hash));
    println!(
        "Status Final: {}",
        if report.all_passed {
            "APROVADO (Merge Permitido)"
        } else {
            "REPROVADO (Deploy Bloqueado)"
        }
    );
    println!("============================================================");

    if !report.all_passed {
        exit(1);
    }
}

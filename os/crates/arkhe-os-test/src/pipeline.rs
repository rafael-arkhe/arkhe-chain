//! Pipeline de qualidade do Arkhe em 3 estágios:
//! Estágio 1: Fast feedback (< 5 min)
//! Estágio 2: Integração (< 20 min)
//! Estágio 3: Adversarial contínuo (red team)

use crate::harness::falsifier::FalsifierResult;
use crate::invariants::{
    i01_chunk::run_test_i01, i02_manifest::run_test_i02, i03_receipt::run_test_i03,
    i04_mmr::run_test_i04, i05_audit::run_test_i05, i06_device::run_test_i06,
    i07_governance::run_test_i07, i08_reward::run_test_i08, i09_settlement::run_test_i09,
    i10_roles::run_test_i10,
};
use crate::reports::TestReportEnvelope;

pub struct QualityPipeline;

impl QualityPipeline {
    /// Executa Estágio 1: feedback rápido (unidades + canonical hashing + schemas)
    pub fn run_stage1_fast_feedback() -> Vec<FalsifierResult> {
        vec![
            run_test_i01(),
            run_test_i02(),
            run_test_i03(),
            run_test_i04(),
        ]
    }

    /// Executa Estágio 2: integração (MMR + bundles offline + checkpoints de hardware)
    pub fn run_stage2_integration() -> Vec<FalsifierResult> {
        vec![run_test_i05(), run_test_i06(), run_test_i09()]
    }

    /// Executa Estágio 3: adversarial (governança, rewards, separação de papéis)
    pub fn run_stage3_adversarial() -> Vec<FalsifierResult> {
        vec![run_test_i07(), run_test_i08(), run_test_i10()]
    }

    /// Executa a suíte completa de todos os 10 invariantes
    pub fn run_full_suite(commit_hash: &str) -> TestReportEnvelope {
        let mut results = Vec::new();
        results.extend(Self::run_stage1_fast_feedback());
        results.extend(Self::run_stage2_integration());
        results.extend(Self::run_stage3_adversarial());

        TestReportEnvelope::build("arkhe-quality-pipeline-full", commit_hash, results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pipeline_execution() {
        let envelope = QualityPipeline::run_full_suite("test-commit-sha");
        assert!(envelope.all_passed);
        assert_eq!(envelope.results.len(), 10);
        assert_ne!(envelope.content_hash, [0u8; 32]);
    }
}

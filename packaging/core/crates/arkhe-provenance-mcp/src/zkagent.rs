//! Contrato Rust para verificação offline de pacotes `.zkagent` contra
//! `trust.json` e provas de inclusão `AKG-MMR-v2` do kit de auditoria.

use crate::receipt_envelope_cbor_hex;
use arkhe_core::WorkloadIdentity;
use arkhe_flow::{AnchorCheckpoint, Receipt, Trust, Verdict, VERDICT_SCHEMA};
use arkhe_verify_core::mmr::InclusionProof as AkgMmrV2InclusionProof;
use arkhe_verify_primitives::ReceiptEnvelope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Schema canônico de um pacote offline `.zkagent` (`arkhe-zkagent/v1`).
pub const ZKAGENT_BUNDLE_SCHEMA: &str = "arkhe-zkagent/v1";

/// Pacote portátil `.zkagent` verificado de forma 100% offline pelo binário
/// `arkhe-provenance-mcp verify-zkagent`.
///
/// Cada pacote transporta o recibo assinado (`arkhe-receipt/v1`), a raiz MMR
/// reivindicada (`mmr_root_hex`), uma prova de inclusão `AKG-MMR-v2` opcional
/// (ou fornecida externamente pelo auditor via `--mmr-proof`), além de
/// `ReceiptEnvelope` PQC/Ed25519 e `WorkloadIdentity` opcionais.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZkAgentBundle {
    pub schema: String,
    pub agent_id: String,
    pub receipt: Receipt,
    #[serde(default, with = "receipt_envelope_cbor_hex")]
    pub receipt_envelope: Option<ReceiptEnvelope>,
    pub mmr_root_hex: String,
    #[serde(default)]
    pub mmr_proof: Option<AkgMmrV2InclusionProof>,
    #[serde(default)]
    pub workload_identity: Option<WorkloadIdentity>,
}

/// Requisição offline para verificação de um [`ZkAgentBundle`] contra um
/// catálogo `trust.json`, propósito esperado e evidências MMR do kit de auditoria.
#[derive(Debug, Clone)]
pub struct ZkAgentVerifyRequest {
    pub bundle: ZkAgentBundle,
    pub trust: Trust,
    pub expect_purpose: Option<String>,
    /// Raiz MMR de 32 bytes em hexadecimal fixada externamente pelo auditor.
    pub expect_mmr_root: Option<String>,
    /// Prova de inclusão `AKG-MMR-v2` externa fornecida pelo kit de auditoria.
    pub external_mmr_proof: Option<AkgMmrV2InclusionProof>,
    /// Checkpoint de âncora configurado pelo auditor (`arkhe-anchor-checkpoint/v1`).
    pub anchor_checkpoint: Option<AnchorCheckpoint>,
    pub subject_sha256: Option<String>,
    pub policy_sha256: Option<String>,
    pub admission_id: Option<String>,
    pub commit_id: Option<String>,
    pub artifact_sha256: Option<String>,
    pub model_sha256: Option<String>,
    pub data_sha256: Option<String>,
    pub pipeline_sha256: Option<String>,
    pub plan_sha256: Option<String>,
    pub output_sha256: Option<String>,
    pub action_id: Option<String>,
    pub invariant: Option<Receipt>,
    pub expect_invariant: Option<String>,
    pub expect_invariant_version: Option<String>,
    pub workload_identity: Option<WorkloadIdentity>,
}

/// Verifica um pacote `.zkagent` contra `trust.json` e provas `AKG-MMR-v2`
/// em modo estritamente *fail-closed* (sem banco de dados nem rede).
pub fn verify_zkagent_bundle(request: &ZkAgentVerifyRequest) -> Verdict {
    let mut components = BTreeMap::new();
    components.insert("zkagent_schema".into(), "FAIL".into());
    components.insert("mmr".into(), "FAIL".into());
    let kind = request
        .bundle
        .receipt
        .body
        .get("kind")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("zkagent")
        .to_string();
    Verdict {
        schema: VERDICT_SCHEMA.to_string(),
        receipt_id: request.bundle.receipt.id.clone(),
        kind,
        overall: "FAIL".to_string(),
        components,
        persistence: "OFFLINE".to_string(),
        notes: vec![
            "FAIL_CLOSED: verificação nativa de pacotes .zkagent ainda não implementada".into(),
        ],
    }
}
